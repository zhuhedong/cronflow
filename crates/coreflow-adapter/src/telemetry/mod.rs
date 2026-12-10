use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use coreflow_ir::{ConnectionSnapshot, CoreKind, TrafficTick};
use futures::StreamExt;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

use crate::{AdapterError, Result};

const PATH_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn encode_path_segment(seg: &str) -> String {
    utf8_percent_encode(seg, PATH_ENCODE_SET).to_string()
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Debug, Clone)]
pub enum TelemetryUpdate {
    Traffic(TrafficTick),
    Connections(Vec<ConnectionSnapshot>),
}

/// Unified observability client that normalizes Clash REST/WS APIs (sing-box / Mihomo)
/// and Xray-core local stats into CoreFlow's canonical telemetry structs.
pub struct TelemetryClient {
    core_kind: CoreKind,
    api_addr: String,
    api_secret: String,
    http: reqwest::Client,
}

impl TelemetryClient {
    pub fn new(core_kind: CoreKind, api_addr: String, api_secret: String) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .connect_timeout(Duration::from_secs(2))
            .build()
            .unwrap_or_default();
        Self {
            core_kind,
            api_addr,
            api_secret,
            http,
        }
    }

    /// Spawns background polling/streaming tasks that emit normalized traffic (1Hz) & connections (2Hz).
    /// Child polling tasks are automatically aborted whenever the returned `JoinHandle` is aborted or exits.
    pub fn spawn_stream(&self, tx: mpsc::Sender<TelemetryUpdate>) -> tokio::task::JoinHandle<()> {
        let core_kind = self.core_kind;
        let api_addr = self.api_addr.clone();
        let api_secret = self.api_secret.clone();
        let http = self.http.clone();

        tokio::spawn(async move {
            match core_kind {
                CoreKind::SingBox | CoreKind::Mihomo => {
                    let active_conn_count = Arc::new(AtomicUsize::new(0));
                    let tx_conn = tx.clone();
                    let addr_conn = api_addr.clone();
                    let secret_conn = api_secret.clone();
                    let http_conn = http.clone();
                    let count_conn = Arc::clone(&active_conn_count);

                    // Connections polling task (2Hz), guaranteed aborted via Drop guard when parent exits.
                    let _conn_guard = AbortOnDrop(tokio::spawn(async move {
                        let mut ticker = tokio::time::interval(Duration::from_millis(500));
                        loop {
                            ticker.tick().await;
                            if tx_conn.is_closed() {
                                break;
                            }
                            if let Ok(snaps) =
                                fetch_clash_connections(&http_conn, &addr_conn, &secret_conn).await
                            {
                                count_conn.store(snaps.len(), Ordering::Relaxed);
                                if tx_conn.send(TelemetryUpdate::Connections(snaps)).await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }));

                    // Traffic WebSocket task with automatic reconnect & Bearer header auth
                    let mut total_up: u64 = 0;
                    let mut total_down: u64 = 0;
                    loop {
                        if tx.is_closed() {
                            return;
                        }
                        let url = format!("ws://{api_addr}/traffic");
                        if let Ok(mut req) = url.into_client_request() {
                            if !api_secret.is_empty()
                                && let Ok(hdr) =
                                    HeaderValue::from_str(&format!("Bearer {api_secret}"))
                            {
                                req.headers_mut().insert("Authorization", hdr);
                            }
                            if let Ok(Ok((mut ws, _))) = tokio::time::timeout(
                                Duration::from_secs(5),
                                tokio_tungstenite::connect_async(req),
                            )
                            .await
                            {
                                while let Some(Ok(msg)) = ws.next().await {
                                    if let Ok(txt) = msg.to_text()
                                        && let Ok(parsed) =
                                            serde_json::from_str::<ClashTrafficFrame>(txt)
                                    {
                                        total_up = total_up.saturating_add(parsed.up);
                                        total_down = total_down.saturating_add(parsed.down);
                                        let tick = TrafficTick {
                                            up_bytes_per_sec: parsed.up,
                                            down_bytes_per_sec: parsed.down,
                                            total_up_bytes: total_up,
                                            total_down_bytes: total_down,
                                            active_connections: active_conn_count
                                                .load(Ordering::Relaxed)
                                                as u32,
                                            timestamp: Utc::now(),
                                        };
                                        if tx.send(TelemetryUpdate::Traffic(tick)).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
                CoreKind::Xray => {
                    // Xray heartbeat telemetry tick (augmented by `coreflow-divert` flow stats in Plan A/B)
                    let mut ticker = tokio::time::interval(Duration::from_secs(1));
                    loop {
                        ticker.tick().await;
                        let tick = TrafficTick {
                            up_bytes_per_sec: 0,
                            down_bytes_per_sec: 0,
                            total_up_bytes: 0,
                            total_down_bytes: 0,
                            active_connections: 0,
                            timestamp: Utc::now(),
                        };
                        if tx.send(TelemetryUpdate::Traffic(tick)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        })
    }

    pub async fn close_connection(&self, connection_id: &str) -> Result<()> {
        match self.core_kind {
            CoreKind::SingBox | CoreKind::Mihomo => {
                let encoded_id = encode_path_segment(connection_id);
                let url = format!("http://{}/connections/{encoded_id}", self.api_addr);
                let mut req = self.http.delete(&url);
                if !self.api_secret.is_empty() {
                    req = req.bearer_auth(&self.api_secret);
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|e| AdapterError::Telemetry(e.to_string()))?;
                if !resp.status().is_success() {
                    return Err(AdapterError::Telemetry(format!(
                        "断开连接 {connection_id} 失败: HTTP {}",
                        resp.status()
                    )));
                }
                Ok(())
            }
            CoreKind::Xray => Ok(()),
        }
    }

    pub async fn close_all_connections(&self) -> Result<()> {
        match self.core_kind {
            CoreKind::SingBox | CoreKind::Mihomo => {
                let url = format!("http://{}/connections", self.api_addr);
                let mut req = self.http.delete(&url);
                if !self.api_secret.is_empty() {
                    req = req.bearer_auth(&self.api_secret);
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|e| AdapterError::Telemetry(e.to_string()))?;
                if !resp.status().is_success() {
                    return Err(AdapterError::Telemetry(format!(
                        "断开全部连接失败: HTTP {}",
                        resp.status()
                    )));
                }
                Ok(())
            }
            CoreKind::Xray => Ok(()),
        }
    }

    /// Hot-switches a `selector` / `select` policy group via Clash REST API (`PUT /proxies/{group}`)
    /// in sub-millisecond time without restarting the core or dropping unrelated connections.
    pub async fn select_proxy(&self, selector_tag: &str, target_tag: &str) -> Result<()> {
        match self.core_kind {
            CoreKind::SingBox | CoreKind::Mihomo => {
                let encoded_sel = encode_path_segment(selector_tag);
                let url = format!("http://{}/proxies/{encoded_sel}", self.api_addr);
                let mut req = self
                    .http
                    .put(&url)
                    .json(&serde_json::json!({ "name": target_tag }));
                if !self.api_secret.is_empty() {
                    req = req.bearer_auth(&self.api_secret);
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|e| AdapterError::Telemetry(e.to_string()))?;
                if !resp.status().is_success() {
                    return Err(AdapterError::Telemetry(format!(
                        "热切换策略组 {selector_tag} -> {target_tag} 返回 HTTP {}",
                        resp.status()
                    )));
                }
                Ok(())
            }
            CoreKind::Xray => Err(AdapterError::Telemetry(
                "Xray-core 不支持 Clash selector 热切换 API".to_string(),
            )),
        }
    }

    /// Hot-reloads Mihomo's configuration file in-place (`PUT /configs?force=true`) without
    /// terminating the process or tearing down the TUN / loopback listeners.
    pub async fn reload_config(&self, config_path: &std::path::Path) -> Result<()> {
        match self.core_kind {
            CoreKind::Mihomo => {
                let url = format!("http://{}/configs?force=true", self.api_addr);
                let mut req = self.http.put(&url).json(&serde_json::json!({
                    "path": config_path.to_string_lossy()
                }));
                if !self.api_secret.is_empty() {
                    req = req.bearer_auth(&self.api_secret);
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|e| AdapterError::Telemetry(e.to_string()))?;
                if !resp.status().is_success() {
                    return Err(AdapterError::Telemetry(format!(
                        "Mihomo 配置热重载返回 HTTP {}",
                        resp.status()
                    )));
                }
                Ok(())
            }
            _ => Err(AdapterError::Telemetry(
                "当前内核不支持 PUT /configs 原地热重载".to_string(),
            )),
        }
    }

    /// Probes real end-to-end HTTP 204 latency for a specific outbound/node tag via Clash REST API
    /// (`GET /proxies/{tag}/delay?url=...&timeout=...`) without switching the global outbound.
    pub async fn probe_proxy_delay(
        &self,
        proxy_tag: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> Result<u32> {
        match self.core_kind {
            CoreKind::SingBox | CoreKind::Mihomo => {
                let encoded_tag = encode_path_segment(proxy_tag);
                let url = format!("http://{}/proxies/{encoded_tag}/delay", self.api_addr);
                let mut req = self
                    .http
                    .get(&url)
                    .query(&[("url", test_url), ("timeout", &timeout_ms.to_string())])
                    .timeout(Duration::from_millis(u64::from(timeout_ms) + 1500));
                if !self.api_secret.is_empty() {
                    req = req.bearer_auth(&self.api_secret);
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|e| AdapterError::Telemetry(e.to_string()))?;
                let status = resp.status();
                if !status.is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    return Err(AdapterError::Telemetry(if body.trim().is_empty() {
                        format!("HTTP {status}")
                    } else {
                        body
                    }));
                }
                let json: serde_json::Value = resp
                    .json()
                    .await
                    .map_err(|e| AdapterError::Telemetry(e.to_string()))?;
                json.get("delay")
                    .and_then(|v| v.as_u64())
                    .filter(|&d| d > 0)
                    .map(|d| d.min(u32::MAX as u64) as u32)
                    .ok_or_else(|| AdapterError::Telemetry("测速返回无有效延迟".to_string()))
            }
            CoreKind::Xray => Err(AdapterError::Telemetry(
                "Xray-core 不支持 Clash /delay 接口".to_string(),
            )),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ClashTrafficFrame {
    up: u64,
    down: u64,
}

#[derive(Debug, Deserialize)]
struct ClashConnectionsResp {
    #[serde(default)]
    connections: Vec<ClashConnectionItem>,
}

#[derive(Debug, Deserialize)]
struct ClashConnectionItem {
    id: String,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    start: Option<String>,
    #[serde(default)]
    chains: Vec<String>,
    #[serde(default)]
    rule: String,
    #[serde(default)]
    metadata: ClashConnMeta,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClashConnMeta {
    #[serde(default)]
    network: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    destination_ip: String,
    #[serde(default)]
    destination_port: String,
    #[serde(default)]
    process: String,
    #[serde(default)]
    process_path: String,
    #[serde(default, rename = "type")]
    inbound_type: String,
}

async fn fetch_clash_connections(
    http: &reqwest::Client,
    api_addr: &str,
    api_secret: &str,
) -> Result<Vec<ConnectionSnapshot>> {
    let url = format!("http://{api_addr}/connections");
    let mut req = http.get(&url);
    if !api_secret.is_empty() {
        req = req.bearer_auth(api_secret);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| AdapterError::Telemetry(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(AdapterError::Telemetry(format!(
            "拉取连接列表返回 HTTP {}",
            resp.status()
        )));
    }
    let parsed: ClashConnectionsResp = resp
        .json()
        .await
        .map_err(|e| AdapterError::Telemetry(e.to_string()))?;

    Ok(parsed
        .connections
        .into_iter()
        .map(|item| {
            let target_host = if !item.metadata.host.is_empty() {
                item.metadata.host
            } else {
                item.metadata.destination_ip
            };
            let target_port = item.metadata.destination_port.parse::<u16>().unwrap_or(0);
            let app_name = if !item.metadata.process.is_empty() {
                item.metadata.process
            } else if !item.metadata.process_path.is_empty() {
                item.metadata
                    .process_path
                    .rsplit('/')
                    .next()
                    .unwrap_or("unknown")
                    .to_string()
            } else {
                "system".to_string()
            };
            let started_at = item
                .start
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(Utc::now);
            ConnectionSnapshot {
                id: item.id,
                pid: None,
                app_name,
                bundle_id: None,
                network: item.metadata.network,
                target_host,
                target_port,
                matched_rule: item.rule,
                outbound_label: item
                    .chains
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "direct".to_string()),
                capture_mode: item.metadata.inbound_type,
                up_bytes: item.upload,
                down_bytes: item.download,
                started_at,
            }
        })
        .collect())
}
