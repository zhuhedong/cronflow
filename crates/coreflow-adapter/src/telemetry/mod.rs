use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use coreflow_ir::{ConnectionSnapshot, CoreKind, TrafficTick};
use futures::StreamExt;
use parking_lot::RwLock;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

use crate::{AdapterError, Result};

const MAX_CONNECTIONS_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 8 * 1024;
const MAX_XRAY_STATS_BODY_BYTES: usize = 4 * 1024 * 1024;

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
/// and Xray-core gRPC `StatsService` into CoreFlow's canonical telemetry structs.
pub struct TelemetryClient {
    core_kind: CoreKind,
    api_addr: String,
    api_secret: String,
    http: reqwest::Client,
    live_connections: Arc<AtomicBool>,
    tag_labels: Arc<RwLock<HashMap<String, String>>>,
}

/// Connection list polling period while a GUI is displaying live connections.
const LIVE_CONNECTIONS_POLL: Duration = Duration::from_millis(500);
/// Background connection polling period (request audit history only) when nobody is watching.
const IDLE_CONNECTIONS_POLL_TICKS: u32 = 6;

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
            live_connections: Arc::new(AtomicBool::new(false)),
            tag_labels: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Updates the internal `node-<uuid>` / `group-<uuid>` -> human-readable display name map
    /// used when normalizing Clash `/connections` snapshots for UI display and request auditing.
    pub fn set_tag_labels(&self, labels: HashMap<String, String>) {
        *self.tag_labels.write() = labels;
    }

    /// Switches connection polling between the live (2Hz) and background (every 3s) cadence.
    pub fn set_live_connections(&self, live: bool) {
        self.live_connections.store(live, Ordering::Relaxed);
    }

    /// Queries cumulative `(uplink_bytes, downlink_bytes)` directly from Xray-core's local
    /// gRPC `StatsService/QueryStats` HTTP/2 endpoint.
    pub async fn query_xray_traffic_totals(&self) -> Result<(u64, u64)> {
        let mut h2_sender = connect_xray_h2(&self.api_addr).await?;
        query_xray_stats_once(&mut h2_sender, &self.api_addr).await
    }

    /// Spawns background polling/streaming tasks that emit normalized traffic (1Hz) & connections (2Hz).
    /// Child polling tasks are automatically aborted whenever the returned `JoinHandle` is aborted or exits.
    pub fn spawn_stream(&self, tx: mpsc::Sender<TelemetryUpdate>) -> tokio::task::JoinHandle<()> {
        let core_kind = self.core_kind;
        let api_addr = self.api_addr.clone();
        let api_secret = self.api_secret.clone();
        let http = self.http.clone();
        let live_connections = Arc::clone(&self.live_connections);
        let tag_labels = Arc::clone(&self.tag_labels);

        tokio::spawn(async move {
            match core_kind {
                CoreKind::SingBox | CoreKind::Mihomo => {
                    let active_conn_count = Arc::new(AtomicUsize::new(0));
                    let auth_total_up = Arc::new(AtomicU64::new(0));
                    let auth_total_down = Arc::new(AtomicU64::new(0));

                    let tx_conn = tx.clone();
                    let addr_conn = api_addr.clone();
                    let secret_conn = api_secret.clone();
                    let http_conn = http.clone();
                    let count_conn = Arc::clone(&active_conn_count);
                    let up_conn = Arc::clone(&auth_total_up);
                    let down_conn = Arc::clone(&auth_total_down);
                    let labels_conn = Arc::clone(&tag_labels);

                    // Connections polling task (2Hz while watched, every 3s otherwise), guaranteed
                    // aborted via Drop guard when parent exits.
                    let _conn_guard = AbortOnDrop(tokio::spawn(async move {
                        let mut ticker = tokio::time::interval(LIVE_CONNECTIONS_POLL);
                        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                        let mut idle_ticks: u32 = 0;
                        loop {
                            ticker.tick().await;
                            if tx_conn.is_closed() {
                                break;
                            }
                            if !live_connections.load(Ordering::Relaxed) {
                                idle_ticks += 1;
                                if idle_ticks < IDLE_CONNECTIONS_POLL_TICKS {
                                    continue;
                                }
                            }
                            idle_ticks = 0;
                            if let Ok((snaps, up_tot, down_tot)) = fetch_clash_connections(
                                &http_conn,
                                &addr_conn,
                                &secret_conn,
                                &labels_conn,
                            )
                            .await
                            {
                                count_conn.store(snaps.len(), Ordering::Relaxed);
                                if up_tot > 0 {
                                    up_conn.fetch_max(up_tot, Ordering::Relaxed);
                                }
                                if down_tot > 0 {
                                    down_conn.fetch_max(down_tot, Ordering::Relaxed);
                                }
                                if tx_conn
                                    .send(TelemetryUpdate::Connections(snaps))
                                    .await
                                    .is_err()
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
                                        total_up = total_up
                                            .saturating_add(parsed.up)
                                            .max(auth_total_up.load(Ordering::Relaxed));
                                        total_down = total_down
                                            .saturating_add(parsed.down)
                                            .max(auth_total_down.load(Ordering::Relaxed));
                                        auth_total_up.fetch_max(total_up, Ordering::Relaxed);
                                        auth_total_down.fetch_max(total_down, Ordering::Relaxed);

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
                    // Real Xray-core gRPC `StatsService/QueryStats` HTTP/2 telemetry poller with
                    // persistent HTTP/2 connection reuse and automatic reconnect!
                    let mut ticker = tokio::time::interval(Duration::from_secs(1));
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    let mut h2_sender: Option<h2::client::SendRequest<Bytes>> = None;
                    let mut prev_totals: Option<(u64, u64)> = None;

                    loop {
                        ticker.tick().await;
                        if tx.is_closed() {
                            break;
                        }

                        if h2_sender.is_none() {
                            h2_sender = connect_xray_h2(&api_addr).await.ok();
                        }

                        let mut current_totals = None;
                        if let Some(sender) = h2_sender.as_mut() {
                            match query_xray_stats_once(sender, &api_addr).await {
                                Ok(t) => current_totals = Some(t),
                                Err(_) => {
                                    h2_sender = None;
                                }
                            }
                        }

                        let (up_rate, down_rate, total_up, total_down) = match current_totals {
                            Some((up, down)) => {
                                let (du, dd) = match prev_totals {
                                    Some((pu, pd)) => {
                                        (up.saturating_sub(pu), down.saturating_sub(pd))
                                    }
                                    None => (0, 0),
                                };
                                prev_totals = Some((up, down));
                                (du, dd, up, down)
                            }
                            None => {
                                let (pu, pd) = prev_totals.unwrap_or((0, 0));
                                (0, 0, pu, pd)
                            }
                        };

                        let tick = TrafficTick {
                            up_bytes_per_sec: up_rate,
                            down_bytes_per_sec: down_rate,
                            total_up_bytes: total_up,
                            total_down_bytes: total_down,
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
                    return Err(AdapterError::Telemetry(coreflow_ir::trf!(
                        "断开连接 {connection_id} 失败: HTTP {}",
                        "Closing connection {connection_id} failed: HTTP {}",
                        resp.status()
                    )));
                }
                Ok(())
            }
            CoreKind::Xray => Err(AdapterError::Unsupported(
                coreflow_ir::i18n::tr(
                    "Xray-core 不支持按连接主动断开 API，请切换至 sing-box 或 Mihomo",
                    "Xray-core cannot close individual connections; switch to sing-box or Mihomo",
                )
                .to_string(),
            )),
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
                    return Err(AdapterError::Telemetry(coreflow_ir::trf!(
                        "断开全部连接失败: HTTP {}",
                        "Closing all connections failed: HTTP {}",
                        resp.status()
                    )));
                }
                Ok(())
            }
            CoreKind::Xray => Err(AdapterError::Unsupported(
                coreflow_ir::i18n::tr(
                    "Xray-core 不支持批量断开活跃连接 API，请切换至 sing-box 或 Mihomo",
                    "Xray-core cannot close all connections; switch to sing-box or Mihomo",
                )
                .to_string(),
            )),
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
                    return Err(AdapterError::Telemetry(coreflow_ir::trf!(
                        "热切换策略组 {selector_tag} -> {target_tag} 返回 HTTP {}",
                        "Switching group {selector_tag} -> {target_tag} returned HTTP {}",
                        resp.status()
                    )));
                }
                Ok(())
            }
            CoreKind::Xray => Err(AdapterError::Unsupported(
                coreflow_ir::i18n::tr(
                    "Xray-core 不支持 Clash selector 热切换 API",
                    "Xray-core does not support the Clash selector switch API",
                )
                .to_string(),
            )),
        }
    }

    /// Switches the sing-box / Mihomo Clash mode (`PATCH /configs {"mode"}`) without a restart.
    pub async fn set_mode(&self, mode: &str) -> Result<()> {
        match self.core_kind {
            CoreKind::SingBox | CoreKind::Mihomo => {
                let url = format!("http://{}/configs", self.api_addr);
                let mut req = self
                    .http
                    .patch(&url)
                    .json(&serde_json::json!({ "mode": mode }));
                if !self.api_secret.is_empty() {
                    req = req.bearer_auth(&self.api_secret);
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|e| AdapterError::Telemetry(e.to_string()))?;
                if !resp.status().is_success() {
                    return Err(AdapterError::Telemetry(coreflow_ir::trf!(
                        "热切换路由模式 {mode} 返回 HTTP {}",
                        "Switching routing mode {mode} returned HTTP {}",
                        resp.status()
                    )));
                }
                Ok(())
            }
            CoreKind::Xray => Err(AdapterError::Unsupported(
                coreflow_ir::i18n::tr(
                    "Xray-core 不支持 Clash 模式热切换 API",
                    "Xray-core does not support the Clash mode switch API",
                )
                .to_string(),
            )),
        }
    }

    /// Reads the Clash mode currently active in the core (`GET /configs`).
    pub async fn current_mode(&self) -> Result<String> {
        let url = format!("http://{}/configs", self.api_addr);
        let mut req = self.http.get(&url);
        if !self.api_secret.is_empty() {
            req = req.bearer_auth(&self.api_secret);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AdapterError::Telemetry(e.to_string()))?;
        let bytes = read_http_body_capped(resp, MAX_ERROR_BODY_BYTES * 8).await?;
        let val: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| AdapterError::Telemetry(e.to_string()))?;
        Ok(val["mode"].as_str().unwrap_or_default().to_string())
    }

    /// Applies selector choices and the Clash mode in one go, retrying while the controller is
    /// still starting up (the Clash API listener comes up slightly after the inbounds) and failing
    /// fast on permanent HTTP auth/selector errors (`400`/`401`/`403`/`404`) or `Unsupported`.
    pub async fn apply_runtime_selections(
        &self,
        plan: &crate::RuntimeSelections,
        startup_grace: Duration,
    ) -> Result<()> {
        let deadline = tokio::time::Instant::now() + startup_grace;
        let mut pending_selections = plan.selections.clone();
        let mut pending_mode = plan.mode.clone();
        loop {
            let mut last_err = None;
            let mut remaining = Vec::new();
            for (selector, target) in pending_selections {
                if let Err(err) = self.select_proxy(&selector, &target).await {
                    if is_permanent_selection_error(&err) {
                        return Err(err);
                    }
                    last_err = Some(err);
                    remaining.push((selector, target));
                }
            }
            pending_selections = remaining;
            if let Some(mode) = pending_mode.take()
                && let Err(err) = self.set_mode(&mode).await
            {
                if is_permanent_selection_error(&err) {
                    return Err(err);
                }
                last_err = Some(err);
                pending_mode = Some(mode);
            }
            match last_err {
                None => return Ok(()),
                Some(err) if tokio::time::Instant::now() >= deadline => return Err(err),
                Some(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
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
                    return Err(AdapterError::Telemetry(coreflow_ir::trf!(
                        "Mihomo 配置热重载返回 HTTP {}",
                        "Mihomo configuration reload returned HTTP {}",
                        resp.status()
                    )));
                }
                Ok(())
            }
            _ => Err(AdapterError::Unsupported(
                coreflow_ir::i18n::tr(
                    "当前内核不支持 PUT /configs 原地热重载",
                    "This core does not support in-place reload via PUT /configs",
                )
                .to_string(),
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
                    let body_bytes = read_http_body_capped(resp, MAX_ERROR_BODY_BYTES)
                        .await
                        .unwrap_or_default();
                    let body = String::from_utf8_lossy(&body_bytes);
                    return Err(AdapterError::Telemetry(if body.trim().is_empty() {
                        format!("HTTP {status}")
                    } else {
                        coreflow_ir::sanitize_log_line(body.trim())
                    }));
                }
                let body_bytes = read_http_body_capped(resp, MAX_ERROR_BODY_BYTES).await?;
                let json: serde_json::Value = serde_json::from_slice(&body_bytes)
                    .map_err(|e| AdapterError::Telemetry(e.to_string()))?;
                json.get("delay")
                    .and_then(|v| v.as_u64())
                    .filter(|&d| d > 0)
                    .map(|d| d.min(u32::MAX as u64) as u32)
                    .ok_or_else(|| {
                        AdapterError::Telemetry(
                            coreflow_ir::i18n::tr(
                                "测速返回无有效延迟",
                                "The latency test returned no valid delay",
                            )
                            .to_string(),
                        )
                    })
            }
            CoreKind::Xray => Err(AdapterError::Unsupported(
                coreflow_ir::i18n::tr(
                    "Xray-core 不支持 Clash /delay 接口",
                    "Xray-core does not support the Clash /delay API",
                )
                .to_string(),
            )),
        }
    }
}

fn is_permanent_selection_error(err: &AdapterError) -> bool {
    match err {
        AdapterError::Unsupported(_) => true,
        AdapterError::Telemetry(msg) => {
            msg.contains("HTTP 400")
                || msg.contains("HTTP 401")
                || msg.contains("HTTP 403")
                || msg.contains("HTTP 404")
        }
        _ => false,
    }
}

async fn read_http_body_capped(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        AdapterError::Telemetry(coreflow_ir::trf!(
            "读取控制器响应失败: {e}",
            "Failed to read the controller response: {e}"
        ))
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AdapterError::Telemetry(coreflow_ir::trf!(
                "控制器响应体超过安全上限 ({max_bytes} bytes)",
                "The controller response exceeds the safety limit ({max_bytes} bytes)"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

// ─── Xray-core gRPC `StatsService/QueryStats` HTTP/2 Cleartext Client ────────

async fn connect_xray_h2(api_addr: &str) -> Result<h2::client::SendRequest<Bytes>> {
    let stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(api_addr))
        .await
        .map_err(|_| {
            AdapterError::Telemetry(coreflow_ir::trf!(
                "连接 Xray StatsService 超时 ({api_addr})",
                "Connecting to Xray StatsService timed out ({api_addr})"
            ))
        })?
        .map_err(|e| {
            AdapterError::Telemetry(coreflow_ir::trf!(
                "连接 Xray StatsService 失败 ({api_addr}): {e}",
                "Connecting to Xray StatsService failed ({api_addr}): {e}"
            ))
        })?;
    let _ = stream.set_nodelay(true);

    let (sender, conn) =
        tokio::time::timeout(Duration::from_secs(2), h2::client::handshake(stream))
            .await
            .map_err(|_| {
                AdapterError::Telemetry(
                    coreflow_ir::i18n::tr(
                        "Xray HTTP/2 握手超时",
                        "Xray HTTP/2 handshake timed out",
                    )
                    .to_string(),
                )
            })?
            .map_err(|e| {
                AdapterError::Telemetry(coreflow_ir::trf!(
                    "Xray HTTP/2 握手失败: {e}",
                    "Xray HTTP/2 handshake failed: {e}"
                ))
            })?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    Ok(sender)
}

async fn query_xray_stats_once(
    sender: &mut h2::client::SendRequest<Bytes>,
    api_addr: &str,
) -> Result<(u64, u64)> {
    let mut ready = tokio::time::timeout(Duration::from_secs(2), sender.clone().ready())
        .await
        .map_err(|_| {
            AdapterError::Telemetry(
                coreflow_ir::i18n::tr(
                    "Xray HTTP/2 流就绪等待超时",
                    "Timed out waiting for the Xray HTTP/2 stream",
                )
                .to_string(),
            )
        })?
        .map_err(|e| {
            AdapterError::Telemetry(coreflow_ir::trf!(
                "Xray HTTP/2 连接已断开: {e}",
                "Xray HTTP/2 connection closed: {e}"
            ))
        })?;

    let uri = format!("http://{api_addr}/xray.app.stats.command.StatsService/QueryStats");
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header(http::header::CONTENT_TYPE, "application/grpc+proto")
        .header(http::header::TE, "trailers")
        .header("grpc-accept-encoding", "identity")
        .body(())
        .map_err(|e| {
            AdapterError::Telemetry(coreflow_ir::trf!(
                "构造 gRPC 请求失败: {e}",
                "Failed to build the gRPC request: {e}"
            ))
        })?;

    let (resp_fut, mut send_stream) = ready.send_request(req, false).map_err(|e| {
        AdapterError::Telemetry(coreflow_ir::trf!(
            "发送 Xray gRPC 请求头失败: {e}",
            "Failed to send Xray gRPC headers: {e}"
        ))
    })?;

    // Empty proto3 `QueryStatsRequest { pattern: "", reset: false }` -> 5-byte gRPC frame `[0, 0, 0, 0, 0]`.
    send_stream
        .send_data(Bytes::from_static(&[0u8, 0, 0, 0, 0]), true)
        .map_err(|e| {
            AdapterError::Telemetry(coreflow_ir::trf!(
                "发送 Xray gRPC 请求体失败: {e}",
                "Failed to send the Xray gRPC body: {e}"
            ))
        })?;

    let resp = tokio::time::timeout(Duration::from_secs(3), resp_fut)
        .await
        .map_err(|_| {
            AdapterError::Telemetry(
                coreflow_ir::i18n::tr(
                    "等待 Xray StatsService 响应超时",
                    "Timed out waiting for Xray StatsService",
                )
                .to_string(),
            )
        })?
        .map_err(|e| {
            AdapterError::Telemetry(coreflow_ir::trf!(
                "Xray StatsService 响应错误: {e}",
                "Xray StatsService response error: {e}"
            ))
        })?;

    if !resp.status().is_success() {
        return Err(AdapterError::Telemetry(coreflow_ir::trf!(
            "Xray StatsService 返回 HTTP {}",
            "Xray StatsService returned HTTP {}",
            resp.status()
        )));
    }
    if let Some(gs) = resp
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        && gs.trim() != "0"
    {
        return Err(AdapterError::Telemetry(coreflow_ir::trf!(
            "Xray StatsService 返回 gRPC 状态码 {gs}",
            "Xray StatsService returned gRPC status {gs}"
        )));
    }

    let mut body = resp.into_body();
    let mut raw_buf = Vec::new();
    while let Some(chunk_res) = tokio::time::timeout(Duration::from_secs(3), body.data())
        .await
        .map_err(|_| {
            AdapterError::Telemetry(
                coreflow_ir::i18n::tr(
                    "读取 Xray StatsService 数据超时",
                    "Reading Xray StatsService data timed out",
                )
                .to_string(),
            )
        })?
    {
        let chunk = chunk_res.map_err(|e| {
            AdapterError::Telemetry(coreflow_ir::trf!(
                "读取 Xray gRPC 数据帧失败: {e}",
                "Failed to read an Xray gRPC data frame: {e}"
            ))
        })?;
        let _ = body.flow_control().release_capacity(chunk.len());
        if raw_buf.len().saturating_add(chunk.len()) > MAX_XRAY_STATS_BODY_BYTES {
            return Err(AdapterError::Telemetry(
                coreflow_ir::i18n::tr(
                    "Xray StatsService 响应超过 4 MiB 安全上限",
                    "The Xray StatsService response exceeds the 4 MiB safety limit",
                )
                .to_string(),
            ));
        }
        raw_buf.extend_from_slice(&chunk);
    }

    if let Ok(Some(trailers)) = body.trailers().await
        && let Some(gs) = trailers.get("grpc-status").and_then(|v| v.to_str().ok())
        && gs.trim() != "0"
    {
        return Err(AdapterError::Telemetry(coreflow_ir::trf!(
            "Xray StatsService trailers 返回 gRPC 状态码 {gs}",
            "Xray StatsService trailers returned gRPC status {gs}"
        )));
    }

    parse_xray_grpc_stats_frames(&raw_buf)
}

fn parse_xray_grpc_stats_frames(mut buf: &[u8]) -> Result<(u64, u64)> {
    let mut inbound_up: u64 = 0;
    let mut inbound_down: u64 = 0;
    let mut outbound_up: u64 = 0;
    let mut outbound_down: u64 = 0;

    while !buf.is_empty() {
        if buf.len() < 5 {
            return Err(AdapterError::Telemetry(
                coreflow_ir::i18n::tr(
                    "Xray gRPC 响应帧头截断 (<5 bytes)",
                    "Truncated Xray gRPC frame header (<5 bytes)",
                )
                .to_string(),
            ));
        }
        let compressed = buf[0];
        if compressed != 0 {
            return Err(AdapterError::Telemetry(
                coreflow_ir::i18n::tr(
                    "Xray gRPC 响应使用了未协商的压缩编码",
                    "The Xray gRPC response uses unnegotiated compression",
                )
                .to_string(),
            ));
        }
        let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        buf = &buf[5..];
        if buf.len() < msg_len {
            return Err(AdapterError::Telemetry(
                coreflow_ir::i18n::tr(
                    "Xray gRPC 响应消息长度与帧头不匹配",
                    "Xray gRPC message length does not match the frame header",
                )
                .to_string(),
            ));
        }
        let msg = &buf[..msg_len];
        buf = &buf[msg_len..];

        parse_query_stats_response_proto(
            msg,
            &mut inbound_up,
            &mut inbound_down,
            &mut outbound_up,
            &mut outbound_down,
        )?;
    }

    if inbound_up > 0 || inbound_down > 0 {
        Ok((inbound_up, inbound_down))
    } else {
        Ok((outbound_up, outbound_down))
    }
}

fn parse_query_stats_response_proto(
    mut msg: &[u8],
    inbound_up: &mut u64,
    inbound_down: &mut u64,
    outbound_up: &mut u64,
    outbound_down: &mut u64,
) -> Result<()> {
    while !msg.is_empty() {
        let (key, rest) = decode_varint(msg)?;
        let field_num = key >> 3;
        let wire_type = key & 0x07;
        msg = rest;

        if field_num == 1 && wire_type == 2 {
            let (sub_len, rest2) = decode_varint(msg)?;
            let sub_len = sub_len as usize;
            if rest2.len() < sub_len {
                return Err(AdapterError::Telemetry(
                    coreflow_ir::i18n::tr("Xray Stat 子消息截断", "Truncated Xray Stat message")
                        .to_string(),
                ));
            }
            let (name, val) = parse_stat_entry_proto(&rest2[..sub_len])?;
            msg = &rest2[sub_len..];
            if val > 0 {
                let v = val as u64;
                let parts: Vec<&str> = name.split(">>>").collect();
                if parts.len() == 4 && parts[2] == "traffic" {
                    let scope = parts[0];
                    let tag = parts[1];
                    let dir = parts[3];
                    if scope == "inbound" && tag != "api-in" && tag != "dns-in" {
                        if dir == "uplink" {
                            *inbound_up = inbound_up.saturating_add(v);
                        } else if dir == "downlink" {
                            *inbound_down = inbound_down.saturating_add(v);
                        }
                    } else if scope == "outbound"
                        && tag != "api"
                        && tag != "dns-out"
                        && tag != "block"
                    {
                        if dir == "uplink" {
                            *outbound_up = outbound_up.saturating_add(v);
                        } else if dir == "downlink" {
                            *outbound_down = outbound_down.saturating_add(v);
                        }
                    }
                }
            }
        } else {
            msg = skip_proto_field(msg, wire_type)?;
        }
    }
    Ok(())
}

fn parse_stat_entry_proto(mut sub: &[u8]) -> Result<(&str, i64)> {
    let mut name = "";
    let mut value: i64 = 0;
    while !sub.is_empty() {
        let (key, rest) = decode_varint(sub)?;
        let field_num = key >> 3;
        let wire_type = key & 0x07;
        sub = rest;
        match (field_num, wire_type) {
            (1, 2) => {
                let (slen, rest2) = decode_varint(sub)?;
                let slen = slen as usize;
                if rest2.len() < slen {
                    return Err(AdapterError::Telemetry(
                        coreflow_ir::i18n::tr("Xray Stat.name 截断", "Truncated Xray Stat.name")
                            .to_string(),
                    ));
                }
                name = std::str::from_utf8(&rest2[..slen]).unwrap_or("");
                sub = &rest2[slen..];
            }
            (2, 0) => {
                let (v, rest2) = decode_varint(sub)?;
                value = v as i64;
                sub = rest2;
            }
            _ => {
                sub = skip_proto_field(sub, wire_type)?;
            }
        }
    }
    Ok((name, value))
}

fn decode_varint(buf: &[u8]) -> Result<(u64, &[u8])> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    for (idx, &byte) in buf.iter().enumerate() {
        if shift >= 64 {
            return Err(AdapterError::Telemetry(
                coreflow_ir::i18n::tr("Protobuf varint 溢出", "Protobuf varint overflow")
                    .to_string(),
            ));
        }
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok((result, &buf[idx + 1..]));
        }
        shift += 7;
    }
    Err(AdapterError::Telemetry(
        coreflow_ir::i18n::tr("Protobuf varint 截断", "Truncated protobuf varint").to_string(),
    ))
}

fn skip_proto_field(buf: &[u8], wire_type: u64) -> Result<&[u8]> {
    match wire_type {
        0 => Ok(decode_varint(buf)?.1),
        1 => buf.get(8..).ok_or_else(|| {
            AdapterError::Telemetry(
                coreflow_ir::i18n::tr("Protobuf fixed64 截断", "Truncated protobuf fixed64")
                    .to_string(),
            )
        }),
        2 => {
            let (len, rest) = decode_varint(buf)?;
            rest.get(len as usize..).ok_or_else(|| {
                AdapterError::Telemetry(
                    coreflow_ir::i18n::tr("Protobuf bytes 截断", "Truncated protobuf bytes")
                        .to_string(),
                )
            })
        }
        5 => buf.get(4..).ok_or_else(|| {
            AdapterError::Telemetry(
                coreflow_ir::i18n::tr("Protobuf fixed32 截断", "Truncated protobuf fixed32")
                    .to_string(),
            )
        }),
        other => Err(AdapterError::Telemetry(coreflow_ir::trf!(
            "未知 Protobuf wire_type: {other}",
            "Unknown protobuf wire_type: {other}"
        ))),
    }
}

#[derive(Debug, Deserialize)]
struct ClashTrafficFrame {
    up: u64,
    down: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClashConnectionsResp {
    #[serde(default)]
    download_total: u64,
    #[serde(default)]
    upload_total: u64,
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
    tag_labels: &RwLock<HashMap<String, String>>,
) -> Result<(Vec<ConnectionSnapshot>, u64, u64)> {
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
        return Err(AdapterError::Telemetry(coreflow_ir::trf!(
            "拉取连接列表返回 HTTP {}",
            "Fetching the connection list returned HTTP {}",
            resp.status()
        )));
    }
    let body_bytes = read_http_body_capped(resp, MAX_CONNECTIONS_BODY_BYTES).await?;
    let parsed: ClashConnectionsResp =
        serde_json::from_slice(&body_bytes).map_err(|e| AdapterError::Telemetry(e.to_string()))?;

    let labels = tag_labels.read();
    let snapshots = parsed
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
                    .rsplit(['/', '\\'])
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

            let outbound_label = item
                .chains
                .first()
                .map(|raw_tag| {
                    labels
                        .get(raw_tag)
                        .cloned()
                        .unwrap_or_else(|| raw_tag.clone())
                })
                .unwrap_or_else(|| "direct".to_string());

            ConnectionSnapshot {
                id: item.id,
                pid: None,
                app_name,
                bundle_id: None,
                network: item.metadata.network,
                target_host,
                target_port,
                matched_rule: item.rule,
                outbound_label,
                capture_mode: item.metadata.inbound_type,
                up_bytes: item.upload,
                down_bytes: item.download,
                started_at,
            }
        })
        .collect();

    Ok((snapshots, parsed.upload_total, parsed.download_total))
}
