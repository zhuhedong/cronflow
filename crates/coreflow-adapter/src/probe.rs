use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use coreflow_ir::{NodeId, ProbeResult, ProtocolConfig, StandaloneNode};
use futures::stream::{FuturesUnordered, StreamExt};
use parking_lot::Mutex;
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::Semaphore;
use url::Url;

const MAX_CACHED_PROBE_CLIENTS: usize = 32;

fn cached_probe_client(
    normalized_proxy: &str,
    connect_timeout_ms: u64,
) -> Result<reqwest::Client, String> {
    static CACHE: OnceLock<Mutex<HashMap<(String, u64), reqwest::Client>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (normalized_proxy.to_string(), connect_timeout_ms);
    if let Some(existing) = cache.lock().get(&key).cloned() {
        return Ok(existing);
    }

    let proxy = reqwest::Proxy::all(normalized_proxy)
        .map_err(|e| coreflow_ir::trf!("代理地址无效: {e}", "Invalid proxy address: {e}"))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .connect_timeout(Duration::from_millis(connect_timeout_ms.max(200)))
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(8)
        .build()
        .map_err(|e| {
            coreflow_ir::trf!(
                "创建测速客户端失败: {e}",
                "Failed to create the latency test client: {e}"
            )
        })?;

    let mut guard = cache.lock();
    if guard.len() >= MAX_CACHED_PROBE_CLIENTS {
        guard.clear();
    }
    guard.insert(key, client.clone());
    Ok(client)
}

/// Returns `true` when `node`'s transport accepts TCP SYN handshakes (excludes pure UDP/QUIC
/// protocols such as Hysteria2, Hysteria v1, TUIC v5, WireGuard, and UDP Mieru where TCPing
/// produces 100% false-negative timeouts and should use HTTP-204 / `/delay` instead).
pub fn node_supports_tcping(node: &StandaloneNode) -> bool {
    match &node.protocol {
        ProtocolConfig::Hysteria2(_)
        | ProtocolConfig::Hysteria(_)
        | ProtocolConfig::TuicV5(_)
        | ProtocolConfig::WireGuard(_) => false,
        ProtocolConfig::Mieru(cfg) => !cfg.transport.trim().eq_ignore_ascii_case("UDP"),
        _ => true,
    }
}

/// Runs concurrent TCPing handshakes across multiple standalone nodes with bounded concurrency,
/// measuring pure TCP SYN -> SYN-ACK RTT (excluding DNS `getaddrinfo` queue time).
pub async fn probe_tcping_batch(
    targets: Vec<(NodeId, String, u16)>,
    concurrency: usize,
    timeout: Duration,
) -> Vec<ProbeResult> {
    let total = targets.len();
    if total == 0 {
        return Vec::new();
    }
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut futs = FuturesUnordered::new();

    for (idx, (node_id, host, port)) in targets.into_iter().enumerate() {
        let sem = Arc::clone(&sem);
        futs.push(async move {
            let _permit = sem.acquire_owned().await.ok();
            let deadline = tokio::time::Instant::now() + timeout;

            let resolved =
                match tokio::time::timeout_at(deadline, lookup_host((host.as_str(), port))).await {
                    Ok(Ok(mut addrs)) => match addrs.next() {
                        Some(addr) => Ok(addr),
                        None => Err(coreflow_ir::trf!(
                            "DNS 未返回有效地址 ({host})",
                            "DNS returned no valid address ({host})"
                        )),
                    },
                    Ok(Err(err)) => Err(coreflow_ir::trf!(
                        "DNS 解析失败 ({host}): {err}",
                        "DNS resolution failed ({host}): {err}"
                    )),
                    Err(_) => Err(coreflow_ir::i18n::tr(
                        "DNS 解析超时",
                        "DNS resolution timed out",
                    )
                    .to_string()),
                };

            let res = match resolved {
                Ok(sock_addr) => {
                    // Measure pure TCP SYN -> SYN-ACK handshake latency after DNS resolution completes.
                    let tcp_started = Instant::now();
                    match tokio::time::timeout_at(deadline, TcpStream::connect(sock_addr)).await {
                        Ok(Ok(_stream)) => ProbeResult {
                            node_id: Some(node_id),
                            chain_id: None,
                            tcping_ms: Some(
                                tcp_started.elapsed().as_millis().min(u32::MAX as u128) as u32,
                            ),
                            http204_ms: None,
                            error: None,
                            checked_at: Utc::now(),
                        },
                        Ok(Err(err)) => ProbeResult {
                            node_id: Some(node_id),
                            chain_id: None,
                            tcping_ms: None,
                            http204_ms: None,
                            error: Some(coreflow_ir::trf!(
                                "TCP 连接失败: {err}",
                                "TCP connect failed: {err}"
                            )),
                            checked_at: Utc::now(),
                        },
                        Err(_) => ProbeResult {
                            node_id: Some(node_id),
                            chain_id: None,
                            tcping_ms: None,
                            http204_ms: None,
                            error: Some(
                                coreflow_ir::i18n::tr("TCPing 超时", "TCPing timed out")
                                    .to_string(),
                            ),
                            checked_at: Utc::now(),
                        },
                    }
                }
                Err(dns_err) => ProbeResult {
                    node_id: Some(node_id),
                    chain_id: None,
                    tcping_ms: None,
                    http204_ms: None,
                    error: Some(dns_err),
                    checked_at: Utc::now(),
                },
            };
            (idx, res)
        });
    }

    let mut ordered: Vec<Option<ProbeResult>> = vec![None; total];
    while let Some((idx, res)) = futs.next().await {
        ordered[idx] = Some(res);
    }
    ordered.into_iter().flatten().collect()
}

/// Measures true end-to-end proxy latency via HTTP 204 through a local SOCKS5 endpoint,
/// reusing pooled `reqwest::Client` TLS state across probes.
pub async fn probe_http204_via_socks5(
    socks5_url: &str,
    test_url: &str,
    timeout: Duration,
) -> Result<u32, String> {
    let parsed_test = Url::parse(test_url.trim())
        .map_err(|e| coreflow_ir::trf!("测速 URL 无效: {e}", "Invalid test URL: {e}"))?;
    if !matches!(parsed_test.scheme(), "http" | "https") {
        return Err(coreflow_ir::trf!(
            "测速 URL 协议不受支持: {}",
            "Unsupported test URL scheme: {}",
            parsed_test.scheme()
        ));
    }

    // Upgrade `socks5://` to `socks5h://` so DNS resolves remotely through the proxy (prevents DNS leaks).
    let normalized_proxy = if let Some(rest) = socks5_url.trim().strip_prefix("socks5://") {
        format!("socks5h://{rest}")
    } else {
        socks5_url.trim().to_string()
    };

    let connect_ms = timeout
        .min(Duration::from_secs(5))
        .as_millis()
        .min(u64::MAX as u128) as u64;
    let client = cached_probe_client(&normalized_proxy, connect_ms)?;

    let started = Instant::now();
    let resp = client
        .get(parsed_test)
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| coreflow_ir::trf!("代理请求失败: {e}", "Proxy request failed: {e}"))?;

    let code = resp.status().as_u16();
    if (200..400).contains(&code) {
        Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
    } else {
        Err(coreflow_ir::trf!(
            "非预期 HTTP 状态码: {}",
            "Unexpected HTTP status: {}",
            resp.status()
        ))
    }
}

/// Runs concurrent HTTP-204 end-to-end latency probes across `(NodeId, socks5_url)` pairs with
/// bounded `Semaphore` concurrency and shared TLS client pooling.
pub async fn probe_http204_batch(
    targets: Vec<(NodeId, String)>,
    test_url: &str,
    concurrency: usize,
    timeout: Duration,
) -> Vec<ProbeResult> {
    let total = targets.len();
    if total == 0 {
        return Vec::new();
    }
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let test_url_owned = test_url.to_string();
    let mut futs = FuturesUnordered::new();

    for (idx, (node_id, socks5_url)) in targets.into_iter().enumerate() {
        let sem = Arc::clone(&sem);
        let url_clone = test_url_owned.clone();
        futs.push(async move {
            let _permit = sem.acquire_owned().await.ok();
            let res = match probe_http204_via_socks5(&socks5_url, &url_clone, timeout).await {
                Ok(ms) => ProbeResult {
                    node_id: Some(node_id),
                    chain_id: None,
                    tcping_ms: None,
                    http204_ms: Some(ms),
                    error: None,
                    checked_at: Utc::now(),
                },
                Err(err) => ProbeResult {
                    node_id: Some(node_id),
                    chain_id: None,
                    tcping_ms: None,
                    http204_ms: None,
                    error: Some(err),
                    checked_at: Utc::now(),
                },
            };
            (idx, res)
        });
    }

    let mut ordered: Vec<Option<ProbeResult>> = vec![None; total];
    while let Some((idx, res)) = futs.next().await {
        ordered[idx] = Some(res);
    }
    ordered.into_iter().flatten().collect()
}
