use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use coreflow_ir::{NodeId, ProbeResult};
use futures::future::join_all;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use url::Url;

/// Runs concurrent TCPing handshakes across multiple standalone nodes with bounded concurrency.
pub async fn probe_tcping_batch(
    targets: Vec<(NodeId, String, u16)>,
    concurrency: usize,
    timeout: Duration,
) -> Vec<ProbeResult> {
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let tasks = targets.into_iter().map(|(node_id, host, port)| {
        let sem = Arc::clone(&sem);
        async move {
            let _permit = sem.acquire_owned().await.ok();
            let started = Instant::now();
            // Tuple `(host, port)` natively supports both IPv4, IPv6, and domain names.
            match tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port))).await {
                Ok(Ok(_stream)) => ProbeResult {
                    node_id: Some(node_id),
                    chain_id: None,
                    tcping_ms: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
                    http204_ms: None,
                    error: None,
                    checked_at: Utc::now(),
                },
                Ok(Err(err)) => ProbeResult {
                    node_id: Some(node_id),
                    chain_id: None,
                    tcping_ms: None,
                    http204_ms: None,
                    error: Some(format!("TCP 连接失败: {err}")),
                    checked_at: Utc::now(),
                },
                Err(_) => ProbeResult {
                    node_id: Some(node_id),
                    chain_id: None,
                    tcping_ms: None,
                    http204_ms: None,
                    error: Some("TCPing 超时".to_string()),
                    checked_at: Utc::now(),
                },
            }
        }
    });
    join_all(tasks).await
}

/// Measures true end-to-end proxy latency via HTTP 204 through a local SOCKS5 endpoint.
pub async fn probe_http204_via_socks5(
    socks5_url: &str,
    test_url: &str,
    timeout: Duration,
) -> Result<u32, String> {
    let parsed_test = Url::parse(test_url.trim())
        .map_err(|e| format!("测速 URL 无效: {e}"))?;
    if !matches!(parsed_test.scheme(), "http" | "https") {
        return Err(format!("测速 URL 协议不受支持: {}", parsed_test.scheme()));
    }

    // Upgrade `socks5://` to `socks5h://` so DNS resolves remotely through the proxy (prevents DNS leaks).
    let normalized_proxy = if let Some(rest) = socks5_url.trim().strip_prefix("socks5://") {
        format!("socks5h://{rest}")
    } else {
        socks5_url.trim().to_string()
    };

    let proxy =
        reqwest::Proxy::all(&normalized_proxy).map_err(|e| format!("代理地址无效: {e}"))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(5)))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("创建测速客户端失败: {e}"))?;

    let started = Instant::now();
    let resp = client
        .get(parsed_test)
        .send()
        .await
        .map_err(|e| format!("代理请求失败: {e}"))?;

    let code = resp.status().as_u16();
    if (200..400).contains(&code) {
        Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
    } else {
        Err(format!("非预期 HTTP 状态码: {}", resp.status()))
    }
}
