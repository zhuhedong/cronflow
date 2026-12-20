use std::collections::BTreeSet;
#[cfg(not(unix))]
use std::net::UdpSocket;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use futures::future::join_all;
use serde::{Deserialize, Serialize};

const INTEL_TIMEOUT: Duration = Duration::from_secs(6);
const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

/// Unlock availability classification for an AI or streaming platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RawUnlockStatus {
    Unlocked,
    Restricted,
    Failed,
}

impl RawUnlockStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unlocked => "Unlocked",
            Self::Restricted => "Restricted",
            Self::Failed => "Failed",
        }
    }
}

/// Result of probing a single AI or streaming service through the outbound proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawServiceCheck {
    pub name: String,
    pub status: RawUnlockStatus,
    pub region: Option<String>,
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub detail: Option<String>,
}

/// Comprehensive outbound IP quality, Geo/ASN attribution, intranet interface discovery,
/// and 7-service AI/streaming unlock report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawIpIntelReport {
    pub exit_ipv4: Option<String>,
    pub exit_ipv6: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub isp: Option<String>,
    pub is_hosting: Option<bool>,
    pub is_proxy: Option<bool>,
    pub risk_hint: String,
    pub intranet_ips: Vec<String>,
    pub services: Vec<RawServiceCheck>,
    pub checked_at: DateTime<Utc>,
}

/// Builds a `reqwest::Client` routed via `socks5h://127.0.0.1:{mixed_port}` when `mixed_port > 0`,
/// or direct when `mixed_port == 0`.
pub fn build_intel_client(
    mixed_port: u16,
    follow_redirects: bool,
) -> Result<reqwest::Client, String> {
    let redirect_policy = if follow_redirects {
        reqwest::redirect::Policy::limited(6)
    } else {
        reqwest::redirect::Policy::none()
    };

    let mut builder = reqwest::Client::builder()
        .timeout(INTEL_TIMEOUT)
        .connect_timeout(Duration::from_secs(4))
        .user_agent(BROWSER_UA)
        .redirect(redirect_policy);

    if mixed_port > 0 {
        let proxy_url = format!("socks5h://127.0.0.1:{mixed_port}");
        let proxy = reqwest::Proxy::all(&proxy_url).map_err(|e| {
            coreflow_ir::trf!(
                "构造 SOCKS5h 代理客户端失败 ({proxy_url}): {e}",
                "Failed to build the SOCKS5h proxy client ({proxy_url}): {e}"
            )
        })?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }

    builder.build().map_err(|e| {
        coreflow_ir::trf!(
            "初始化 IP 探测 HTTP 客户端失败: {e}",
            "Failed to initialize the IP probe HTTP client: {e}"
        )
    })
}

/// Runs outbound IP Geo/ASN/Risk lookup, IPv6 reachability probe, local intranet IP discovery,
/// and 7 concurrent AI & streaming service unlock probes strictly through `127.0.0.1:{mixed_port}`.
pub async fn probe_ip_intel(mixed_port: u16) -> Result<RawIpIntelReport, String> {
    if mixed_port == 0 {
        return Err(
            coreflow_ir::i18n::tr("安全拦截：代理 mixed_port 不能为 0（拒绝无代理直连探测，防止泄露真实出口 IP）", "Blocked: the proxy mixed_port cannot be 0 (refusing a direct probe that would reveal the real exit IP)")
                .to_string(),
        );
    }
    probe_ip_intel_internal(mixed_port).await
}

/// Explicitly probes host-direct exit IP & unlock status without a local proxy (opt-in only).
pub async fn probe_ip_intel_direct() -> Result<RawIpIntelReport, String> {
    probe_ip_intel_internal(0).await
}

async fn probe_ip_intel_internal(mixed_port: u16) -> Result<RawIpIntelReport, String> {
    let client = build_intel_client(mixed_port, true)?;
    let no_redirect_client = build_intel_client(mixed_port, false)?;
    let intranet_ips = discover_intranet_ips();

    let service_futures = vec![
        probe_service_boxed("OpenAI / ChatGPT", probe_openai(&client)),
        probe_service_boxed("Claude AI", probe_claude(&client)),
        probe_service_boxed("Google Gemini", probe_gemini(&client)),
        probe_service_boxed("Netflix", probe_netflix(&no_redirect_client, &client)),
        probe_service_boxed("YouTube Premium", probe_youtube_premium(&client)),
        probe_service_boxed("Disney+", probe_disney_plus(&no_redirect_client)),
        probe_service_boxed("TikTok", probe_tiktok(&client)),
    ];

    let (geo_info, ipv6_check, services) = tokio::join!(
        fetch_geo_intel(&client),
        fetch_exit_ipv6(&client),
        join_all(service_futures),
    );

    let ipv4_fallback = if geo_info.exit_ipv4.is_none() {
        fetch_exit_ipv4_fallback(&client).await
    } else {
        None
    };

    let mut exit_ipv4 = geo_info.exit_ipv4.or(ipv4_fallback);
    let mut exit_ipv6 = ipv6_check.or(geo_info.exit_ipv6);

    // Ensure IPv4 / IPv6 slots hold matching address families.
    if let Some(ref ip) = exit_ipv4
        && ip.parse::<Ipv6Addr>().is_ok()
    {
        if exit_ipv6.is_none() {
            exit_ipv6 = exit_ipv4.take();
        } else {
            exit_ipv4 = None;
        }
    }
    if let Some(ref ip) = exit_ipv6
        && ip.parse::<Ipv4Addr>().is_ok()
    {
        if exit_ipv4.is_none() {
            exit_ipv4 = exit_ipv6.take();
        } else {
            exit_ipv6 = None;
        }
    }

    let is_hosting = geo_info.is_hosting.or_else(|| {
        infer_hosting_from_org(
            geo_info.asn.as_deref().unwrap_or(""),
            geo_info.isp.as_deref().unwrap_or(""),
        )
    });

    let risk_hint = classify_risk_hint(
        exit_ipv4.is_some() || exit_ipv6.is_some(),
        is_hosting,
        geo_info.is_proxy,
    );

    Ok(RawIpIntelReport {
        exit_ipv4,
        exit_ipv6,
        country: geo_info.country,
        region: geo_info.region,
        city: geo_info.city,
        asn: geo_info.asn,
        isp: geo_info.isp,
        is_hosting,
        is_proxy: geo_info.is_proxy,
        risk_hint,
        intranet_ips,
        services,
        checked_at: Utc::now(),
    })
}

fn probe_service_boxed<'a, F>(
    expected_name: &'static str,
    fut: F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = RawServiceCheck> + Send + 'a>>
where
    F: std::future::Future<Output = RawServiceCheck> + Send + 'a,
{
    Box::pin(async move {
        let mut res = fut.await;
        if res.name.is_empty() {
            res.name = expected_name.to_string();
        }
        res
    })
}

#[derive(Debug, Default)]
struct GeoIntelPartial {
    exit_ipv4: Option<String>,
    exit_ipv6: Option<String>,
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    asn: Option<String>,
    isp: Option<String>,
    is_hosting: Option<bool>,
    is_proxy: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct IpWhoIsResp {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    connection: Option<IpWhoIsConn>,
    #[serde(default)]
    security: Option<IpWhoIsSecurity>,
}

#[derive(Debug, Deserialize)]
struct IpWhoIsConn {
    #[serde(default)]
    asn: Option<u64>,
    #[serde(default)]
    org: String,
    #[serde(default)]
    isp: String,
}

#[derive(Debug, Deserialize)]
struct IpWhoIsSecurity {
    #[serde(default)]
    hosting: Option<bool>,
    #[serde(default)]
    proxy: Option<bool>,
    #[serde(default)]
    vpn: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct IpInfoResp {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    org: String,
}

async fn read_json_capped<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Option<T> {
    let text = read_body_prefix(resp, max_bytes).await;
    serde_json::from_str::<T>(&text).ok()
}

async fn fetch_geo_intel(client: &reqwest::Client) -> GeoIntelPartial {
    // 1. Primary: ipwho.is (HTTPS JSON with ASN + hosting/proxy security flags)
    if let Ok(resp) = client.get("https://ipwho.is/").send().await
        && resp.status().is_success()
        && let Some(parsed) = read_json_capped::<IpWhoIsResp>(resp, 64 * 1024).await
        && parsed.success
        && !parsed.ip.is_empty()
    {
        let (exit_ipv4, exit_ipv6) = split_ip_family(&parsed.ip);
        let (asn, isp) = match parsed.connection {
            Some(conn) => {
                let asn_str = conn.asn.map(|n| {
                    if !conn.org.is_empty() {
                        format!("AS{n} {}", conn.org)
                    } else {
                        format!("AS{n}")
                    }
                });
                let isp_str = if !conn.isp.is_empty() {
                    Some(conn.isp)
                } else {
                    non_empty(conn.org)
                };
                (asn_str, isp_str)
            }
            None => (None, None),
        };
        let (is_hosting, is_proxy) = match parsed.security {
            Some(sec) => (
                sec.hosting,
                match (sec.proxy, sec.vpn) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    (p, _) => p,
                },
            ),
            None => (None, None),
        };
        return GeoIntelPartial {
            exit_ipv4,
            exit_ipv6,
            country: non_empty(parsed.country),
            region: non_empty(parsed.region),
            city: non_empty(parsed.city),
            asn,
            isp,
            is_hosting,
            is_proxy,
        };
    }

    // 2. Fallback: ipinfo.io/json (HTTPS)
    if let Ok(resp) = client.get("https://ipinfo.io/json").send().await
        && resp.status().is_success()
        && let Some(parsed) = read_json_capped::<IpInfoResp>(resp, 64 * 1024).await
        && !parsed.ip.is_empty()
    {
        let (exit_ipv4, exit_ipv6) = split_ip_family(&parsed.ip);
        let (asn, isp) = split_asn_and_isp(&parsed.org);
        return GeoIntelPartial {
            exit_ipv4,
            exit_ipv6,
            country: non_empty(parsed.country),
            region: non_empty(parsed.region),
            city: non_empty(parsed.city),
            asn,
            isp,
            is_hosting: None,
            is_proxy: None,
        };
    }

    GeoIntelPartial::default()
}

#[derive(Debug, Deserialize)]
struct IpifyResp {
    ip: String,
}

async fn fetch_exit_ipv6(client: &reqwest::Client) -> Option<String> {
    if let Ok(resp) = client
        .get("https://api64.ipify.org?format=json")
        .send()
        .await
        && resp.status().is_success()
        && let Some(parsed) = read_json_capped::<IpifyResp>(resp, 8 * 1024).await
    {
        let trimmed = parsed.ip.trim();
        if trimmed.parse::<Ipv6Addr>().is_ok() {
            return Some(trimmed.to_string());
        }
    }
    None
}

async fn fetch_exit_ipv4_fallback(client: &reqwest::Client) -> Option<String> {
    if let Ok(resp) = client.get("https://api.ipify.org?format=json").send().await
        && resp.status().is_success()
        && let Some(parsed) = read_json_capped::<IpifyResp>(resp, 8 * 1024).await
    {
        let trimmed = parsed.ip.trim();
        if trimmed.parse::<Ipv4Addr>().is_ok() {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Classify human-readable IP risk hint based on hosting/datacenter & proxy signals.
pub fn classify_risk_hint(
    has_exit_ip: bool,
    is_hosting: Option<bool>,
    is_proxy: Option<bool>,
) -> String {
    if !has_exit_ip {
        return coreflow_ir::i18n::tr("未知 / 探测超时", "Unknown / probe timed out").to_string();
    }
    match (is_hosting, is_proxy) {
        (Some(true), Some(true)) => {
            coreflow_ir::i18n::tr("机房托管 / 代理特征提示", "Hosting / proxy indicators")
                .to_string()
        }
        (_, Some(true)) => coreflow_ir::i18n::tr("代理特征提示", "Proxy indicators").to_string(),
        (Some(true), _) => coreflow_ir::i18n::tr("机房托管 / Hosting", "Hosting").to_string(),
        _ => coreflow_ir::i18n::tr("原生住宅 / 低风险", "Residential / low risk").to_string(),
    }
}

fn infer_hosting_from_org(asn: &str, isp: &str) -> Option<bool> {
    let combined = format!("{} {}", asn.to_ascii_lowercase(), isp.to_ascii_lowercase());
    if combined.trim().is_empty() {
        return None;
    }
    const DATACENTER_KEYWORDS: &[&str] = &[
        "amazon",
        "aws",
        "google cloud",
        "microsoft",
        "azure",
        "digitalocean",
        "vultr",
        "choopa",
        "linode",
        "akamai",
        "hetzner",
        "ovh",
        "oracle",
        "cloudflare",
        "datacamp",
        "leaseweb",
        "contabo",
        "alibaba",
        "aliyun",
        "tencent",
        "zenlayer",
        "cogent",
        "multacom",
        "dmit",
        "bandwagon",
        "it7",
    ];
    if DATACENTER_KEYWORDS.iter().any(|kw| combined.contains(kw)) {
        Some(true)
    } else {
        Some(false)
    }
}

// ─── 7 Concurrent AI & Streaming Service Probes ─────────────────────────────

const AI_BLOCKED_LOCS: &[&str] = &["CN", "HK", "MO", "RU", "BY", "IR", "KP", "CU", "SY", "VE"];

async fn probe_openai(client: &reqwest::Client) -> RawServiceCheck {
    let name = "OpenAI / ChatGPT".to_string();
    let started = Instant::now();

    // Check Cloudflare trace on chatgpt.com for region + mobile API status verification
    match client.get("https://chatgpt.com/cdn-cgi/trace").send().await {
        Ok(resp) => {
            let status_code = resp.status().as_u16();
            let latency_ms = Some(elapsed_ms(started));
            let body = read_body_prefix(resp, 32 * 1024).await;
            let loc = parse_cloudflare_trace_loc(&body);

            if status_code == 403 {
                return RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region: loc,
                    latency_ms,
                    detail: Some("HTTP 403 Forbidden".to_string()),
                };
            }

            if let Some(ref region) = loc
                && AI_BLOCKED_LOCS.contains(&region.as_str())
            {
                let detail = Some(coreflow_ir::trf!(
                    "地区受限 ({region})",
                    "Region restricted ({region})"
                ));
                return RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region: loc,
                    latency_ms,
                    detail,
                };
            }

            // Secondary check against iOS mobile status endpoint for IP-level ban accuracy
            if let Ok(ios_resp) = client
                .get("https://ios.chat.openai.com/public-api/mobile/server_status/v1")
                .send()
                .await
            {
                let ios_code = ios_resp.status().as_u16();
                let ios_body = read_body_prefix(ios_resp, 32 * 1024).await;
                if ios_code == 403
                    || ios_body.contains("unsupported_country")
                    || ios_body.contains("vpn")
                {
                    return RawServiceCheck {
                        name,
                        status: RawUnlockStatus::Restricted,
                        region: loc,
                        latency_ms,
                        detail: Some(
                            coreflow_ir::i18n::tr("App API 受限", "App API restricted").to_string(),
                        ),
                    };
                }
            }

            if (200..400).contains(&status_code) {
                RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Unlocked,
                    region: loc,
                    latency_ms,
                    detail: None,
                }
            } else {
                RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region: loc,
                    latency_ms,
                    detail: Some(format!("HTTP {status_code}")),
                }
            }
        }
        Err(err) => RawServiceCheck {
            name,
            status: RawUnlockStatus::Failed,
            region: None,
            latency_ms: None,
            detail: Some(compact_err(&err)),
        },
    }
}

async fn probe_claude(client: &reqwest::Client) -> RawServiceCheck {
    let name = "Claude AI".to_string();
    let started = Instant::now();
    match client.get("https://claude.ai/cdn-cgi/trace").send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let latency_ms = Some(elapsed_ms(started));
            let body = read_body_prefix(resp, 32 * 1024).await;
            let loc = parse_cloudflare_trace_loc(&body);

            if code == 403 || body.contains("unavailable-in-region") {
                return RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region: loc,
                    latency_ms,
                    detail: Some(
                        coreflow_ir::i18n::tr(
                            "HTTP 403 / 区域受限",
                            "HTTP 403 / region restricted",
                        )
                        .to_string(),
                    ),
                };
            }
            if let Some(ref region) = loc
                && AI_BLOCKED_LOCS.contains(&region.as_str())
            {
                let detail = Some(coreflow_ir::trf!(
                    "不支持地区 ({region})",
                    "Unsupported region ({region})"
                ));
                return RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region: loc,
                    latency_ms,
                    detail,
                };
            }
            if (200..400).contains(&code) && loc.is_some() {
                RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Unlocked,
                    region: loc,
                    latency_ms,
                    detail: None,
                }
            } else {
                RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region: loc,
                    latency_ms,
                    detail: Some(format!("HTTP {code}")),
                }
            }
        }
        Err(err) => RawServiceCheck {
            name,
            status: RawUnlockStatus::Failed,
            region: None,
            latency_ms: None,
            detail: Some(compact_err(&err)),
        },
    }
}

async fn probe_gemini(client: &reqwest::Client) -> RawServiceCheck {
    let name = "Google Gemini".to_string();
    let started = Instant::now();
    match client
        .get("https://gemini.google.com/?hl=en")
        .header("Accept-Language", "en-US,en;q=0.9")
        .send()
        .await
    {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let latency_ms = Some(elapsed_ms(started));
            let final_url = resp.url().as_str().to_string();
            let body = read_body_prefix(resp, 64 * 1024).await;
            let region = extract_alpha3_or_alpha2_hint(&body);

            let body_lower = body.to_ascii_lowercase();
            if code == 403
                || final_url.contains("/faq")
                || body_lower.contains("isn't currently supported")
                || body_lower.contains("not available in your country")
            {
                return RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region,
                    latency_ms,
                    detail: Some(
                        coreflow_ir::i18n::tr(
                            "当前国家/地区不支持",
                            "Not available in this country/region",
                        )
                        .to_string(),
                    ),
                };
            }

            if (200..400).contains(&code) {
                RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Unlocked,
                    region,
                    latency_ms,
                    detail: None,
                }
            } else {
                RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region,
                    latency_ms,
                    detail: Some(format!("HTTP {code}")),
                }
            }
        }
        Err(err) => RawServiceCheck {
            name,
            status: RawUnlockStatus::Failed,
            region: None,
            latency_ms: None,
            detail: Some(compact_err(&err)),
        },
    }
}

async fn probe_netflix(
    no_redirect_client: &reqwest::Client,
    follow_client: &reqwest::Client,
) -> RawServiceCheck {
    let name = "Netflix".to_string();
    // Title 81280792 (LEGO Ninjago) is licensed non-Originals content; 200/301-to-locale => full unlock, 404 => Originals Only.
    let url = "https://www.netflix.com/title/81280792";
    let started = Instant::now();
    match no_redirect_client.get(url).send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let latency_ms = Some(elapsed_ms(started));
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let orig_url = resp
                .headers()
                .get("x-originating-url")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();

            let region =
                extract_netflix_region(&location).or_else(|| extract_netflix_region(&orig_url));

            if code == 200 {
                return RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Unlocked,
                    region: region.or_else(|| Some("US".to_string())),
                    latency_ms,
                    detail: Some(coreflow_ir::i18n::tr("完整解锁", "Fully unlocked").to_string()),
                };
            }

            if (301..=308).contains(&code) {
                if location.to_ascii_lowercase().contains("notavailable") {
                    return RawServiceCheck {
                        name,
                        status: RawUnlockStatus::Restricted,
                        region,
                        latency_ms,
                        detail: Some(coreflow_ir::i18n::tr("不可用", "Unavailable").to_string()),
                    };
                }
                // Follow redirect once to see if regional title page returns 200 or 404
                if let Ok(r2) = follow_client.get(url).send().await {
                    let c2 = r2.status().as_u16();
                    let final_reg =
                        extract_netflix_region(r2.url().as_str()).or_else(|| region.clone());
                    if c2 == 200 {
                        return RawServiceCheck {
                            name,
                            status: RawUnlockStatus::Unlocked,
                            region: final_reg,
                            latency_ms,
                            detail: Some(
                                coreflow_ir::i18n::tr("完整解锁", "Fully unlocked").to_string(),
                            ),
                        };
                    } else if c2 == 404 {
                        return RawServiceCheck {
                            name,
                            status: RawUnlockStatus::Restricted,
                            region: final_reg,
                            latency_ms,
                            detail: Some(
                                coreflow_ir::i18n::tr(
                                    "仅自制剧 (Originals Only)",
                                    "Originals only",
                                )
                                .to_string(),
                            ),
                        };
                    }
                }
                return RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Unlocked,
                    region,
                    latency_ms,
                    detail: None,
                };
            }

            if code == 404 {
                return RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region,
                    latency_ms,
                    detail: Some(
                        coreflow_ir::i18n::tr("仅自制剧 (Originals Only)", "Originals only")
                            .to_string(),
                    ),
                };
            }

            RawServiceCheck {
                name,
                status: RawUnlockStatus::Restricted,
                region,
                latency_ms,
                detail: Some(coreflow_ir::trf!(
                    "受限 (HTTP {code})",
                    "Restricted (HTTP {code})"
                )),
            }
        }
        Err(err) => RawServiceCheck {
            name,
            status: RawUnlockStatus::Failed,
            region: None,
            latency_ms: None,
            detail: Some(compact_err(&err)),
        },
    }
}

async fn probe_youtube_premium(client: &reqwest::Client) -> RawServiceCheck {
    let name = "YouTube Premium".to_string();
    let started = Instant::now();
    match client
        .get("https://www.youtube.com/red")
        .header("Accept-Language", "en-US,en;q=0.9")
        .header(
            reqwest::header::COOKIE,
            "CONSENT=YES+cb.20240101-01-p0.en+FX+999",
        )
        .send()
        .await
    {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let latency_ms = Some(elapsed_ms(started));
            let final_url = resp.url().as_str().to_string();
            let body = read_body_prefix(resp, 96 * 1024).await;
            let region = extract_json_string_field(&body, "INNERTUBE_CONTEXT_GL")
                .or_else(|| extract_json_string_field(&body, "countryCode"))
                .map(|s| s.to_ascii_uppercase());

            if final_url.contains("www.google.cn")
                || body.contains("Premium is not available in your country")
                || body.contains(coreflow_ir::i18n::tr(
                    "YouTube Premium 在您所在的国家/地区尚未推出",
                    "YouTube Premium is not available in your country/region",
                ))
            {
                return RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region,
                    latency_ms,
                    detail: Some(
                        coreflow_ir::i18n::tr(
                            "当前地区未开通 Premium",
                            "Premium not available in this region",
                        )
                        .to_string(),
                    ),
                };
            }

            if (200..400).contains(&code) {
                RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Unlocked,
                    region,
                    latency_ms,
                    detail: None,
                }
            } else {
                RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region,
                    latency_ms,
                    detail: Some(format!("HTTP {code}")),
                }
            }
        }
        Err(err) => RawServiceCheck {
            name,
            status: RawUnlockStatus::Failed,
            region: None,
            latency_ms: None,
            detail: Some(compact_err(&err)),
        },
    }
}

async fn probe_disney_plus(no_redirect_client: &reqwest::Client) -> RawServiceCheck {
    let name = "Disney+".to_string();
    let started = Instant::now();
    match no_redirect_client
        .get("https://www.disneyplus.com")
        .send()
        .await
    {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let latency_ms = Some(elapsed_ms(started));
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let region = extract_disney_region(location);

            let loc_lower = location.to_ascii_lowercase();
            if code == 403
                || loc_lower.contains("unavailable")
                || loc_lower.contains("preview.disneyplus.com")
            {
                return RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region,
                    latency_ms,
                    detail: Some(
                        coreflow_ir::i18n::tr("区域或 IP 受限", "Region or IP restricted")
                            .to_string(),
                    ),
                };
            }

            if (200..400).contains(&code) {
                RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Unlocked,
                    region,
                    latency_ms,
                    detail: None,
                }
            } else {
                RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Restricted,
                    region,
                    latency_ms,
                    detail: Some(format!("HTTP {code}")),
                }
            }
        }
        Err(err) => RawServiceCheck {
            name,
            status: RawUnlockStatus::Failed,
            region: None,
            latency_ms: None,
            detail: Some(compact_err(&err)),
        },
    }
}

async fn probe_tiktok(client: &reqwest::Client) -> RawServiceCheck {
    let name = "TikTok".to_string();
    let started = Instant::now();
    const TIKTOK_BLOCKED: &[&str] = &["CN", "HK", "IN", "RU"];

    match client
        .get("https://www.tiktok.com/cdn-cgi/trace")
        .send()
        .await
    {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let latency_ms = Some(elapsed_ms(started));
            let body = read_body_prefix(resp, 32 * 1024).await;
            if code == 200
                && let Some(loc) = parse_cloudflare_trace_loc(&body)
            {
                let status = if TIKTOK_BLOCKED.contains(&loc.as_str()) {
                    RawUnlockStatus::Restricted
                } else {
                    RawUnlockStatus::Unlocked
                };
                return RawServiceCheck {
                    name,
                    status,
                    region: Some(loc),
                    latency_ms,
                    detail: None,
                };
            }

            // Many TikTok edge PoPs run on Akamai/BytePlus CDN where /cdn-cgi/trace returns 404;
            // fall back to main landing page region extraction.
            match client.get("https://www.tiktok.com/").send().await {
                Ok(r2) => {
                    let c2 = r2.status().as_u16();
                    let html = read_body_prefix(r2, 64 * 1024).await;
                    let region = extract_json_string_field(&html, "region")
                        .map(|r| r.to_ascii_uppercase())
                        .filter(|r| r.len() == 2 && r.chars().all(|c| c.is_ascii_alphabetic()));

                    if c2 == 403 {
                        return RawServiceCheck {
                            name,
                            status: RawUnlockStatus::Restricted,
                            region,
                            latency_ms,
                            detail: Some("HTTP 403".to_string()),
                        };
                    }
                    if let Some(ref reg) = region
                        && TIKTOK_BLOCKED.contains(&reg.as_str())
                    {
                        return RawServiceCheck {
                            name,
                            status: RawUnlockStatus::Restricted,
                            region,
                            latency_ms,
                            detail: None,
                        };
                    }
                    if (200..400).contains(&c2) {
                        RawServiceCheck {
                            name,
                            status: RawUnlockStatus::Unlocked,
                            region,
                            latency_ms,
                            detail: None,
                        }
                    } else {
                        RawServiceCheck {
                            name,
                            status: RawUnlockStatus::Restricted,
                            region,
                            latency_ms,
                            detail: Some(format!("HTTP {c2}")),
                        }
                    }
                }
                Err(err) => RawServiceCheck {
                    name,
                    status: RawUnlockStatus::Failed,
                    region: None,
                    latency_ms,
                    detail: Some(compact_err(&err)),
                },
            }
        }
        Err(err) => RawServiceCheck {
            name,
            status: RawUnlockStatus::Failed,
            region: None,
            latency_ms: None,
            detail: Some(compact_err(&err)),
        },
    }
}

// ─── Local Intranet IP Discovery (getifaddrs + UDP route socket fallback) ───

/// Enumerates local non-loopback, non-link-local, non-tunnel intranet IPv4 & IPv6 addresses.
pub fn discover_intranet_ips() -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();

    // 1. Enumerate active physical/bridge interfaces via POSIX getifaddrs (zero network packets!)
    #[cfg(unix)]
    {
        for ip in enumerate_unix_ifaddrs() {
            let s = ip.to_string();
            if seen.insert(s.clone()) {
                found.push(s);
            }
        }
    }

    // 2. Windows native `GetAdaptersAddresses` enumeration + UDP route fallback
    #[cfg(windows)]
    {
        for ip in enumerate_windows_adapters() {
            let s = ip.to_string();
            if seen.insert(s.clone()) {
                found.push(s);
            }
        }
    }

    #[cfg(not(unix))]
    if found.is_empty()
        && let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
        && sock.connect("8.8.8.8:80").is_ok()
        && let Ok(local) = sock.local_addr()
        && is_usable_intranet_ip(&local.ip())
    {
        let s = local.ip().to_string();
        if seen.insert(s.clone()) {
            found.push(s);
        }
    }

    found
}

#[cfg(unix)]
fn enumerate_unix_ifaddrs() -> Vec<IpAddr> {
    use std::ffi::CStr;
    let mut out = Vec::new();
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();

    let rc = unsafe { libc::getifaddrs(&mut addrs) };
    if rc != 0 || addrs.is_null() {
        return out;
    }

    let mut cur = addrs;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;

        if ifa.ifa_addr.is_null() {
            continue;
        }
        let flags = ifa.ifa_flags as i32;
        if (flags & libc::IFF_UP) == 0 || (flags & libc::IFF_LOOPBACK) != 0 {
            continue;
        }

        let name = if !ifa.ifa_name.is_null() {
            unsafe { CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned()
        } else {
            String::new()
        };

        // Skip virtual TUN/utun/wintun/Meta/Mihomo/awdl/llw/lo interfaces so intranet IPs reflect LAN addresses
        let lower_name = name.to_ascii_lowercase();
        if lower_name.starts_with("utun")
            || lower_name.starts_with("tun")
            || lower_name.starts_with("tap")
            || lower_name.starts_with("wintun")
            || lower_name.contains("mihomo")
            || lower_name == "meta"
            || lower_name.starts_with("coreflow")
            || lower_name.starts_with("llw")
            || lower_name.starts_with("awdl")
            || lower_name.starts_with("gif")
            || lower_name.starts_with("stf")
        {
            continue;
        }

        // Read ONLY `sa_family` (and BSD `sa_len`) via raw field pointer BEFORE casting/reading
        // full `sockaddr`, preventing out-of-bounds reads on short AF_LINK / Unix sockaddrs!
        let sa_family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        let sa_len = unsafe { (*ifa.ifa_addr).sa_len } as usize;
        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        )))]
        let sa_len = usize::MAX;

        if sa_family == libc::AF_INET && sa_len >= std::mem::size_of::<libc::sockaddr_in>() {
            let sin = unsafe { std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in) };
            let octets = u32::from_be(sin.sin_addr.s_addr).to_be_bytes();
            let ip = IpAddr::V4(Ipv4Addr::from(octets));
            if is_usable_intranet_ip(&ip) {
                out.push(ip);
            }
        } else if sa_family == libc::AF_INET6 && sa_len >= std::mem::size_of::<libc::sockaddr_in6>()
        {
            let sin6 =
                unsafe { std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in6) };
            let ip = IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr));
            if is_usable_intranet_ip(&ip) {
                out.push(ip);
            }
        }
    }

    unsafe {
        libc::freeifaddrs(addrs);
    }
    out
}

fn is_usable_intranet_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_link_local()
                // Filter out Clash/sing-box FakeIP pool 198.18.0.0/15 and TUN subnet 172.19.0.0/16
                && !(o[0] == 198 && (o[1] == 18 || o[1] == 19))
                && !(o[0] == 172 && o[1] == 19)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !v6.is_loopback()
                && !v6.is_unspecified()
                // Skip fe80::/10 link-local, Mihomo Fake-IPv6 fc00::/18, and CoreFlow/sing-box TUN ULA fdfe:dcba:9876::/48
                && (s[0] & 0xffc0) != 0xfe80
                && !(s[0] == 0xfc00 && (s[1] & 0xc000) == 0)
                && !(s[0] == 0xfdfe && s[1] == 0xdcba && s[2] == 0x9876)
        }
    }
}

#[cfg(windows)]
fn enumerate_windows_adapters() -> Vec<IpAddr> {
    use std::ffi::c_void;
    const AF_UNSPEC: u32 = 0;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    const GAA_FLAG_SKIP_ANYCAST: u32 = 0x0002;
    const GAA_FLAG_SKIP_MULTICAST: u32 = 0x0004;
    const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x0008;
    const IF_OPER_STATUS_UP: i32 = 1;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_TUNNEL: u32 = 131;

    #[repr(C)]
    struct SocketAddress {
        lp_sockaddr: *const SockAddrHdr,
        i_sockaddr_length: i32,
    }

    #[repr(C)]
    struct SockAddrHdr {
        sa_family: u16,
    }

    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[repr(C)]
    struct IpAdapterUnicastAddress {
        length: u32,
        flags: u32,
        next: *const IpAdapterUnicastAddress,
        address: SocketAddress,
    }

    #[repr(C)]
    struct IpAdapterAddresses {
        length: u32,
        if_index: u32,
        next: *const IpAdapterAddresses,
        adapter_name: *const i8,
        first_unicast_address: *const IpAdapterUnicastAddress,
        first_anycast_address: *const c_void,
        first_multicast_address: *const c_void,
        first_dns_server_address: *const c_void,
        dns_suffix: *const u16,
        description: *const u16,
        friendly_name: *const u16,
        physical_address: [u8; 8],
        physical_address_length: u32,
        flags: u32,
        mtu: u32,
        if_type: u32,
        oper_status: i32,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *mut c_void,
            adapter_addresses: *mut IpAdapterAddresses,
            size_pointer: *mut u32,
        ) -> u32;
    }

    unsafe fn wide_ptr_to_lower(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 512 && unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice).to_ascii_lowercase()
    }

    let mut out = Vec::new();
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf_len: u32 = 32 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];

    let rc = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC,
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut buf_len,
        )
    };
    let rc = if rc == 111 && buf_len <= 2 * 1024 * 1024 {
        buf.resize(buf_len as usize, 0);
        unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut buf_len,
            )
        }
    } else {
        rc
    };
    if rc != 0 {
        return out;
    }

    let mut cur: *const IpAdapterAddresses = buf.as_ptr().cast();
    while !cur.is_null() {
        let adapter = unsafe { &*cur };
        cur = adapter.next;

        if adapter.oper_status != IF_OPER_STATUS_UP
            || adapter.if_type == IF_TYPE_SOFTWARE_LOOPBACK
            || adapter.if_type == IF_TYPE_TUNNEL
        {
            continue;
        }
        let friendly = unsafe { wide_ptr_to_lower(adapter.friendly_name) };
        let desc = unsafe { wide_ptr_to_lower(adapter.description) };
        if friendly.contains("wintun")
            || friendly.contains("mihomo")
            || friendly == "meta"
            || friendly.contains("sing-box")
            || friendly.contains("coreflow")
            || desc.contains("wintun")
        {
            continue;
        }

        let mut ucur = adapter.first_unicast_address;
        while !ucur.is_null() {
            let uni = unsafe { &*ucur };
            ucur = uni.next;
            let sa_ptr = uni.address.lp_sockaddr;
            let sa_len = uni.address.i_sockaddr_length as usize;
            if sa_ptr.is_null() || sa_len < std::mem::size_of::<SockAddrHdr>() {
                continue;
            }
            let fam = unsafe { (*sa_ptr).sa_family };
            if fam == AF_INET && sa_len >= std::mem::size_of::<SockAddrIn>() {
                let sin = unsafe { std::ptr::read_unaligned(sa_ptr.cast::<SockAddrIn>()) };
                let ip = IpAddr::V4(Ipv4Addr::from(sin.sin_addr));
                if is_usable_intranet_ip(&ip) {
                    out.push(ip);
                }
            } else if fam == AF_INET6 && sa_len >= std::mem::size_of::<SockAddrIn6>() {
                let sin6 = unsafe { std::ptr::read_unaligned(sa_ptr.cast::<SockAddrIn6>()) };
                let ip = IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr));
                if is_usable_intranet_ip(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

// ─── Parsing Helpers ────────────────────────────────────────────────────────

/// Extracts uppercase `loc=XX` country code from a Cloudflare `/cdn-cgi/trace` payload.
pub fn parse_cloudflare_trace_loc(body: &str) -> Option<String> {
    for line in body.lines() {
        if let Some(val) = line.trim().strip_prefix("loc=") {
            let code = val.trim().to_ascii_uppercase();
            if !code.is_empty() && code != "XX" {
                return Some(code);
            }
        }
    }
    None
}

fn extract_netflix_region(url_or_path: &str) -> Option<String> {
    // Matches `/hk-en/title/...`, `/jp/title/...`, `/tw/title/...`
    let after_host = if let Some(idx) = url_or_path.find("netflix.com/") {
        &url_or_path[idx + "netflix.com/".len()..]
    } else {
        url_or_path.trim_start_matches('/')
    };
    let first_seg = after_host.split('/').next().unwrap_or("");
    if first_seg.is_empty() || first_seg.eq_ignore_ascii_case("title") {
        return None;
    }
    let cc = first_seg.split('-').next().unwrap_or("");
    if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
        Some(cc.to_ascii_uppercase())
    } else {
        None
    }
}

fn extract_disney_region(location: &str) -> Option<String> {
    let after_host = if let Some(idx) = location.find("disneyplus.com/") {
        &location[idx + "disneyplus.com/".len()..]
    } else {
        location.trim_start_matches('/')
    };
    let seg = after_host.split('/').next().unwrap_or("");
    // e.g. `en-gb`, `ja-jp`, `zh-hk`
    if let Some((_lang, country)) = seg.rsplit_once('-')
        && country.len() == 2
        && country.chars().all(|c| c.is_ascii_alphabetic())
    {
        return Some(country.to_ascii_uppercase());
    }
    if seg.len() == 2 && seg.chars().all(|c| c.is_ascii_alphabetic()) {
        return Some(seg.to_ascii_uppercase());
    }
    None
}

fn extract_json_string_field(haystack: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = haystack.find(&needle)? + needle.len();
    let rest = &haystack[start..];
    let end = rest.find('"')?;
    let val = &rest[..end];
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_alpha3_or_alpha2_hint(body: &str) -> Option<String> {
    extract_json_string_field(body, "countryCode")
        .or_else(|| extract_json_string_field(body, "gl"))
        .map(|s| s.to_ascii_uppercase())
        .filter(|s| (2..=3).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphabetic()))
}

async fn read_body_prefix(mut resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::with_capacity(max_bytes.min(16 * 1024));
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= max_bytes {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn split_ip_family(raw: &str) -> (Option<String>, Option<String>) {
    let trimmed = raw.trim();
    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => (Some(v4.to_string()), None),
        Ok(IpAddr::V6(v6)) => (None, Some(v6.to_string())),
        Err(_) => (non_empty(trimmed.to_string()), None),
    }
}

fn split_asn_and_isp(org: &str) -> (Option<String>, Option<String>) {
    let trimmed = org.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if trimmed.starts_with("AS")
        && let Some((asn_part, isp_part)) = trimmed.split_once(' ')
    {
        return (
            Some(asn_part.trim().to_string()),
            non_empty(isp_part.trim().to_string()),
        );
    }
    (None, Some(trimmed.to_string()))
}

fn non_empty(s: String) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn elapsed_ms(started: Instant) -> u32 {
    started.elapsed().as_millis().min(u32::MAX as u128) as u32
}

fn compact_err(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        coreflow_ir::i18n::tr("请求超时", "Request timed out").to_string()
    } else if err.is_connect() {
        coreflow_ir::i18n::tr("代理连接失败", "Proxy connection failed").to_string()
    } else {
        err.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cloudflare_trace_parsing() {
        let sample =
            "fl=29f18\nh=chatgpt.com\nip=203.0.113.8\nts=1700000000.123\nloc=sg\ntls=TLSv1.3\n";
        assert_eq!(parse_cloudflare_trace_loc(sample), Some("SG".to_string()));
        assert_eq!(parse_cloudflare_trace_loc("loc=XX\n"), None);
    }

    #[test]
    fn test_netflix_and_disney_region_clues() {
        assert_eq!(
            extract_netflix_region("https://www.netflix.com/jp-en/title/81280792"),
            Some("JP".to_string())
        );
        assert_eq!(
            extract_netflix_region("https://www.netflix.com/title/81280792"),
            None
        );
        assert_eq!(
            extract_disney_region("https://www.disneyplus.com/zh-hk"),
            Some("HK".to_string())
        );
    }

    #[test]
    fn test_risk_classification_and_intranet_discovery() {
        assert_eq!(
            classify_risk_hint(true, Some(false), Some(false)),
            "原生住宅 / 低风险"
        );
        assert_eq!(
            classify_risk_hint(true, Some(true), Some(false)),
            "机房托管 / Hosting"
        );
        assert_eq!(
            classify_risk_hint(true, Some(false), Some(true)),
            "代理特征提示"
        );
        let _ips = discover_intranet_ips();
    }
}
