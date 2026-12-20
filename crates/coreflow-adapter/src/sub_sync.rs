use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use futures::StreamExt;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use url::Url;

const PATH_SEG_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const DEFAULT_SUB_USER_AGENT: &str = "clash.meta/1.19.0 (CoreFlow/0.2; Mihomo)";
const SUB_FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const WEBDAV_TIMEOUT: Duration = Duration::from_secs(20);
const ASSET_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_SUB_BODY_BYTES: usize = 32 * 1024 * 1024; // 32 MiB
const MAX_ASSET_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB

/// Parsed quota metadata from the `Subscription-Userinfo` HTTP response header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionQuota {
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: Option<u64>,
    pub expire_unix: Option<i64>,
}

/// Raw HTTP result from fetching a remote subscription URL, ready for IR node parsing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawFetchedSub {
    pub body: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: Option<u64>,
    pub expire_unix: Option<i64>,
    pub profile_title: Option<String>,
    pub update_interval_hours: Option<u32>,
    pub content_type: Option<String>,
    pub used_proxy: bool,
}

/// Parses `Subscription-Userinfo: upload=123; download=456; total=789; expire=1700000000`.
pub fn parse_subscription_userinfo_header(raw: &str) -> SubscriptionQuota {
    let mut quota = SubscriptionQuota::default();
    for part in raw.split([';', ',']) {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "upload" => {
                if let Ok(n) = val.parse::<u64>() {
                    quota.upload_bytes = n;
                }
            }
            "download" => {
                if let Ok(n) = val.parse::<u64>() {
                    quota.download_bytes = n;
                }
            }
            "total" => {
                if let Ok(n) = val.parse::<u64>()
                    && n > 0
                {
                    quota.total_bytes = Some(n);
                }
            }
            "expire" => {
                if let Ok(ts) = val.parse::<i64>()
                    && ts > 0
                {
                    quota.expire_unix = Some(ts);
                }
            }
            _ => {}
        }
    }
    quota
}

/// Fetches a remote subscription URL, trying `socks5h://127.0.0.1:{proxy_port}` first when
/// `proxy_port` is `Some(port > 0)` and gracefully falling back to direct HTTP(S) if proxy fails.
pub async fn fetch_remote_subscription(
    url: &str,
    user_agent: &str,
    proxy_port: Option<u16>,
) -> Result<RawFetchedSub, String> {
    let parsed_url = validate_http_url(url)?;
    let ua = if user_agent.trim().is_empty() {
        DEFAULT_SUB_USER_AGENT
    } else {
        user_agent.trim()
    };

    if let Some(port) = proxy_port.filter(|&p| p > 0) {
        match fetch_subscription_once(&parsed_url, ua, Some(port)).await {
            Ok(res) => return Ok(res),
            Err(proxy_err) => {
                tracing::warn!(
                    "Fetching the subscription through local proxy port {port} failed ({proxy_err}); retrying directly"
                );
            }
        }
    }

    fetch_subscription_once(&parsed_url, ua, None).await
}

async fn fetch_subscription_once(
    url: &Url,
    user_agent: &str,
    proxy_port: Option<u16>,
) -> Result<RawFetchedSub, String> {
    validate_url_target_safety(url)?;
    let allow_local = is_explicit_local_url(url);
    let client = build_sync_client(user_agent, proxy_port, SUB_FETCH_TIMEOUT, allow_local)?;
    let safe_url = redact_url_for_log(url);
    let resp = client
        .get(url.clone())
        .header(reqwest::header::ACCEPT, "*/*")
        .send()
        .await
        .map_err(|e| {
            coreflow_ir::trf!(
                "请求订阅地址失败 ({safe_url}): {}",
                "Request to the subscription URL failed ({safe_url}): {}",
                redact_err(&e)
            )
        })?;

    let status = resp.status();
    if !status.is_success() {
        return Err(coreflow_ir::trf!(
            "订阅服务器返回异常状态码: HTTP {status}",
            "The subscription server returned HTTP {status}"
        ));
    }

    let headers = resp.headers().clone();
    let quota = find_header_case_insensitive(&headers, "subscription-userinfo")
        .map(|v| parse_subscription_userinfo_header(&v))
        .unwrap_or_default();

    let profile_title = find_header_case_insensitive(&headers, "profile-title")
        .and_then(|v| decode_profile_title(&v));
    let update_interval_hours = find_header_case_insensitive(&headers, "profile-update-interval")
        .and_then(|v| v.trim().parse::<u32>().ok());
    let content_type = headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let bytes = read_response_capped(resp, MAX_SUB_BODY_BYTES).await?;
    let raw_text = String::from_utf8_lossy(&bytes);
    let body = raw_text.trim_start_matches('\u{feff}').to_string();
    if body.trim().is_empty() {
        return Err(coreflow_ir::i18n::tr(
            "订阅响应内容为空",
            "The subscription response is empty",
        )
        .to_string());
    }

    Ok(RawFetchedSub {
        body,
        upload_bytes: quota.upload_bytes,
        download_bytes: quota.download_bytes,
        total_bytes: quota.total_bytes,
        expire_unix: quota.expire_unix,
        profile_title,
        update_interval_hours,
        content_type,
        used_proxy: proxy_port.is_some(),
    })
}

// ─── WebDAV Cloud Sync (Basic Auth, MKCOL + PUT + GET) ──────────────────────

/// Uploads `content` to a WebDAV endpoint (`url` + `remote_path`) using HTTP Basic Auth.
/// Automatically attempts `MKCOL` on intermediate parent directories when `remote_path` contains nested folders.
pub async fn webdav_upload(
    url: &str,
    username: &str,
    password: &str,
    remote_path: &str,
    content: &[u8],
) -> Result<String, String> {
    let (target_url, parent_col_urls) = build_webdav_urls(url, remote_path)?;
    let parsed_target = validate_http_url(&target_url)?;
    validate_url_target_safety(&parsed_target)?;
    enforce_webdav_transport_security(&parsed_target, username, password)?;
    let allow_local = is_explicit_local_url(&parsed_target);
    let client = build_sync_client("CoreFlow-WebDAV/0.1", None, WEBDAV_TIMEOUT, allow_local)?;
    let safe_target = redact_url_for_log(&parsed_target);

    // Ensure parent collections exist via MKCOL (idempotent: 201 Created or 405/301 already exists)
    if let Ok(mkcol_method) = reqwest::Method::from_bytes(b"MKCOL") {
        for col_url in &parent_col_urls {
            let mut req = client.request(mkcol_method.clone(), col_url);
            if !username.is_empty() {
                req = req.basic_auth(username, Some(password));
            }
            if let Ok(resp) = req.send().await {
                let code = resp.status().as_u16();
                if code == 401 || code == 403 {
                    let safe_col = Url::parse(col_url)
                        .map(|u| redact_url_for_log(&u))
                        .unwrap_or_else(|_| col_url.clone());
                    return Err(coreflow_ir::trf!(
                        "WebDAV 认证或权限被拒绝 (MKCOL {safe_col} -> HTTP {})",
                        "WebDAV authentication or permission denied (MKCOL {safe_col} -> HTTP {})",
                        resp.status()
                    ));
                }
            }
        }
    }

    let mut put_req = client
        .put(&target_url)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(content.to_vec());
    if !username.is_empty() {
        put_req = put_req.basic_auth(username, Some(password));
    }

    let resp = put_req.send().await.map_err(|e| {
        coreflow_ir::trf!(
            "WebDAV PUT 上传失败 ({safe_target}): {}",
            "WebDAV PUT upload failed ({safe_target}): {}",
            redact_err(&e)
        )
    })?;

    let status = resp.status();
    if status.is_success() || status.as_u16() == 201 || status.as_u16() == 204 {
        Ok(coreflow_ir::trf!(
            "WebDAV 备份上传成功（{} 字节 -> {}）",
            "WebDAV backup uploaded ({} bytes -> {})",
            content.len(),
            safe_target
        ))
    } else {
        let err_detail = read_response_capped(resp, 16 * 1024)
            .await
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let snippet: String = coreflow_ir::sanitize_log_line(&err_detail)
            .chars()
            .take(160)
            .collect();
        if snippet.trim().is_empty() {
            Err(coreflow_ir::trf!(
                "WebDAV 上传失败: HTTP {status}",
                "WebDAV upload failed: HTTP {status}"
            ))
        } else {
            Err(coreflow_ir::trf!(
                "WebDAV 上传失败: HTTP {status} ({})",
                "WebDAV upload failed: HTTP {status} ({})",
                snippet.trim()
            ))
        }
    }
}

/// Downloads backup bytes from a WebDAV endpoint (`url` + `remote_path`) using HTTP Basic Auth.
pub async fn webdav_download(
    url: &str,
    username: &str,
    password: &str,
    remote_path: &str,
) -> Result<Vec<u8>, String> {
    let (target_url, _) = build_webdav_urls(url, remote_path)?;
    let parsed_target = validate_http_url(&target_url)?;
    validate_url_target_safety(&parsed_target)?;
    enforce_webdav_transport_security(&parsed_target, username, password)?;
    let allow_local = is_explicit_local_url(&parsed_target);
    let client = build_sync_client("CoreFlow-WebDAV/0.1", None, WEBDAV_TIMEOUT, allow_local)?;
    let safe_target = redact_url_for_log(&parsed_target);

    let mut get_req = client.get(&target_url);
    if !username.is_empty() {
        get_req = get_req.basic_auth(username, Some(password));
    }

    let resp = get_req.send().await.map_err(|e| {
        coreflow_ir::trf!(
            "WebDAV GET 下载失败 ({safe_target}): {}",
            "WebDAV GET download failed ({safe_target}): {}",
            redact_err(&e)
        )
    })?;

    let status = resp.status();
    if !status.is_success() {
        return Err(coreflow_ir::trf!(
            "WebDAV 下载失败 ({safe_target}): HTTP {status}",
            "WebDAV download failed ({safe_target}): HTTP {status}"
        ));
    }

    read_response_capped(resp, MAX_SUB_BODY_BYTES).await
}

fn enforce_webdav_transport_security(
    url: &Url,
    username: &str,
    password: &str,
) -> Result<(), String> {
    let has_creds = !username.is_empty()
        || !password.is_empty()
        || !url.username().is_empty()
        || url.password().is_some();
    if has_creds && url.scheme() != "https" && !is_loopback_url(url) {
        return Err(coreflow_ir::i18n::tr(
            "安全拦截：携带凭证的 WebDAV 同步仅允许使用 HTTPS 加密通道",
            "Blocked: WebDAV sync with credentials requires HTTPS",
        )
        .to_string());
    }
    Ok(())
}

/// Resolves the full WebDAV target resource URL and any intermediate `MKCOL` collection URLs.
pub fn build_webdav_urls(
    base_url: &str,
    remote_path: &str,
) -> Result<(String, Vec<String>), String> {
    let mut parsed = validate_http_url(base_url)?;
    let clean_rel = remote_path.trim().trim_start_matches('/');
    if clean_rel.is_empty() {
        return Ok((parsed.to_string(), Vec::new()));
    }

    let base_path = parsed.path().trim_end_matches('/').to_string();
    // Avoid duplicating filename if the user already pasted the full file URL into `base_url`
    if base_path.ends_with(&format!("/{clean_rel}")) || base_path == clean_rel {
        return Ok((parsed.to_string(), Vec::new()));
    }

    let raw_segments: Vec<&str> = clean_rel.split('/').filter(|s| !s.is_empty()).collect();
    if raw_segments.is_empty() {
        return Ok((parsed.to_string(), Vec::new()));
    }
    let mut encoded_segments: Vec<String> = Vec::with_capacity(raw_segments.len());
    for seg in raw_segments {
        if seg == "." || seg == ".." || seg.contains('\\') {
            return Err(coreflow_ir::trf!(
                "WebDAV 远程路径包含非法目录穿越段: {seg}",
                "The WebDAV remote path contains an illegal traversal segment: {seg}"
            ));
        }
        encoded_segments.push(utf8_percent_encode(seg, PATH_SEG_ENCODE_SET).to_string());
    }

    let mut parent_cols = Vec::new();
    if encoded_segments.len() > 1 {
        let mut accum = base_path.clone();
        for dir_seg in &encoded_segments[..encoded_segments.len() - 1] {
            accum.push('/');
            accum.push_str(dir_seg);
            let mut col_url = parsed.clone();
            col_url.set_path(&format!("{accum}/"));
            parent_cols.push(col_url.to_string());
        }
    }

    let full_path = format!("{base_path}/{}", encoded_segments.join("/"));
    parsed.set_path(&full_path);
    Ok((parsed.to_string(), parent_cols))
}

// ─── Atomic Rule-Set & GeoIP/GeoSite Asset Downloader ───────────────────────

/// No third-party unverified mirrors are enabled by default; users may opt into an explicit
/// `https://` mirror prefix in Settings.
pub const BUILTIN_GITHUB_MIRRORS: &[&str] = &[];

/// Rewrites a `github.com` or `raw.githubusercontent.com` URL through `mirror_prefix` when configured
/// as a valid `https://` URL.
pub fn apply_github_mirror_url(mirror_prefix: &str, original_url: &str) -> String {
    let prefix = mirror_prefix.trim();
    if prefix.is_empty() || !prefix.to_ascii_lowercase().starts_with("https://") {
        return original_url.to_string();
    }
    let Ok(parsed_prefix) = Url::parse(prefix) else {
        return original_url.to_string();
    };
    if parsed_prefix.scheme() != "https" || parsed_prefix.host_str().is_none() {
        return original_url.to_string();
    }
    let lower = original_url.to_ascii_lowercase();
    let is_gh = lower.starts_with("https://github.com/")
        || lower.starts_with("https://raw.githubusercontent.com/")
        || lower.starts_with("https://gist.githubusercontent.com/");
    if !is_gh || original_url.starts_with(prefix) {
        return original_url.to_string();
    }
    let sep = if prefix.ends_with('/') { "" } else { "/" };
    format!("{prefix}{sep}{original_url}")
}

/// Builds an ordered list of candidate download URLs (explicit user `https://` mirror -> official URL).
/// Never silently falls back to unverified third-party mirrors.
pub fn candidate_github_urls(mirror_prefix: Option<&str>, original_url: &str) -> Vec<String> {
    let mut urls = Vec::new();
    if let Some(m) = mirror_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        let mirrored = apply_github_mirror_url(m, original_url);
        if mirrored != original_url {
            urls.push(mirrored);
        }
    }
    urls.push(original_url.to_string());
    urls
}

/// Downloads a remote rule-set (`.srs` / `.mrs` / `.yaml`) or GeoIP/GeoSite database atomically
/// to `dest_path`, returning `(byte_size, sha256_hex)`.
pub async fn download_rule_or_geo_asset(
    url: &str,
    dest_path: &Path,
    proxy_port: Option<u16>,
) -> Result<(u64, String), String> {
    download_rule_or_geo_asset_verified(url, dest_path, proxy_port, None, None).await
}

pub async fn download_rule_or_geo_asset_with_mirror(
    url: &str,
    dest_path: &Path,
    proxy_port: Option<u16>,
    mirror_prefix: Option<&str>,
) -> Result<(u64, String), String> {
    download_rule_or_geo_asset_verified(url, dest_path, proxy_port, mirror_prefix, None).await
}

pub async fn download_rule_or_geo_asset_verified(
    url: &str,
    dest_path: &Path,
    proxy_port: Option<u16>,
    mirror_prefix: Option<&str>,
    expected_sha256: Option<&str>,
) -> Result<(u64, String), String> {
    let _ = validate_http_url(url)?;
    validate_safe_dest_path(dest_path)?;
    let candidates = candidate_github_urls(mirror_prefix, url);
    let mut last_err = String::new();

    for cand in &candidates {
        let Ok(parsed_url) = validate_http_url(cand) else {
            continue;
        };
        if let Some(port) = proxy_port.filter(|&p| p > 0) {
            match download_asset_once(&parsed_url, dest_path, Some(port), expected_sha256).await {
                Ok(done) => return Ok(done),
                Err(proxy_err) => {
                    tracing::warn!(
                        "Downloading the asset through proxy port {port} failed ({}: {proxy_err}); retrying directly",
                        redact_url_for_log(&parsed_url)
                    );
                }
            }
        }
        match download_asset_once(&parsed_url, dest_path, None, expected_sha256).await {
            Ok(done) => return Ok(done),
            Err(err) => last_err = err,
        }
    }

    Err(last_err)
}

fn validate_safe_dest_path(dest_path: &Path) -> Result<(), String> {
    if dest_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(coreflow_ir::trf!(
            "安全拦截：资产下载目标路径包含非法目录穿越段 ({})",
            "Blocked: the asset download path contains an illegal traversal segment ({})",
            dest_path.display()
        ));
    }
    Ok(())
}

async fn download_asset_once(
    url: &Url,
    dest_path: &Path,
    proxy_port: Option<u16>,
    expected_sha256: Option<&str>,
) -> Result<(u64, String), String> {
    validate_safe_dest_path(dest_path)?;
    let parent_dir = dest_path.parent().ok_or_else(|| {
        coreflow_ir::trf!(
            "目标路径缺少父目录: {}",
            "The target path has no parent directory: {}",
            dest_path.display()
        )
    })?;
    tokio::fs::create_dir_all(parent_dir).await.map_err(|e| {
        coreflow_ir::trf!(
            "创建资产目录失败 ({}): {e}",
            "Failed to create the asset directory ({}): {e}",
            parent_dir.display()
        )
    })?;

    validate_url_target_safety(url)?;
    let allow_local = is_explicit_local_url(url);
    let client = build_sync_client(
        DEFAULT_SUB_USER_AGENT,
        proxy_port,
        ASSET_DOWNLOAD_TIMEOUT,
        allow_local,
    )?;
    let safe_url = redact_url_for_log(url);
    let resp = client.get(url.clone()).send().await.map_err(|e| {
        coreflow_ir::trf!(
            "请求资产失败 ({safe_url}): {}",
            "Asset request failed ({safe_url}): {}",
            redact_err(&e)
        )
    })?;

    let status = resp.status();
    if !status.is_success() {
        return Err(coreflow_ir::trf!(
            "下载资产返回异常状态码 ({safe_url}): HTTP {status}",
            "Asset download returned HTTP {status} ({safe_url})"
        ));
    }

    let tmp_path = temp_part_path(dest_path);
    let write_res: Result<(u64, String), String> = async {
        let mut file = tokio::fs::File::create(&tmp_path)
            .await
            .map_err(|e| coreflow_ir::trf!("创建临时下载文件失败 ({}): {e}",
"Failed to create the temporary download file ({}): {e}", tmp_path.display()))?;

        let mut hasher = Sha256::new();
        let mut total_bytes: u64 = 0;
        let mut stream = resp.bytes_stream();

        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|e| coreflow_ir::trf!("读取资产数据流中断: {e}",
"The asset download stream was interrupted: {e}"))?;
            total_bytes = total_bytes.saturating_add(chunk.len() as u64);
            if total_bytes > MAX_ASSET_BYTES {
                return Err(coreflow_ir::trf!("下载文件超过安全上限 ({MAX_ASSET_BYTES} bytes)",
"The download exceeds the safety limit ({MAX_ASSET_BYTES} bytes)"));
            }
            hasher.update(&chunk);
            file.write_all(&chunk)
                .await
                .map_err(|e| coreflow_ir::trf!("写入资产临时文件失败: {e}",
"Failed to write the temporary asset file: {e}"))?;
        }

        if total_bytes == 0 {
            return Err(coreflow_ir::i18n::tr("下载到的资产文件为空 (0 bytes)", "The downloaded asset is empty (0 bytes)").to_string());
        }

        file.flush()
            .await
            .map_err(|e| coreflow_ir::trf!("刷新文件缓存失败: {e}",
"Failed to flush the file: {e}"))?;
        file.sync_all()
            .await
            .map_err(|e| coreflow_ir::trf!("落盘同步文件失败: {e}",
"Failed to sync the file to disk: {e}"))?;
        drop(file);

        let sha256_hex = hex::encode(hasher.finalize());
        if let Some(expected) = expected_sha256.map(str::trim).filter(|s| !s.is_empty())
            && !sha256_hex.eq_ignore_ascii_case(expected)
        {
            return Err(coreflow_ir::trf!(
                "资产 SHA-256 校验失败（预期 {expected}，实际 {sha256_hex}），已拒绝落盘",
"Asset SHA-256 mismatch (expected {expected}, got {sha256_hex}); the file was rejected"
            ));
        }

        tokio::fs::rename(&tmp_path, dest_path)
            .await
            .map_err(|e| coreflow_ir::trf!("原子替换目标资产文件失败 ({}): {e}",
"Failed to atomically replace the asset file ({}): {e}", dest_path.display()))?;

        Ok((total_bytes, sha256_hex))
    }
    .await;

    if write_res.is_err() {
        let _ = tokio::fs::remove_file(&tmp_path).await;
    }

    write_res
}

// ─── Internal Helpers ───────────────────────────────────────────────────────

fn validate_http_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim())
        .map_err(|e| coreflow_ir::trf!("无效的 URL: {e}", "Invalid URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" if parsed.host_str().is_some() => Ok(parsed),
        other => Err(coreflow_ir::trf!(
            "不支持的 URL 协议 ({other}://)，仅支持 http/https",
            "Unsupported URL scheme ({other}://); only http/https are allowed"
        )),
    }
}

fn redact_url_for_log(url: &Url) -> String {
    let mut safe = url.clone();
    let _ = safe.set_username("");
    let _ = safe.set_password(None);
    safe.set_query(None);
    safe.set_fragment(None);
    safe.to_string()
}

fn redact_err(err: &reqwest::Error) -> String {
    coreflow_ir::sanitize_log_line(&err.to_string())
}

fn is_loopback_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let clean = host.trim_matches(|c| c == '[' || c == ']');
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    clean
        .parse::<IpAddr>()
        .map(unwrap_ipv4_mapped)
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn unwrap_ipv4_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Returns `true` for cloud IMDS link-local (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`,
/// `100.64.0.0/10`), unspecified (`0.0.0.0/8`, `::`), broadcast, multicast, and Fake-IP (`198.18.0.0/15`),
/// including IPv4-mapped IPv6 forms (`[::ffff:169.254.169.254]`). These are ALWAYS blocked.
pub fn is_always_forbidden_ip(raw_ip: IpAddr) -> bool {
    match unwrap_ipv4_mapped(raw_ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_link_local()
                || v4.is_unspecified()
                || o[0] == 0
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0xfd00 && s[1] == 0x0ec2)
        }
    }
}

/// Returns `true` for any non-public IP (including loopback, RFC1918, IPv6 ULA `fc00::/7`,
/// IPv4-mapped IPv6 `[::ffff:127.0.0.1]`, and all `is_always_forbidden_ip` ranges).
pub fn is_non_public_ip(raw_ip: IpAddr) -> bool {
    if is_always_forbidden_ip(raw_ip) {
        return true;
    }
    match unwrap_ipv4_mapped(raw_ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn is_always_forbidden_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };
    let clean = host.trim_matches(|c| c == '[' || c == ']');
    clean
        .parse::<IpAddr>()
        .map(is_always_forbidden_ip)
        .unwrap_or(false)
}

fn is_non_public_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };
    let clean = host.trim_matches(|c| c == '[' || c == ']');
    if clean.eq_ignore_ascii_case("localhost") || clean.ends_with(".local") {
        return true;
    }
    clean
        .parse::<IpAddr>()
        .map(is_non_public_ip)
        .unwrap_or(false)
}

/// True ONLY when the caller explicitly passed `localhost`, `*.local`, or a literal loopback/RFC1918 IP
/// (and NOT a forbidden cloud metadata / unspecified / Fake-IP address).
fn is_explicit_local_url(url: &Url) -> bool {
    !is_always_forbidden_url(url) && is_non_public_url(url)
}

fn validate_url_target_safety(url: &Url) -> Result<(), String> {
    let Some(host) = url.host_str() else {
        return Err(coreflow_ir::i18n::tr("URL 缺少主机名", "The URL has no host").to_string());
    };
    let clean = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = clean.parse::<IpAddr>()
        && is_always_forbidden_ip(ip)
    {
        return Err(coreflow_ir::trf!(
            "安全拦截：禁止访问云元数据、链路本地或保留地址 ({ip})",
            "Blocked: cloud metadata, link-local and reserved addresses are not allowed ({ip})"
        ));
    }
    Ok(())
}

/// Custom DNS resolver that verifies resolved `SocketAddr`s at connection time, preventing
/// DNS-rebinding (`127.0.0.1.nip.io`, `metadata.evil -> 169.254.169.254`) SSRF attacks.
struct SafeDnsResolver {
    allow_local_targets: bool,
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_local = self.allow_local_targets;
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let mut safe_addrs: Vec<SocketAddr> = Vec::new();
            for addr in addrs {
                let ip = addr.ip();
                if is_always_forbidden_ip(ip) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        coreflow_ir::trf!(
                            "安全拦截：域名 {host} 解析至受禁元数据/保留地址 {ip}",
                            "Blocked: {host} resolves to a forbidden metadata/reserved address {ip}"
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                if !allow_local && is_non_public_ip(ip) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        coreflow_ir::trf!(
                            "安全拦截：公网域名 {host} 解析至本机或内网地址 {ip} (疑似 DNS Rebinding)",
                            "Blocked: public domain {host} resolves to a local or private address {ip} (possible DNS rebinding)"
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                safe_addrs.push(addr);
            }
            if safe_addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    coreflow_ir::trf!(
                        "DNS 未返回可用地址 ({host})",
                        "DNS returned no usable address ({host})"
                    ),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(safe_addrs.into_iter());
            Ok(iter)
        })
    }
}

fn build_sync_client(
    user_agent: &str,
    proxy_port: Option<u16>,
    timeout: Duration,
    allow_local_redirects: bool,
) -> Result<reqwest::Client, String> {
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 8 {
            return attempt.error(coreflow_ir::i18n::tr(
                "重定向次数超过安全上限 (8)",
                "Too many redirects (limit 8)",
            ));
        }
        let next = attempt.url();
        if !matches!(next.scheme(), "http" | "https") {
            return attempt.error(coreflow_ir::i18n::tr(
                "拦截向非 http/https 协议的重定向",
                "Blocked a redirect to a non-http/https scheme",
            ));
        }
        let prev_was_https = attempt
            .previous()
            .last()
            .is_some_and(|u| u.scheme() == "https");
        if prev_was_https && next.scheme() != "https" {
            return attempt.error(coreflow_ir::i18n::tr(
                "安全拦截：禁止从 HTTPS 加密连接降级重定向至明文 HTTP",
                "Blocked: redirect from HTTPS down to plaintext HTTP",
            ));
        }
        if is_always_forbidden_url(next) {
            return attempt.error(coreflow_ir::i18n::tr(
                "安全拦截：禁止重定向至云元数据或保留地址",
                "Blocked: redirect to a cloud metadata or reserved address",
            ));
        }
        if !allow_local_redirects && is_non_public_url(next) {
            return attempt.error(coreflow_ir::i18n::tr(
                "安全拦截：禁止公网地址重定向至本机或内网 IP",
                "Blocked: redirect from a public address to a local or private IP",
            ));
        }
        attempt.follow()
    });

    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(6))
        .user_agent(user_agent)
        .redirect(redirect_policy)
        .dns_resolver(Arc::new(SafeDnsResolver {
            allow_local_targets: allow_local_redirects,
        }));

    if let Some(port) = proxy_port.filter(|&p| p > 0) {
        let socks_url = format!("socks5h://127.0.0.1:{port}");
        let proxy = reqwest::Proxy::all(&socks_url).map_err(|e| {
            coreflow_ir::trf!(
                "代理配置无效 ({socks_url}): {e}",
                "Invalid proxy configuration ({socks_url}): {e}"
            )
        })?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }

    builder.build().map_err(|e| {
        coreflow_ir::trf!(
            "构建同步 HTTP 客户端失败: {e}",
            "Failed to build the HTTP client: {e}"
        )
    })
}

fn find_header_case_insensitive(
    headers: &reqwest::header::HeaderMap,
    target: &str,
) -> Option<String> {
    if let Some(val) = headers.get(target)
        && let Ok(s) = val.to_str()
    {
        return Some(s.to_string());
    }
    for (name, val) in headers.iter() {
        if name.as_str().eq_ignore_ascii_case(target)
            && let Ok(s) = val.to_str()
        {
            return Some(s.to_string());
        }
    }
    None
}

fn decode_profile_title(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(b64) = trimmed
        .strip_prefix("base64:")
        .or_else(|| trimmed.strip_prefix("BASE64:"))
        && let Ok(decoded) = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64.trim()))
        && let Ok(text) = String::from_utf8(decoded)
        && !text.trim().is_empty()
    {
        return Some(text.trim().to_string());
    }
    Some(trimmed.to_string())
}

async fn read_response_capped(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        coreflow_ir::trf!(
            "读取 HTTP 响应体失败: {e}",
            "Failed to read the HTTP response body: {e}"
        )
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(coreflow_ir::trf!(
                "响应体超过最大限制 ({max_bytes} bytes)",
                "The response body exceeds the limit ({max_bytes} bytes)"
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn temp_part_path(dest: &Path) -> PathBuf {
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("asset.bin");
    let nonce = uuid::Uuid::new_v4().simple();
    dest.with_file_name(format!(".{file_name}.part.{nonce}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_userinfo_header_parser() {
        let header = "upload=1048576; download=2147483648; total=107374182400; expire=1798761600";
        let q = parse_subscription_userinfo_header(header);
        assert_eq!(q.upload_bytes, 1_048_576);
        assert_eq!(q.download_bytes, 2_147_483_648);
        assert_eq!(q.total_bytes, Some(107_374_182_400));
        assert_eq!(q.expire_unix, Some(1_798_761_600));

        let unlimited = "upload=0; download=512; total=0; expire=";
        let q2 = parse_subscription_userinfo_header(unlimited);
        assert_eq!(q2.upload_bytes, 0);
        assert_eq!(q2.download_bytes, 512);
        assert_eq!(q2.total_bytes, None);
        assert_eq!(q2.expire_unix, None);
    }

    #[test]
    fn test_webdav_url_builder() {
        let (target, cols) = build_webdav_urls(
            "https://dav.jianguoyun.com/dav/",
            "/CoreFlow/backups/coreflow-backup.cfbak",
        )
        .unwrap();
        assert_eq!(
            target,
            "https://dav.jianguoyun.com/dav/CoreFlow/backups/coreflow-backup.cfbak"
        );
        assert_eq!(
            cols,
            vec![
                "https://dav.jianguoyun.com/dav/CoreFlow/",
                "https://dav.jianguoyun.com/dav/CoreFlow/backups/",
            ]
        );
    }

    #[test]
    fn test_profile_title_base64() {
        let encoded = format!(
            "base64:{}",
            base64::engine::general_purpose::STANDARD.encode("极速专线 Pro")
        );
        assert_eq!(
            decode_profile_title(&encoded),
            Some("极速专线 Pro".to_string())
        );
    }

    #[tokio::test]
    async fn test_sub_fetch_proxy_fallback_and_atomic_asset_download() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 1024];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                if req_str.starts_with("GET /sub") {
                    let body = "ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388#HK-01\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=100; download=200; total=1000; expire=1800000000\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let payload = b"DOMAIN-SUFFIX,openai.com\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(payload).await;
                }
            }
        });

        // Pass an unreachable proxy port (1) to verify automatic fallback to direct HTTP
        let sub_url = format!("http://{addr}/sub");
        let fetched = fetch_remote_subscription(&sub_url, "", Some(1))
            .await
            .expect("fallback direct fetch");
        assert!(!fetched.used_proxy);
        assert_eq!(fetched.upload_bytes, 100);
        assert_eq!(fetched.download_bytes, 200);
        assert_eq!(fetched.total_bytes, Some(1000));
        assert_eq!(fetched.expire_unix, Some(1_800_000_000));
        assert!(fetched.body.contains("HK-01"));

        let tmp_dest = std::env::temp_dir().join(format!(
            "coreflow_asset_test_{}/openai.list",
            uuid::Uuid::new_v4().simple()
        ));
        let asset_url = format!("http://{addr}/ruleset");
        let (size, sha) = download_rule_or_geo_asset(&asset_url, &tmp_dest, Some(1))
            .await
            .expect("atomic asset download");
        assert_eq!(size, 25);
        assert_eq!(sha.len(), 64);
        assert!(tmp_dest.exists());

        if let Some(parent) = tmp_dest.parent() {
            let _ = tokio::fs::remove_dir_all(parent).await;
        }
        let _ = server.await;
    }
}
