use std::collections::VecDeque;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use chrono::{DateTime, Datelike, Days, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const HTTP_CAPTURE_RING_CAP: usize = 200;
pub const CA_CERT_FILENAME: &str = "coreflow-ca.crt";
pub const CA_KEY_FILENAME: &str = "coreflow-ca.key";
pub const CA_COMMON_NAME: &str = "CoreFlow Local MITM Root CA";

/// Metadata & filesystem paths for CoreFlow's local self-signed MITM Root CA.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitmCaMaterial {
    pub cert_pem_path: PathBuf,
    pub key_pem_path: PathBuf,
    pub cert_fingerprint_sha256: String,
    pub trust_command: String,
    pub untrust_command: String,
    pub system_trusted: bool,
    pub generated_now: bool,
}

/// Ensures `state_dir/mitm/coreflow-ca.crt` and `coreflow-ca.key` exist (or regenerates them when
/// `regenerate == true`), enforces `0o600` private key permissions, computes the X.509 DER SHA-256
/// fingerprint, and returns the exact macOS System Keychain trust command.
pub fn ensure_or_generate_mitm_ca(
    state_dir: &Path,
    regenerate: bool,
) -> Result<MitmCaMaterial, String> {
    let mitm_dir = state_dir.join("mitm");
    fs::create_dir_all(&mitm_dir)
        .map_err(|e| format!("创建 MITM CA 目录失败 ({}): {e}", mitm_dir.display()))?;
    set_unix_mode(&mitm_dir, 0o700)?;

    let cert_path = mitm_dir.join(CA_CERT_FILENAME);
    let key_path = mitm_dir.join(CA_KEY_FILENAME);

    let needs_generate = regenerate || !cert_path.exists() || !key_path.exists();

    if !needs_generate
        && let Ok(existing_pem) = fs::read_to_string(&cert_path)
            && let Ok(existing_key) = fs::read_to_string(&key_path)
            && existing_key.contains("PRIVATE KEY")
            && let Ok(fp) = compute_pem_cert_sha256_fingerprint(&existing_pem)
        {
            set_unix_mode(&key_path, 0o600)?;
            set_unix_mode(&cert_path, 0o644)?;
            return Ok(MitmCaMaterial {
                trust_command: build_platform_trust_command(&cert_path),
                untrust_command: build_platform_untrust_command(&cert_path),
                system_trusted: check_macos_system_keychain_trusted(&cert_path),
                cert_pem_path: cert_path,
                key_pem_path: key_path,
                cert_fingerprint_sha256: fp,
                generated_now: false,
            });
        }

    generate_x509_v3_ec_ca(&mitm_dir, &cert_path, &key_path)?;

    let cert_pem = fs::read_to_string(&cert_path)
        .map_err(|e| format!("读取生成的 Root CA 证书失败 ({}): {e}", cert_path.display()))?;
    let fingerprint = compute_pem_cert_sha256_fingerprint(&cert_pem)?;

    Ok(MitmCaMaterial {
        trust_command: build_platform_trust_command(&cert_path),
        untrust_command: build_platform_untrust_command(&cert_path),
        system_trusted: check_macos_system_keychain_trusted(&cert_path),
        cert_pem_path: cert_path,
        key_pem_path: key_path,
        cert_fingerprint_sha256: fingerprint,
        generated_now: true,
    })
}

fn write_restricted_file(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts
        .open(path)
        .map_err(|e| format!("创建受限临时文件失败 ({}): {e}", path.display()))?;
    file.write_all(content)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("写入受限临时文件失败 ({}): {e}", path.display()))?;
    Ok(())
}

/// Generates a self-signed X.509 v3 ECDSA P-256 Root CA purely in Rust (`rcgen` + `ring`),
/// requiring zero external `openssl` binary across Windows, macOS, and Linux.
fn generate_x509_v3_ec_ca(
    mitm_dir: &Path,
    cert_path: &Path,
    key_path: &Path,
) -> Result<(), String> {
    let today = Utc::now().date_naive();
    let start = today.checked_sub_days(Days::new(1)).unwrap_or(today);
    let end = today.checked_add_days(Days::new(825)).unwrap_or(today);

    let mut params = rcgen::CertificateParams::default();
    params.not_before = rcgen::date_time_ymd(start.year(), start.month() as u8, start.day() as u8);
    params.not_after = rcgen::date_time_ymd(end.year(), end.month() as u8, end.day() as u8);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, CA_COMMON_NAME);
    dn.push(rcgen::DnType::OrganizationName, "CoreFlow");
    params.distinguished_name = dn;

    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("生成 EC P-256 Root CA 私钥失败: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("签发 X.509 v3 Root CA 证书失败: {e}"))?;
    let key_pem = key_pair.serialize_pem();
    let cert_pem = cert.pem();

    let nonce = uuid::Uuid::new_v4().simple();
    let tmp_cert = mitm_dir.join(format!(".coreflow-ca-{nonce}.crt.tmp"));
    let tmp_key = mitm_dir.join(format!(".coreflow-ca-{nonce}.key.tmp"));

    if let Err(err) = write_restricted_file(&tmp_key, key_pem.as_bytes(), 0o600) {
        let _ = fs::remove_file(&tmp_key);
        return Err(err);
    }
    if let Err(err) = write_restricted_file(&tmp_cert, cert_pem.as_bytes(), 0o644) {
        let _ = fs::remove_file(&tmp_key);
        let _ = fs::remove_file(&tmp_cert);
        return Err(err);
    }

    set_unix_mode(&tmp_key, 0o600)?;
    set_unix_mode(&tmp_cert, 0o644)?;

    fs::rename(&tmp_key, key_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_key);
        let _ = fs::remove_file(&tmp_cert);
        format!("落盘 CA 私钥失败 ({}): {e}", key_path.display())
    })?;
    fs::rename(&tmp_cert, cert_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_cert);
        format!("落盘 CA 证书失败 ({}): {e}", cert_path.display())
    })?;

    set_unix_mode(key_path, 0o600)?;
    set_unix_mode(cert_path, 0o644)?;
    Ok(())
}

/// Computes the colon-delimited uppercase SHA-256 fingerprint (`AA:BB:...`) over the DER payload
/// of a PEM-encoded X.509 certificate, matching `openssl x509 -noout -fingerprint -sha256`.
pub fn compute_pem_cert_sha256_fingerprint(pem_text: &str) -> Result<String, String> {
    const BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
    const END_MARKER: &str = "-----END CERTIFICATE-----";

    let start_idx = pem_text
        .find(BEGIN_MARKER)
        .ok_or_else(|| "PEM 证书缺少 BEGIN CERTIFICATE 标记".to_string())?
        + BEGIN_MARKER.len();
    let rest = &pem_text[start_idx..];
    let end_idx = rest
        .find(END_MARKER)
        .ok_or_else(|| "PEM 证书缺少 END CERTIFICATE 标记".to_string())?;

    let b64_compact: String = rest[..end_idx]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if b64_compact.is_empty() {
        return Err("PEM 证书内容为空".to_string());
    }

    let der_bytes = base64::engine::general_purpose::STANDARD
        .decode(&b64_compact)
        .map_err(|e| format!("解析 PEM 证书 Base64 DER 失败: {e}"))?;

    let digest = Sha256::digest(&der_bytes);
    let parts: Vec<String> = digest.iter().map(|b| format!("{b:02X}")).collect();
    Ok(parts.join(":"))
}

/// Builds the platform-native root certificate trust command for the current OS.
pub fn build_platform_trust_command(cert_path: &Path) -> String {
    #[cfg(target_os = "macos")]
    {
        build_macos_trust_command(cert_path)
    }
    #[cfg(target_os = "windows")]
    {
        let clean: String = cert_path
            .to_string_lossy()
            .chars()
            .filter(|c| !c.is_control() && *c != '"')
            .collect();
        format!("certutil -addstore -user Root \"{clean}\"")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let quoted = shell_quote_path(cert_path);
        format!(
            "sudo cp {quoted} /usr/local/share/ca-certificates/coreflow-ca.crt && sudo update-ca-certificates"
        )
    }
}

/// Builds the platform-native root certificate removal command for the current OS.
pub fn build_platform_untrust_command(cert_path: &Path) -> String {
    #[cfg(target_os = "macos")]
    {
        build_macos_untrust_command(cert_path)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = cert_path;
        format!("certutil -delstore -user Root \"{CA_COMMON_NAME}\"")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = cert_path;
        "sudo rm -f /usr/local/share/ca-certificates/coreflow-ca.crt && sudo update-ca-certificates"
            .to_string()
    }
}

/// Builds the exact macOS System Keychain root trust command with shell-safe path quoting.
pub fn build_macos_trust_command(cert_path: &Path) -> String {
    let quoted = shell_quote_path(cert_path);
    format!(
        "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain {quoted}"
    )
}

/// Builds the macOS System Keychain certificate removal command (`|| true` on `remove-trusted-cert`
/// so `delete-certificate` still executes even if admin trust settings were already cleared).
pub fn build_macos_untrust_command(cert_path: &Path) -> String {
    let quoted = shell_quote_path(cert_path);
    let safe_cn = CA_COMMON_NAME.replace('\'', "'\\''");
    format!(
        "sudo security remove-trusted-cert -d {quoted} || true; sudo security delete-certificate -c '{safe_cn}' /Library/Keychains/System.keychain"
    )
}

/// Checks whether the generated Root CA is currently trusted by the host OS X.509 trust store.
pub fn check_macos_system_keychain_trusted(cert_path: &Path) -> bool {
    if !cert_path.exists() {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        if !Path::new("/usr/bin/security").exists() {
            return false;
        }
        Command::new("/usr/bin/security")
            .arg("verify-cert")
            .arg("-L")
            .arg("-c")
            .arg(cert_path)
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false)
    }
    #[cfg(target_os = "linux")]
    {
        let installed = Path::new("/usr/local/share/ca-certificates/coreflow-ca.crt");
        if let (Ok(a), Ok(b)) = (fs::read(cert_path), fs::read(installed)) {
            return a == b;
        }
        false
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        Command::new("certutil")
            .args(["-verifystore", "-user", "Root", CA_COMMON_NAME])
            .creation_flags(0x0800_0000)
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

fn shell_quote_path(path: &Path) -> String {
    // Strip ASCII control characters (e.g. \n, \r, \0) and wrap in POSIX single quotes so
    // `$(...)`, backticks, and `$VAR` expansions are strictly inert.
    let raw: String = path
        .to_string_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if !raw.is_empty()
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_'))
    {
        raw
    } else {
        format!("'{}'", raw.replace('\'', "'\\''"))
    }
}

fn set_unix_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("设置文件权限失败 ({}): {e}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

// ─── Lightweight HTTP / CONNECT Inspection Ring (Cap 200) ───────────────────

/// A single captured HTTP or HTTPS `CONNECT` transaction summary for debug inspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedHttpItem {
    pub id: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub url: String,
    pub status_code: Option<u16>,
    pub content_type: Option<String>,
    pub req_bytes: u64,
    pub resp_bytes: u64,
    pub latency_ms: Option<u32>,
    pub client_app: Option<String>,
    pub timestamp: DateTime<Utc>,
}

/// Thread-safe 200-entry ring buffer holding recent HTTP / `CONNECT` requests for inspection.
pub struct HttpCaptureRing {
    capacity: usize,
    items: Mutex<VecDeque<CapturedHttpItem>>,
}

impl Default for HttpCaptureRing {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpCaptureRing {
    pub fn new() -> Self {
        Self::with_capacity(HTTP_CAPTURE_RING_CAP)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            items: Mutex::new(VecDeque::with_capacity(cap)),
        }
    }

    /// Appends a captured HTTP/CONNECT item, evicting the oldest entry once `capacity` (200) is reached.
    pub fn record(&self, item: CapturedHttpItem) {
        let mut guard = self.items.lock();
        if guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(item);
    }

    /// Parses an HTTP/1.x request start-line + headers block (including `CONNECT host:443 HTTP/1.1`
    /// or `GET /v1/chat HTTP/1.1` + `Host: ...`), records a sanitized `CapturedHttpItem`, and returns it.
    #[allow(clippy::too_many_arguments)]
    pub fn record_wire_request(
        &self,
        raw_head: &str,
        status_code: Option<u16>,
        content_type: Option<String>,
        req_bytes: u64,
        resp_bytes: u64,
        latency_ms: Option<u32>,
        client_app: Option<String>,
    ) -> Option<CapturedHttpItem> {
        let mut lines = raw_head.lines();
        let request_line = lines.next()?.trim();
        let mut parts = request_line.split_whitespace();
        let method = parts.next()?.to_ascii_uppercase();
        let raw_target = parts.next()?;

        let mut host_header = String::new();
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((name, val)) = trimmed.split_once(':')
                && name.trim().eq_ignore_ascii_case("host")
            {
                host_header = val.trim().to_string();
                break;
            }
        }

        let (scheme, host, path, url) = if method == "CONNECT" {
            let authority = if !raw_target.is_empty() {
                raw_target.to_string()
            } else {
                host_header
            };
            let full = format!("https://{authority}");
            ("https".to_string(), authority, "/".to_string(), full)
        } else if raw_target.starts_with("http://") || raw_target.starts_with("https://") {
            if let Ok(parsed) = url::Url::parse(raw_target) {
                let sch = parsed.scheme().to_string();
                let h = match (parsed.host_str(), parsed.port()) {
                    (Some(host_s), Some(p)) => format!("{host_s}:{p}"),
                    (Some(host_s), None) => host_s.to_string(),
                    _ => host_header,
                };
                let p = redact_sensitive_query(parsed.path(), parsed.query());
                let full = format!("{sch}://{h}{p}");
                (sch, h, p, full)
            } else {
                let redacted_raw = if let Some((base, q)) = raw_target.split_once('?') {
                    redact_sensitive_query(base, Some(q))
                } else {
                    coreflow_ir::sanitize_log_line(raw_target)
                };
                (
                    "http".to_string(),
                    host_header.clone(),
                    redacted_raw.clone(),
                    redacted_raw,
                )
            }
        } else {
            let p = if let Some((path_only, q)) = raw_target.split_once('?') {
                redact_sensitive_query(path_only, Some(q))
            } else {
                raw_target.to_string()
            };
            let h = if host_header.is_empty() {
                "unknown".to_string()
            } else {
                host_header
            };
            let full = format!("http://{h}{p}");
            ("http".to_string(), h, p, full)
        };

        let item = CapturedHttpItem {
            id: uuid::Uuid::now_v7().to_string(),
            method,
            scheme,
            host,
            path,
            url,
            status_code,
            content_type,
            req_bytes,
            resp_bytes,
            latency_ms,
            client_app,
            timestamp: Utc::now(),
        };
        self.record(item.clone());
        Some(item)
    }

    /// Returns captured items ordered newest-first (up to `limit`).
    pub fn recent(&self, limit: usize) -> Vec<CapturedHttpItem> {
        let guard = self.items.lock();
        guard.iter().rev().take(limit).cloned().collect()
    }

    /// Returns all captured items ordered newest-first.
    pub fn snapshot(&self) -> Vec<CapturedHttpItem> {
        self.recent(self.capacity)
    }

    pub fn len(&self) -> usize {
        self.items.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.lock().is_empty()
    }

    pub fn clear(&self) {
        self.items.lock().clear();
    }
}

fn redact_sensitive_query(path: &str, query: Option<&str>) -> String {
    let Some(q) = query.filter(|s| !s.is_empty()) else {
        return path.to_string();
    };
    let sanitized: Vec<String> = q
        .split('&')
        .map(|pair| {
            if let Some((k, _v)) = pair.split_once('=') {
                let kl = k.to_ascii_lowercase();
                let is_sensitive = kl.contains("token")
                    || kl.contains("key")
                    || kl.contains("secret")
                    || kl.contains("password")
                    || kl.contains("passwd")
                    || kl.contains("auth")
                    || kl.contains("signature")
                    || kl.contains("credential")
                    || kl.contains("session")
                    || kl.contains("ticket")
                    || kl.contains("jwt")
                    || matches!(kl.as_str(), "code" | "sig" | "sid" | "pwd");
                if is_sensitive {
                    return format!("{k}=***");
                }
            }
            pair.to_string()
        })
        .collect();
    format!("{path}?{}", sanitized.join("&"))
}

// ─── Local Loopback HTTP & HTTPS `CONNECT` Inspection Proxy ─────────────────

/// Lightweight opt-in local HTTP / `CONNECT` inspection proxy that records sanitized HTTP
/// request/response metadata into `HttpCaptureRing` while tunneling traffic through the active
/// local `mixed_port` HTTP/SOCKS listener.
pub struct MitmCaptureProxy {
    listen_addr: SocketAddr,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl MitmCaptureProxy {
    /// Binds a loopback listener (`127.0.0.1:listen_port`, or `0` for OS-assigned port) that
    /// forwards HTTP/1.x and HTTPS `CONNECT` requests to `127.0.0.1:{upstream_mixed_port}` and
    /// records every transaction into `ring`.
    pub async fn start(
        listen_port: u16,
        upstream_mixed_port: u16,
        ring: Arc<HttpCaptureRing>,
    ) -> Result<Self, String> {
        if upstream_mixed_port == 0 {
            return Err("上游 mixed_port 不能为 0".to_string());
        }
        let listener = TcpListener::bind(("127.0.0.1", listen_port))
            .await
            .map_err(|e| format!("绑定本地 HTTP 抓包代理端口失败: {e}"))?;
        let listen_addr = listener
            .local_addr()
            .map_err(|e| format!("读取本地抓包监听地址失败: {e}"))?;

        let handle = tokio::spawn(async move {
            let sem = Arc::new(tokio::sync::Semaphore::new(256));
            while let Ok((client, _)) = listener.accept().await {
                let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                    break;
                };
                let ring_ref = Arc::clone(&ring);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_capture_connection(client, upstream_mixed_port, ring_ref).await;
                });
            }
        });

        Ok(Self {
            listen_addr,
            task: Mutex::new(Some(handle)),
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn stop(&self) {
        if let Some(handle) = self.task.lock().take() {
            handle.abort();
        }
    }
}

impl Drop for MitmCaptureProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn handle_capture_connection(
    mut client: TcpStream,
    upstream_port: u16,
    ring: Arc<HttpCaptureRing>,
) -> std::io::Result<()> {
    let started = Instant::now();
    let mut head_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end;

    loop {
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut tmp))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read header timeout"))??;
        if n == 0 {
            return Ok(());
        }
        head_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_double_crlf(&head_buf) {
            header_end = pos;
            break;
        }
        if head_buf.len() > 32 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP request header exceeds 32 KiB",
            ));
        }
    }

    let head_str = String::from_utf8_lossy(&head_buf[..header_end]).into_owned();
    let mut upstream = TcpStream::connect(("127.0.0.1", upstream_port)).await?;
    upstream.write_all(&head_buf).await?;

    // Peek the first response packet from upstream to extract HTTP status code & Content-Type!
    let mut resp_first = [0u8; 2048];
    let rn = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        upstream.read(&mut resp_first),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream response timeout"))??;

    let (status_code, content_type) = parse_response_status_and_ct(&resp_first[..rn]);
    let first_latency = started.elapsed().as_millis().min(u32::MAX as u128) as u32;

    if rn > 0 {
        client.write_all(&resp_first[..rn]).await?;
    }

    let is_connect = head_str
        .split_whitespace()
        .next()
        .is_some_and(|m| m.eq_ignore_ascii_case("CONNECT"));

    let (copied_req, copied_resp) = if is_connect {
        tokio::io::copy_bidirectional(&mut client, &mut upstream)
            .await
            .unwrap_or((0, 0))
    } else {
        let (mut cr, mut cw) = client.split();
        let (mut ur, mut uw) = upstream.split();
        let u2c = async {
            let v = tokio::io::copy(&mut ur, &mut cw).await.unwrap_or(0);
            let _ = cw.shutdown().await;
            v
        };
        let c2u = async {
            let r = tokio::io::copy(&mut cr, &mut uw).await.unwrap_or(0);
            let _ = uw.shutdown().await;
            r
        };
        tokio::pin!(u2c);
        tokio::pin!(c2u);
        tokio::select! {
            v = &mut u2c => {
                let r = tokio::time::timeout(std::time::Duration::from_millis(50), &mut c2u)
                    .await
                    .unwrap_or(0);
                (r, v)
            }
            r = &mut c2u => {
                let v = u2c.await;
                (r, v)
            }
        }
    };

    let total_req = (head_buf.len() as u64).saturating_add(copied_req);
    let total_resp = (rn as u64).saturating_add(copied_resp);

    ring.record_wire_request(
        &head_str,
        status_code,
        content_type,
        total_req,
        total_resp,
        Some(first_latency),
        None,
    );
    Ok(())
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| buf.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
}

fn parse_response_status_and_ct(buf: &[u8]) -> (Option<u16>, Option<String>) {
    let text = String::from_utf8_lossy(buf);
    let mut lines = text.lines();
    let status = lines.next().and_then(|line| {
        let mut parts = line.split_whitespace();
        let proto = parts.next()?;
        if !proto.starts_with("HTTP/") {
            return None;
        }
        parts.next()?.parse::<u16>().ok()
    });
    let mut ct = None;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-type")
        {
            ct = Some(v.trim().to_string());
            break;
        }
    }
    (status, ct)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_and_reuse_x509_v3_ca() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "coreflow_mitm_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let info1 = ensure_or_generate_mitm_ca(&tmp_dir, false).expect("generate Root CA");
        assert!(info1.generated_now);
        assert!(info1.cert_pem_path.exists());
        assert!(info1.key_pem_path.exists());
        assert_eq!(info1.cert_fingerprint_sha256.split(':').count(), 32);
        #[cfg(target_os = "macos")]
        assert!(
            info1
                .trust_command
                .starts_with("sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ")
        );
        #[cfg(target_os = "windows")]
        assert!(info1.trust_command.starts_with("certutil -addstore -user Root "));
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        assert!(info1.trust_command.contains("update-ca-certificates"));

        // Verify generated PEM files contain valid headers
        let cert_pem = fs::read_to_string(&info1.cert_pem_path).unwrap();
        let key_pem = fs::read_to_string(&info1.key_pem_path).unwrap();
        assert!(cert_pem.contains("-----BEGIN CERTIFICATE-----"));
        assert!(key_pem.contains("-----BEGIN PRIVATE KEY-----"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = fs::metadata(&info1.key_pem_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(key_mode, 0o600);
        }

        // Calling again with regenerate=false must reuse the exact same CA & fingerprint
        let info2 = ensure_or_generate_mitm_ca(&tmp_dir, false).expect("reuse Root CA");
        assert!(!info2.generated_now);
        assert_eq!(
            info1.cert_fingerprint_sha256,
            info2.cert_fingerprint_sha256
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_http_capture_ring_and_redaction() {
        let ring = HttpCaptureRing::new();
        let captured = ring
            .record_wire_request(
                "GET /v1/models?api_key=sk-12345&limit=10 HTTP/1.1\r\nHost: api.openai.com\r\nUser-Agent: curl/8.0\r\n\r\n",
                Some(200),
                Some("application/json".to_string()),
                180,
                4096,
                Some(95),
                Some("curl".to_string()),
            )
            .unwrap();
        assert_eq!(captured.method, "GET");
        assert_eq!(captured.host, "api.openai.com");
        assert_eq!(captured.path, "/v1/models?api_key=***&limit=10");

        for i in 0..250 {
            ring.record_wire_request(
                &format!("CONNECT host-{i}.example.com:443 HTTP/1.1\r\nHost: host-{i}.example.com:443\r\n\r\n"),
                Some(200),
                None,
                0,
                0,
                Some(12),
                None,
            );
        }
        assert_eq!(ring.len(), HTTP_CAPTURE_RING_CAP);
    }
}
