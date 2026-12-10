use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const HTTP_CAPTURE_RING_CAP: usize = 200;
pub const CA_CERT_FILENAME: &str = "coreflow-ca.crt";
pub const CA_KEY_FILENAME: &str = "coreflow-ca.key";
pub const CA_COMMON_NAME: &str = "CoreFlow Local MITM Root CA";

const OPENSSL_V3_CA_CONFIG: &str = "\
[req]
distinguished_name = req_dn
x509_extensions = v3_ca
prompt = no

[req_dn]
CN = CoreFlow Local MITM Root CA
O = CoreFlow

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
extendedKeyUsage = serverAuth
";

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
                trust_command: build_macos_trust_command(&cert_path),
                untrust_command: build_macos_untrust_command(&cert_path),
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
        trust_command: build_macos_trust_command(&cert_path),
        untrust_command: build_macos_untrust_command(&cert_path),
        system_trusted: check_macos_system_keychain_trusted(&cert_path),
        cert_pem_path: cert_path,
        key_pem_path: key_path,
        cert_fingerprint_sha256: fingerprint,
        generated_now: true,
    })
}

fn resolve_openssl_bin() -> Result<&'static str, String> {
    for cand in ["/usr/bin/openssl", "/opt/homebrew/bin/openssl", "/usr/local/bin/openssl"] {
        if Path::new(cand).is_file() {
            return Ok(cand);
        }
    }
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        return Err("特权模式下未找到受信绝对路径的 openssl 二进制".to_string());
    }
    Ok("openssl")
}

fn precreate_restricted_file(path: &Path, mode: u32) -> Result<(), String> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    let _ = mode;
    opts.open(path)
        .map(|_| ())
        .map_err(|e| format!("创建受限临时文件失败 ({}): {e}", path.display()))
}

fn generate_x509_v3_ec_ca(
    mitm_dir: &Path,
    cert_path: &Path,
    key_path: &Path,
) -> Result<(), String> {
    let nonce = uuid::Uuid::new_v4().simple();
    let cnf_path = mitm_dir.join(format!(".coreflow-ca-{nonce}.cnf"));
    let tmp_cert = mitm_dir.join(format!(".coreflow-ca-{nonce}.crt.tmp"));
    let tmp_key = mitm_dir.join(format!(".coreflow-ca-{nonce}.key.tmp"));

    precreate_restricted_file(&cnf_path, 0o600)?;
    fs::write(&cnf_path, OPENSSL_V3_CA_CONFIG)
        .map_err(|e| format!("写入临时 X.509 v3 配置文件失败: {e}"))?;
    // Pre-create key file with 0o600 + O_NOFOLLOW BEFORE invoking openssl so private key is never world-readable.
    precreate_restricted_file(&tmp_key, 0o600)?;
    precreate_restricted_file(&tmp_cert, 0o644)?;

    let openssl_bin = resolve_openssl_bin()?;

    let output = Command::new(openssl_bin)
        .arg("req")
        .arg("-x509")
        .arg("-newkey")
        .arg("ec")
        .arg("-pkeyopt")
        .arg("ec_paramgen_curve:prime256v1")
        .arg("-days")
        .arg("825")
        .arg("-nodes")
        .arg("-sha256")
        .arg("-config")
        .arg(&cnf_path)
        .arg("-extensions")
        .arg("v3_ca")
        .arg("-keyout")
        .arg(&tmp_key)
        .arg("-out")
        .arg(&tmp_cert)
        .output();

    let _ = fs::remove_file(&cnf_path);

    let output = output.map_err(|e| {
        let _ = fs::remove_file(&tmp_cert);
        let _ = fs::remove_file(&tmp_key);
        format!("调用系统 {openssl_bin} 生成 EC Root CA 失败: {e}")
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let _ = fs::remove_file(&tmp_cert);
        let _ = fs::remove_file(&tmp_key);
        return Err(format!(
            "生成 X.509 v3 Root CA 失败 (exit={}): {}",
            output.status,
            stderr.trim()
        ));
    }

    set_unix_mode(&tmp_key, 0o600)?;
    set_unix_mode(&tmp_cert, 0o644)?;

    fs::rename(&tmp_key, key_path)
        .map_err(|e| format!("落盘 CA 私钥失败 ({}): {e}", key_path.display()))?;
    fs::rename(&tmp_cert, cert_path)
        .map_err(|e| format!("落盘 CA 证书失败 ({}): {e}", cert_path.display()))?;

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

/// Builds the exact macOS System Keychain root trust command with shell-safe path quoting.
pub fn build_macos_trust_command(cert_path: &Path) -> String {
    let quoted = shell_quote_path(cert_path);
    format!(
        "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain {quoted}"
    )
}

/// Builds the macOS System Keychain certificate removal command.
pub fn build_macos_untrust_command(cert_path: &Path) -> String {
    let quoted = shell_quote_path(cert_path);
    format!(
        "sudo security remove-trusted-cert -d {quoted} && sudo security delete-certificate -c '{CA_COMMON_NAME}' /Library/Keychains/System.keychain"
    )
}

/// Performs a non-privileged, fast check on macOS to see if the generated Root CA is currently
/// trusted by the system X.509 trust store (`security verify-cert -L`).
pub fn check_macos_system_keychain_trusted(cert_path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        if !cert_path.exists() || !Path::new("/usr/bin/security").exists() {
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
    #[cfg(not(target_os = "macos"))]
    {
        let _ = cert_path;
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
                (
                    "http".to_string(),
                    host_header.clone(),
                    raw_target.to_string(),
                    raw_target.to_string(),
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
                if kl.contains("token")
                    || kl.contains("key")
                    || kl.contains("secret")
                    || kl.contains("password")
                    || kl.contains("auth")
                {
                    return format!("{k}=***");
                }
            }
            pair.to_string()
        })
        .collect();
    format!("{path}?{}", sanitized.join("&"))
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
        let info1 = match ensure_or_generate_mitm_ca(&tmp_dir, false) {
            Ok(i) => i,
            Err(err) if !cfg!(target_os = "macos") && err.contains("openssl") => {
                let _ = fs::remove_dir_all(&tmp_dir);
                return;
            }
            Err(err) => panic!("generate Root CA failed: {err}"),
        };
        assert!(info1.generated_now);
        assert!(info1.cert_pem_path.exists());
        assert!(info1.key_pem_path.exists());
        assert_eq!(info1.cert_fingerprint_sha256.split(':').count(), 32);
        assert!(
            info1
                .trust_command
                .starts_with("sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ")
        );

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
