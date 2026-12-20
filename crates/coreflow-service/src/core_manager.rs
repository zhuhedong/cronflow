use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use chrono::Utc;
use coreflow_adapter::candidate_github_urls;
use coreflow_ir::{AppUpdateStatus, CoreBinary, CoreKind};
use flate2::read::{DeflateDecoder, GzDecoder};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const MAX_BINARY_VERIFY_BYTES: u64 = 256 * 1024 * 1024;
const MAX_DOWNLOAD_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_DECOMPRESSED_BINARY_BYTES: u64 = 256 * 1024 * 1024;

use crate::platform::is_privileged_process;

/// Validates that `path` is a regular file <= 256 MiB, and when `require_privileged` is true:
/// - **Unix**: verifies the canonical binary and every ancestor directory up to `/` are root-owned
///   (`uid == 0`) and not group/world-writable (`mode & 0o022 == 0`).
/// - **Windows**: requires the canonical binary to reside under `%ProgramData%\CoreFlow` or
///   `%ProgramFiles%\CoreFlow` (never inside `%APPDATA%`, `%LOCALAPPDATA%`, `%USERPROFILE%`, or `%TEMP%`).
pub fn is_trusted_binary_path(path: &Path, require_privileged: bool) -> bool {
    if let Ok(smeta) = fs::symlink_metadata(path)
        && smeta.file_type().is_symlink()
        && require_privileged
    {
        return false;
    }
    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    let Ok(meta) = fs::metadata(&canon) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_BINARY_VERIFY_BYTES {
        return false;
    }

    #[cfg(unix)]
    if require_privileged {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
            return false;
        }
        let mut cur = canon.parent();
        while let Some(dir) = cur {
            let Ok(dmeta) = fs::metadata(dir) else {
                return false;
            };
            if dmeta.uid() != 0 || (dmeta.mode() & 0o022) != 0 {
                return false;
            }
            cur = dir.parent();
        }
    }

    #[cfg(windows)]
    if require_privileged {
        let canon_lower = canon
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_ascii_lowercase();
        for untrusted_var in ["APPDATA", "LOCALAPPDATA", "USERPROFILE", "TEMP", "TMP"] {
            if let Ok(val) = std::env::var(untrusted_var) {
                let prefix = val.trim_end_matches(['\\', '/']).to_ascii_lowercase();
                if !prefix.is_empty() && canon_lower.starts_with(&prefix) {
                    return false;
                }
            }
        }
        let mut trusted_roots = Vec::new();
        if let Ok(pd) = std::env::var("ProgramData") {
            trusted_roots.push(
                PathBuf::from(pd)
                    .join("CoreFlow")
                    .to_string_lossy()
                    .to_ascii_lowercase(),
            );
        } else {
            trusted_roots.push(r"c:\programdata\coreflow".to_string());
        }
        for pf_var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Ok(pf) = std::env::var(pf_var) {
                trusted_roots.push(
                    PathBuf::from(pf)
                        .join("CoreFlow")
                        .to_string_lossy()
                        .to_ascii_lowercase(),
                );
            }
        }
        if !trusted_roots.iter().any(|root| canon_lower.starts_with(root)) {
            return false;
        }
    }

    true
}

#[derive(Clone)]
struct CachedBinaryMeta {
    len: u64,
    modified: Option<SystemTime>,
    sha256: String,
    version: Option<String>,
}

/// Manages proxy core Sidecar binaries (`sing-box`, `mihomo`, `xray`), SHA-256 integrity checks,
/// bundled `.app/Contents/Resources/cores` out-of-the-box discovery, Homebrew/PATH lookup,
/// and mirror-accelerated GitHub Release downloads across macOS, Windows, and Linux.
pub struct CoreBinaryManager {
    cores_dir: PathBuf,
    meta_cache: Mutex<HashMap<PathBuf, CachedBinaryMeta>>,
}

impl CoreBinaryManager {
    pub fn new(base_dir: &Path) -> Self {
        let cores_dir = base_dir.join("cores");
        if is_privileged_process() {
            #[cfg(unix)]
            {
                let _ = crate::launchd::ensure_root_owned_dir(&cores_dir, 0o755);
            }
            #[cfg(windows)]
            {
                let _ = crate::platform::harden_windows_service_dirs(base_dir);
            }
        } else {
            let _ = fs::create_dir_all(&cores_dir);
        }
        Self {
            cores_dir,
            meta_cache: Mutex::new(HashMap::new()),
        }
    }

    #[allow(dead_code)]
    pub fn cores_dir(&self) -> &Path {
        &self.cores_dir
    }

    /// Returns the SHA-256 digest of `path`, reusing the cached digest when canonical path,
    /// file size, and modification timestamp are unchanged (eliminates repeated 75 MiB reads
    /// across `start_proxy` / `reload_proxy` / `CoreList`).
    pub fn cached_sha256(&self, path: &Path) -> anyhow::Result<String> {
        let canon = fs::canonicalize(path)?;
        let meta = fs::metadata(&canon)?;
        let len = meta.len();
        let modified = meta.modified().ok();
        if let Some(hit) = self.meta_cache.lock().get(&canon)
            && hit.len == len
            && hit.modified == modified
        {
            return Ok(hit.sha256.clone());
        }
        let sha256 = Self::compute_sha256(&canon)?;
        let mut guard = self.meta_cache.lock();
        let prev_ver = guard
            .get(&canon)
            .filter(|h| h.len == len && h.modified == modified)
            .and_then(|h| h.version.clone());
        guard.insert(
            canon,
            CachedBinaryMeta {
                len,
                modified,
                sha256: sha256.clone(),
                version: prev_ver,
            },
        );
        Ok(sha256)
    }

    /// Computes SHA-256 hex digest of a regular file using bounded streaming reads (max 256 MiB).
    pub fn compute_sha256(path: &Path) -> anyhow::Result<String> {
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            anyhow::bail!("目标路径不是常规文件: {}", path.display());
        }
        if meta.len() > MAX_BINARY_VERIFY_BYTES {
            anyhow::bail!(
                "文件体积超过上限 ({} > {} 字节)",
                meta.len(),
                MAX_BINARY_VERIFY_BYTES
            );
        }
        let mut file = fs::File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_BINARY_VERIFY_BYTES {
                anyhow::bail!("文件读取超过大小上限");
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex::encode(hasher.finalize()))
    }

    /// Returns whether `path` resides within one of the managed core search directories.
    pub fn is_within_managed_dirs(&self, path: &Path) -> bool {
        let Ok(canon) = fs::canonicalize(path) else {
            return false;
        };
        for dir in self.candidate_search_dirs() {
            if let Ok(cdir) = fs::canonicalize(&dir)
                && canon.starts_with(&cdir)
            {
                return true;
            }
        }
        false
    }

    pub fn candidate_search_dirs(&self) -> Vec<PathBuf> {
        let privileged = is_privileged_process();
        let mut search_dirs = vec![self.cores_dir.clone()];

        #[cfg(target_os = "macos")]
        search_dirs.push(PathBuf::from("/Library/Application Support/CoreFlow/cores"));
        #[cfg(target_os = "linux")]
        {
            search_dirs.push(PathBuf::from("/var/lib/coreflow/cores"));
            search_dirs.push(PathBuf::from("/opt/coreflow/cores"));
        }
        #[cfg(target_os = "windows")]
        {
            let prog_data =
                std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
            search_dirs.push(PathBuf::from(prog_data).join("CoreFlow").join("cores"));
            let prog_files =
                std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
            search_dirs.push(PathBuf::from(prog_files).join("CoreFlow").join("cores"));
        }

        // Bundled cores inside `CoreFlow.app/Contents/Resources/cores` or sibling `cores/`
        if let Ok(exe) = std::env::current_exe()
            && let Some(exe_dir) = exe.parent()
        {
            search_dirs.push(exe_dir.join("cores"));
            if let Some(contents_dir) = exe_dir.parent() {
                search_dirs.push(contents_dir.join("Resources").join("cores"));
            }
        }
        #[cfg(target_os = "macos")]
        search_dirs.push(PathBuf::from(
            "/Applications/CoreFlow.app/Contents/Resources/cores",
        ));

        // Never search user-writable directories (`$HOME`, `%APPDATA%`, `/opt/homebrew/bin`) when privileged!
        if !privileged {
            if let Some(data_dir) = dirs::data_dir() {
                search_dirs.push(data_dir.join("CoreFlow/cores"));
                search_dirs.push(data_dir.join("CoreFlow/service/cores"));
            }
            #[cfg(target_os = "macos")]
            search_dirs.push(PathBuf::from("/opt/homebrew/bin"));
        }
        #[cfg(unix)]
        {
            search_dirs.push(PathBuf::from("/usr/local/bin"));
            search_dirs.push(PathBuf::from("/usr/bin"));
        }
        search_dirs
    }

    /// Discovers installed core binaries in bundled app resources, CoreFlow's managed dir, and system PATH.
    /// When running privileged, strictly verifies root/admin ownership and non-writable permissions BEFORE executing.
    pub fn discover_binaries(&self) -> Vec<CoreBinary> {
        let require_privileged = is_privileged_process();
        let mut results = Vec::new();
        let search_dirs = self.candidate_search_dirs();

        for kind in CoreKind::all() {
            let bin_name = platform_binary_filename(kind);
            for dir in &search_dirs {
                let candidate = dir.join(&bin_name);
                if !is_trusted_binary_path(&candidate, require_privileged) {
                    continue;
                }
                let (sha256, version) = self.cached_sha256_and_version(kind, &candidate);
                results.push(CoreBinary {
                    id: Uuid::now_v7(),
                    kind,
                    version,
                    arch: CoreBinary::current_arch().to_string(),
                    binary_path: candidate.to_string_lossy().into_owned(),
                    sha256,
                    is_active: true,
                    installed_at: Utc::now(),
                });
                break;
            }
        }
        results
    }

    fn cached_sha256_and_version(&self, kind: CoreKind, candidate: &Path) -> (String, String) {
        let Ok(canon) = fs::canonicalize(candidate) else {
            return (
                Self::compute_sha256(candidate).unwrap_or_default(),
                probe_core_version(kind, candidate).unwrap_or_else(|| "unknown".to_string()),
            );
        };
        let Ok(meta) = fs::metadata(&canon) else {
            return (String::new(), "unknown".to_string());
        };
        let len = meta.len();
        let modified = meta.modified().ok();
        if let Some(hit) = self.meta_cache.lock().get(&canon)
            && hit.len == len
            && hit.modified == modified
            && let Some(ver) = &hit.version
        {
            return (hit.sha256.clone(), ver.clone());
        }
        let sha256 = Self::compute_sha256(&canon).unwrap_or_default();
        let version = probe_core_version(kind, &canon).unwrap_or_else(|| "unknown".to_string());
        self.meta_cache.lock().insert(
            canon,
            CachedBinaryMeta {
                len,
                modified,
                sha256: sha256.clone(),
                version: Some(version.clone()),
            },
        );
        (sha256, version)
    }

    /// Resolves the executable path for the requested core kind without hashing or spawning
    /// unrelated core binaries. When running as root, untrusted client `override_path` values are ignored.
    pub fn resolve_binary(&self, kind: CoreKind, override_path: Option<&str>) -> Option<PathBuf> {
        let require_privileged = is_privileged_process();
        if let Some(p) = override_path {
            if require_privileged {
                tracing::warn!("运行于系统提权模式，已忽略客户端传入的自定义内核路径");
            } else {
                let pb = PathBuf::from(p);
                if is_trusted_binary_path(&pb, false) {
                    return Some(pb);
                }
            }
        }
        let bin_name = platform_binary_filename(kind);
        for dir in self.candidate_search_dirs() {
            let candidate = dir.join(&bin_name);
            if is_trusted_binary_path(&candidate, require_privileged) {
                return Some(candidate);
            }
        }
        None
    }

    /// Queries GitHub release metadata and downloads the matching core binary archive,
    /// verifies official SHA-256 digest before extraction, and safely extracts ONLY the target
    /// binary without Zip-Slip, Tar-Slip, symlink, or decompression bomb exposure.
    pub async fn download_official_core(
        &self,
        kind: CoreKind,
        requested_version: Option<String>,
        mirror_prefix: Option<&str>,
        proxy_port: Option<u16>,
    ) -> anyhow::Result<CoreBinary> {
        let clean_mirror = validate_mirror_prefix(mirror_prefix)?;

        let repo = match kind {
            CoreKind::SingBox => "SagerNet/sing-box",
            CoreKind::Mihomo => "MetaCubeX/mihomo",
            CoreKind::Xray => "XTLS/Xray-core",
        };
        let api_url = match &requested_version {
            Some(ver) if !ver.trim().is_empty() => {
                let v = validate_release_tag(ver)?;
                format!("https://api.github.com/repos/{repo}/releases/tags/{v}")
            }
            _ => format!("https://api.github.com/repos/{repo}/releases/latest"),
        };

        // Security invariant: release metadata (which supplies the authoritative SHA-256 digest)
        // MUST come directly from `https://api.github.com` over TLS — NEVER via `clean_mirror`,
        // otherwise a compromised mirror could serve both a poisoned binary and a matching digest.
        let release = fetch_json_with_fallback(&api_url, None, proxy_port).await?;
        let tag = release["tag_name"]
            .as_str()
            .unwrap_or("latest")
            .to_string();

        let assets = release["assets"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("Release 未包含可下载资产列表"))?;
        let asset = assets
            .iter()
            .find(|a| {
                let name = a["name"].as_str().unwrap_or("").to_ascii_lowercase();
                matches_current_platform_asset(&name)
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "未找到匹配当前平台架构 ({}) 的官方发布包",
                    CoreBinary::current_arch()
                )
            })?;

        let raw_download_url = asset["browser_download_url"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("Release 资产缺少下载链接"))?;
        if !raw_download_url.starts_with("https://github.com/") {
            anyhow::bail!("官方发布包下载地址不受信任");
        }
        let asset_name = asset["name"].as_str().unwrap_or("core.archive");
        let ext_suffix = archive_extension(asset_name)
            .ok_or_else(|| anyhow::anyhow!("不支持的归档格式: {asset_name}"))?;

        // Mandatory SHA-256 verification from official GitHub release `digest` or official checksum asset.
        let expected_archive_sha256 =
            resolve_expected_asset_sha256(asset, assets, asset_name, proxy_port)
                .await
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "安全拒绝：官方 GitHub Release 未提供可用的 SHA-256 校验摘要 ({asset_name})"
                    )
                })?;

        if is_privileged_process() {
            #[cfg(unix)]
            crate::launchd::ensure_root_owned_dir(&self.cores_dir, 0o755)?;
            #[cfg(windows)]
            {
                fs::create_dir_all(&self.cores_dir)?;
                crate::platform::apply_windows_path_sddl(
                    &self.cores_dir,
                    crate::platform::windows_cores_dir_sddl(),
                )?;
            }
        } else {
            fs::create_dir_all(&self.cores_dir)?;
        }
        let bytes =
            download_bytes_with_mirrors(raw_download_url, clean_mirror, proxy_port).await?;
        let actual_archive_sha = {
            let mut h = Sha256::new();
            h.update(&bytes);
            hex::encode(h.finalize())
        };
        if !expected_archive_sha256.eq_ignore_ascii_case(&actual_archive_sha) {
            anyhow::bail!(
                "官方发布包 SHA-256 校验失败！预期 {expected_archive_sha256}，实际 {actual_archive_sha}"
            );
        }
        tracing::info!("已通过官方 SHA-256 校验 ({asset_name}): {actual_archive_sha}");

        // Write archive using a UUID filename (never trust remote asset_name as a path component).
        let archive_path = self
            .cores_dir
            .join(format!(".download-{}{ext_suffix}", Uuid::new_v4().simple()));
        fs::write(&archive_path, &bytes)?;

        let target_bin_filename = platform_binary_filename(kind);
        let tmp_bin = self
            .cores_dir
            .join(format!(".install-{}.tmp", Uuid::new_v4().simple()));

        let extract_res = safe_extract_core_binary(
            &archive_path,
            ext_suffix,
            kind.binary_name(),
            &tmp_bin,
        );
        let _ = fs::remove_file(&archive_path);
        if let Err(err) = extract_res {
            let _ = fs::remove_file(&tmp_bin);
            return Err(err);
        }

        #[cfg(unix)]
        {
            if is_privileged_process() {
                crate::launchd::chown_root_and_chmod(&tmp_bin, 0o755)?;
            } else {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755))?;
            }
        }

        let final_path = self.cores_dir.join(&target_bin_filename);
        fs::rename(&tmp_bin, &final_path)?;

        let sha256 = Self::compute_sha256(&final_path)?;
        Ok(CoreBinary {
            id: Uuid::now_v7(),
            kind,
            version: tag,
            arch: CoreBinary::current_arch().to_string(),
            binary_path: final_path.to_string_lossy().into_owned(),
            sha256,
            is_active: true,
            installed_at: Utc::now(),
        })
    }
}

/// Validates a GitHub release version tag (`^[vV]?[0-9A-Za-z._-]+$`, max 64 chars, no `..`).
pub fn validate_release_tag(raw: &str) -> anyhow::Result<&str> {
    let v = raw.trim();
    if v.is_empty()
        || v.len() > 64
        || v.contains("..")
        || !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        anyhow::bail!("非法的内核版本号格式: {v}");
    }
    Ok(v)
}

/// Validates an optional mirror prefix (must be `https://` if non-empty).
pub fn validate_mirror_prefix(raw: Option<&str>) -> anyhow::Result<Option<&str>> {
    let Some(m) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !m.starts_with("https://") {
        anyhow::bail!("下载镜像前缀必须使用 https:// 协议");
    }
    Ok(Some(m))
}

fn archive_extension(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") {
        Some(".tar.gz")
    } else if lower.ends_with(".zip") {
        Some(".zip")
    } else if lower.ends_with(".gz") {
        Some(".gz")
    } else {
        None
    }
}

async fn resolve_expected_asset_sha256(
    asset: &serde_json::Value,
    assets: &[serde_json::Value],
    asset_name: &str,
    proxy_port: Option<u16>,
) -> Option<String> {
    // 1. GitHub Releases native asset digest field (`"digest": "sha256:<64hex>"`)
    if let Some(digest) = asset["digest"].as_str()
        && let Some(hex_str) = digest.strip_prefix("sha256:")
        && is_valid_sha256_hex(hex_str)
    {
        return Some(hex_str.to_ascii_lowercase());
    }

    // 2. Sidecar checksum asset in the same GitHub Release (`.dgst`, `.sha256`, `checksums.txt`, `sha256sums.txt`)
    let target_lower = asset_name.to_ascii_lowercase();
    let checksum_asset = assets.iter().find(|a| {
        let name = a["name"].as_str().unwrap_or("").to_ascii_lowercase();
        name == format!("{target_lower}.dgst")
            || name == format!("{target_lower}.sha256")
            || name == format!("{target_lower}.sha256sum")
            || name == "checksums.txt"
            || name == "sha256sums.txt"
            || name == "sha256sums"
            || ((name.contains("checksum") || name.contains("sha256")) && name.ends_with(".txt"))
    })?;

    let url = checksum_asset["browser_download_url"].as_str()?;
    if !url.starts_with("https://github.com/") {
        return None;
    }
    // Always fetch checksum metadata directly from official GitHub (via local proxy if active), never third-party mirrors.
    let bytes = download_bytes_direct(url, proxy_port).await.ok()?;
    let text = String::from_utf8_lossy(&bytes);
    parse_sha256_from_checksum_text(&text, asset_name)
}

pub fn parse_sha256_from_checksum_text(text: &str, asset_name: &str) -> Option<String> {
    let target_lower = asset_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(asset_name)
        .to_ascii_lowercase();

    // Pass 1: Explicit filename-paired formats:
    // - GNU `sha256sum`: `<64hex>  <filename>` or `<64hex> *<filename>`
    // - BSD `shasum` / `openssl`: `SHA256 (<filename>) = <64hex>`
    let mut single_unnamed_hash: Option<String> = None;
    let mut unnamed_hash_count = 0usize;
    let mut saw_any_named_entry = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower_line = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower_line.strip_prefix("sha256 (")
            && let Some((fname_part, eq_part)) = rest.rsplit_once(") =")
        {
            let clean_fname = fname_part.trim().rsplit(['/', '\\']).next().unwrap_or("");
            let cand = eq_part.trim();
            if is_valid_sha256_hex(cand) {
                saw_any_named_entry = true;
                if clean_fname == target_lower {
                    return Some(cand.to_string());
                }
            }
            continue;
        }

        let mut parts = trimmed.split_whitespace();
        if let Some(first) = parts.next()
            && is_valid_sha256_hex(first)
        {
            if let Some(fname) = parts.next() {
                saw_any_named_entry = true;
                let clean_fname = fname
                    .trim_start_matches('*')
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if clean_fname == target_lower {
                    return Some(first.to_ascii_lowercase());
                }
            } else {
                unnamed_hash_count += 1;
                single_unnamed_hash = Some(first.to_ascii_lowercase());
            }
        }
    }

    if !saw_any_named_entry && unnamed_hash_count == 1 {
        return single_unnamed_hash;
    }

    // Pass 2: Xray `.dgst` format (`SHA2-256= <hex>` / `SHA256= <hex>`), honoring optional `File:` headers
    let mut section_matches: Option<bool> = None;
    let mut unheaded_dgst_hash: Option<String> = None;
    let mut unheaded_dgst_count = 0usize;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower_line = trimmed.to_ascii_lowercase();
        if let Some(file_hdr) = lower_line.strip_prefix("file:") {
            let fname = file_hdr.trim().rsplit(['/', '\\']).next().unwrap_or("");
            section_matches = Some(fname == target_lower);
            continue;
        }
        for prefix in ["SHA2-256=", "SHA256=", "SHA256:"] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let candidate = rest.trim();
                if is_valid_sha256_hex(candidate) {
                    match section_matches {
                        Some(true) => return Some(candidate.to_ascii_lowercase()),
                        Some(false) => {}
                        None => {
                            unheaded_dgst_count += 1;
                            unheaded_dgst_hash = Some(candidate.to_ascii_lowercase());
                        }
                    }
                }
            }
        }
    }

    if !saw_any_named_entry && section_matches.is_none() && unheaded_dgst_count == 1 {
        return unheaded_dgst_hash;
    }
    None
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Checks GitHub Releases for newer versions of `CoreFlow`, propagating HTTP / network errors
/// rather than silently reporting that the current build is up to date.
pub async fn check_app_update(
    current_version: &str,
    mirror_prefix: Option<&str>,
    proxy_port: Option<u16>,
) -> anyhow::Result<AppUpdateStatus> {
    let api_url = "https://api.github.com/repos/coreflow-proxy/coreflow/releases/latest";
    let clean_mirror = validate_mirror_prefix(mirror_prefix)?;
    let json = fetch_json_with_fallback(api_url, clean_mirror, proxy_port).await?;
    let raw_tag = json["tag_name"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("GitHub Release 响应缺少有效的 tag_name 版本号"))?;
    let latest_tag = raw_tag.trim_start_matches(['v', 'V']).to_string();
    let cur_clean = current_version.trim().trim_start_matches(['v', 'V']);
    let update_available = is_semver_newer(&latest_tag, cur_clean);
    let release_url = json["html_url"]
        .as_str()
        .unwrap_or("https://github.com/coreflow-proxy/coreflow/releases")
        .to_string();
    let release_notes = json["body"]
        .as_str()
        .unwrap_or("")
        .chars()
        .take(400)
        .collect();
    Ok(AppUpdateStatus {
        current_version: cur_clean.to_string(),
        latest_version: latest_tag,
        update_available,
        release_url,
        release_notes,
    })
}

/// SemVer 2.0 comparison supporting prerelease ordering (`1.0.0 > 1.0.0-rc.1 > 1.0.0-beta.2`).
pub fn is_semver_newer(latest: &str, current: &str) -> bool {
    #[derive(PartialEq, Eq)]
    enum PreId<'a> {
        Num(u64),
        Str(&'a str),
    }

    fn parse_semver(s: &str) -> ((u64, u64, u64), Option<Vec<PreId<'_>>>) {
        let stripped = s.trim().trim_start_matches(['v', 'V']);
        let without_build = stripped.split('+').next().unwrap_or(stripped);
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (without_build, None),
        };
        let mut nums = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
        let major = nums.next().unwrap_or(0);
        let minor = nums.next().unwrap_or(0);
        let patch = nums.next().unwrap_or(0);
        let pre_ids = pre.map(|p| {
            p.split('.')
                .map(|id| match id.parse::<u64>() {
                    Ok(n) => PreId::Num(n),
                    Err(_) => PreId::Str(id),
                })
                .collect()
        });
        ((major, minor, patch), pre_ids)
    }

    let (l_core, l_pre) = parse_semver(latest);
    let (c_core, c_pre) = parse_semver(current);
    if l_core != c_core {
        return l_core > c_core;
    }
    match (l_pre, c_pre) {
        (None, Some(_)) => true,  // Stable release is newer than prerelease of same version
        (Some(_), None) => false, // Prerelease is older than stable release
        (None, None) => false,
        (Some(lp), Some(cp)) => {
            for (a, b) in lp.iter().zip(cp.iter()) {
                match (a, b) {
                    (PreId::Num(x), PreId::Num(y)) if x != y => return x > y,
                    (PreId::Str(x), PreId::Str(y)) if x != y => return x > y,
                    (PreId::Num(_), PreId::Str(_)) => return false,
                    (PreId::Str(_), PreId::Num(_)) => return true,
                    _ => {}
                }
            }
            lp.len() > cp.len()
        }
    }
}

fn platform_binary_filename(kind: CoreKind) -> String {
    if cfg!(target_os = "windows") {
        format!("{}.exe", kind.binary_name())
    } else {
        kind.binary_name().to_string()
    }
}

pub fn matches_current_platform_asset(name_lower: &str) -> bool {
    let os_ok = if cfg!(target_os = "macos") {
        name_lower.contains("darwin") || name_lower.contains("macos")
    } else if cfg!(target_os = "windows") {
        name_lower.contains("windows") || name_lower.contains("win")
    } else {
        name_lower.contains("linux")
            && !name_lower.contains("android")
            && !name_lower.ends_with(".deb")
            && !name_lower.ends_with(".rpm")
    };

    let arch_ok = if cfg!(target_arch = "aarch64") {
        name_lower.contains("arm64") || name_lower.contains("aarch64")
    } else {
        (name_lower.contains("amd64")
            || name_lower.contains("x86_64")
            || name_lower.contains("64"))
            && !name_lower.contains("arm64")
            && !name_lower.contains("aarch64")
    };

    let ext_ok = name_lower.ends_with(".tar.gz")
        || name_lower.ends_with(".gz")
        || name_lower.ends_with(".zip");

    os_ok && arch_ok && ext_ok
}

fn build_http_client(proxy_port: Option<u16>, timeout_secs: u64) -> anyhow::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .user_agent("CoreFlow/0.2.0")
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(timeout_secs));
    if let Some(port) = proxy_port.filter(|&p| p > 0) {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))?;
        b = b.proxy(proxy);
    } else {
        b = b.no_proxy();
    }
    Ok(b.build()?)
}

async fn fetch_json_with_fallback(
    url: &str,
    mirror_prefix: Option<&str>,
    proxy_port: Option<u16>,
) -> anyhow::Result<serde_json::Value> {
    let mut urls = vec![url.to_string()];
    if let Some(mirror) = mirror_prefix {
        let trimmed = mirror.trim_end_matches('/');
        urls.push(format!("{trimmed}/{url}"));
    }

    let mut last_err = anyhow::anyhow!("GitHub API 请求失败");
    for candidate in urls {
        if let Some(port) = proxy_port.filter(|&p| p > 0)
            && let Ok(client) = build_http_client(Some(port), 15)
            && let Ok(resp) = client.get(&candidate).send().await
            && resp.status().is_success()
            && let Ok(json) = resp.json::<serde_json::Value>().await
        {
            return Ok(json);
        }
        if let Ok(client) = build_http_client(None, 15) {
            match client.get(&candidate).send().await {
                Ok(resp) if resp.status().is_success() => match resp.json().await {
                    Ok(json) => return Ok(json),
                    Err(e) => last_err = anyhow::anyhow!("解析 GitHub API 响应失败: {e}"),
                },
                Ok(resp) => {
                    last_err = anyhow::anyhow!("GitHub API 返回 HTTP {}", resp.status());
                }
                Err(e) => {
                    last_err = anyhow::anyhow!("请求 GitHub API 失败: {e}");
                }
            }
        }
    }
    Err(last_err)
}

async fn read_capped_bytes(mut resp: reqwest::Response) -> anyhow::Result<Vec<u8>> {
    if let Some(cl) = resp.content_length()
        && cl > MAX_DOWNLOAD_ARCHIVE_BYTES
    {
        anyhow::bail!("下载文件体积超过上限 ({cl} 字节)");
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len() as u64 + chunk.len() as u64 > MAX_DOWNLOAD_ARCHIVE_BYTES {
            anyhow::bail!("下载流体积超过上限");
        }
        out.extend_from_slice(&chunk);
    }
    if out.is_empty() {
        anyhow::bail!("下载内容为空");
    }
    Ok(out)
}

async fn download_bytes_direct(url: &str, proxy_port: Option<u16>) -> anyhow::Result<Vec<u8>> {
    if let Some(port) = proxy_port.filter(|&p| p > 0)
        && let Ok(client) = build_http_client(Some(port), 20)
        && let Ok(resp) = client.get(url).send().await
        && resp.status().is_success()
        && let Ok(bytes) = read_capped_bytes(resp).await
    {
        return Ok(bytes);
    }
    let client = build_http_client(None, 20)?;
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        anyhow::bail!("HTTP {}", resp.status());
    }
    read_capped_bytes(resp).await
}

async fn download_bytes_with_mirrors(
    original_url: &str,
    mirror_prefix: Option<&str>,
    proxy_port: Option<u16>,
) -> anyhow::Result<Vec<u8>> {
    let candidates = candidate_github_urls(mirror_prefix, original_url);
    let mut last_err = anyhow::anyhow!("未找到可用下载地址");

    for url in &candidates {
        if let Some(port) = proxy_port.filter(|&p| p > 0)
            && let Ok(client) = build_http_client(Some(port), 90)
        {
            match client.get(url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(bytes) = read_capped_bytes(resp).await {
                        return Ok(bytes);
                    }
                }
                _ => {}
            }
        }

        if let Ok(client) = build_http_client(None, 90) {
            match client.get(url).send().await {
                Ok(resp) if resp.status().is_success() => match read_capped_bytes(resp).await {
                    Ok(bytes) => return Ok(bytes),
                    Err(e) => last_err = anyhow::anyhow!("读取下载流失败: {e}"),
                },
                Ok(resp) => {
                    last_err = anyhow::anyhow!("下载返回状态码 HTTP {}", resp.status());
                }
                Err(e) => {
                    last_err = anyhow::anyhow!("请求下载失败: {e}");
                }
            }
        }
    }

    Err(last_err)
}

fn is_exact_core_binary_name(filename: &str, core_name: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    let core_lower = core_name.to_ascii_lowercase();
    lower == core_lower || lower == format!("{core_lower}.exe")
}

fn is_matching_core_binary_name(filename: &str, core_name: &str) -> bool {
    if is_exact_core_binary_name(filename, core_name) {
        return true;
    }
    let lower = filename.to_ascii_lowercase();
    let core_lower = core_name.to_ascii_lowercase();
    // Only allow platform-suffixed binaries (`mihomo-darwin-arm64`, `mihomo-windows-amd64.exe`),
    // strictly rejecting `sing-box.bash`, `sing-box.fish`, `sing-box.service`, `sing-box.sig`, etc.
    let Some(rest) = lower
        .strip_prefix(&format!("{core_lower}-"))
        .or_else(|| lower.strip_prefix(&format!("{core_lower}_")))
    else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    const FORBIDDEN_SUFFIXES: &[&str] = &[
        ".gz", ".zip", ".tar", ".deb", ".rpm", ".apk", ".txt", ".md", ".dat", ".db", ".mmdb",
        ".srs", ".mrs", ".json", ".yaml", ".yml", ".toml", ".conf", ".bash", ".zsh", ".fish",
        ".sh", ".ps1", ".bat", ".cmd", ".service", ".plist", ".sig", ".asc", ".dgst", ".sha256",
        ".1", ".8",
    ];
    !FORBIDDEN_SUFFIXES.iter().any(|ext| lower.ends_with(ext))
}

fn is_safe_archive_entry_path(entry_path: &str) -> bool {
    if entry_path.is_empty()
        || entry_path.starts_with('/')
        || entry_path.starts_with('\\')
        || entry_path.contains('\0')
    {
        return false;
    }
    for comp in entry_path.split(['/', '\\']) {
        if comp == ".." {
            return false;
        }
    }
    true
}

fn copy_with_limit<R: Read, W: Write>(reader: &mut R, writer: &mut W, max_bytes: u64) -> anyhow::Result<u64> {
    let mut limited = reader.take(max_bytes + 1);
    let copied = std::io::copy(&mut limited, writer)?;
    if copied > max_bytes {
        anyhow::bail!("解压内容超过安全体积上限 ({max_bytes} 字节)");
    }
    if copied == 0 {
        anyhow::bail!("解压得到空内核文件");
    }
    Ok(copied)
}

/// Safely extracts ONLY the target core binary into `out_bin` without ever writing arbitrary
/// archive paths, directories, or symlinks to disk (immune to Zip-Slip & Tar-Slip).
pub fn safe_extract_core_binary(
    archive_path: &Path,
    ext_suffix: &str,
    core_name: &str,
    out_bin: &Path,
) -> anyhow::Result<()> {
    match ext_suffix {
        ".gz" => {
            let file = fs::File::open(archive_path)?;
            let mut decoder = GzDecoder::new(file);
            let mut out = fs::File::create(out_bin)?;
            copy_with_limit(&mut decoder, &mut out, MAX_DECOMPRESSED_BINARY_BYTES)?;
            out.sync_all()?;
            Ok(())
        }
        ".tar.gz" => {
            let file = fs::File::open(archive_path)?;
            let decoder = GzDecoder::new(file);
            extract_from_tar_stream(decoder, core_name, out_bin)
        }
        ".zip" => extract_from_zip_safe(archive_path, core_name, out_bin),
        other => anyhow::bail!("不支持的归档格式: {other}"),
    }
}

/// Pure-Rust POSIX ustar/PAX/GNU-longname tar reader that extracts ONLY a matching regular file
/// directly into `out_bin` with strict path validation and decompression bomb limits.
fn extract_from_tar_stream<R: Read>(
    mut reader: R,
    core_name: &str,
    out_bin: &Path,
) -> anyhow::Result<()> {
    let mut hdr = [0u8; 512];
    let mut next_long_name: Option<String> = None;

    loop {
        if !read_exact_or_eof(&mut reader, &mut hdr)? { break }
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let typeflag = hdr[156];
        let size = parse_tar_size(&hdr[124..136])
            .ok_or_else(|| anyhow::anyhow!("tar 头大小字段非法"))?;
        let raw_name = parse_tar_name(&hdr);
        let entry_name = next_long_name.take().unwrap_or(raw_name);

        let padded_skip = size.div_ceil(512) * 512;

        // GNU LongName ('L') or PAX extended header ('x')
        if typeflag == b'L' && size <= 64 * 1024 {
            let mut name_buf = vec![0u8; size as usize];
            reader.read_exact(&mut name_buf)?;
            skip_exact(&mut reader, padded_skip - size)?;
            let s = String::from_utf8_lossy(&name_buf)
                .trim_end_matches('\0')
                .to_string();
            next_long_name = Some(s);
            continue;
        }
        if typeflag == b'x' && size <= 64 * 1024 {
            let mut pax_buf = vec![0u8; size as usize];
            reader.read_exact(&mut pax_buf)?;
            skip_exact(&mut reader, padded_skip - size)?;
            if let Some(p) = parse_pax_path(&pax_buf) {
                next_long_name = Some(p);
            }
            continue;
        }

        // Only consider regular files (`'0'` or NUL); ignore symlinks, hardlinks, dirs, devices.
        let is_regular = typeflag == b'0' || typeflag == 0;
        if is_regular && is_safe_archive_entry_path(&entry_name) {
            let basename = entry_name.rsplit(['/', '\\']).next().unwrap_or(&entry_name);
            if is_matching_core_binary_name(basename, core_name) {
                if size > MAX_DECOMPRESSED_BINARY_BYTES {
                    anyhow::bail!("tar 内核文件大小超过上限 ({size} 字节)");
                }
                let mut out = fs::File::create(out_bin)?;
                let mut entry_reader = reader.by_ref().take(size);
                copy_with_limit(&mut entry_reader, &mut out, MAX_DECOMPRESSED_BINARY_BYTES)?;
                out.sync_all()?;
                return Ok(());
            }
        }

        if padded_skip > 0 {
            skip_exact(&mut reader, padded_skip)?;
        }
    }

    anyhow::bail!("tar.gz 归档内未找到匹配的可执行文件 {core_name}")
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> anyhow::Result<bool> {
    let mut read_so_far = 0usize;
    while read_so_far < buf.len() {
        let n = reader.read(&mut buf[read_so_far..])?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(false);
            }
            anyhow::bail!("tar 归档截断");
        }
        read_so_far += n;
    }
    Ok(true)
}

fn skip_exact<R: Read>(reader: &mut R, mut remaining: u64) -> anyhow::Result<()> {
    let mut sink = [0u8; 8192];
    while remaining > 0 {
        let to_read = (remaining as usize).min(sink.len());
        let n = reader.read(&mut sink[..to_read])?;
        if n == 0 {
            anyhow::bail!("tar 归档数据截断");
        }
        remaining -= n as u64;
    }
    Ok(())
}

fn parse_tar_size(field: &[u8]) -> Option<u64> {
    if field.is_empty() {
        return None;
    }
    // GNU base-256 extension (high bit set)
    if (field[0] & 0x80) != 0 {
        let mut val = (field[0] & 0x7f) as u64;
        for &b in &field[1..] {
            val = val.checked_shl(8)?.checked_add(b as u64)?;
        }
        return Some(val);
    }
    let s = std::str::from_utf8(field)
        .ok()?
        .trim_matches(|c| c == '\0' || c == ' ');
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn parse_tar_name(hdr: &[u8; 512]) -> String {
    let name = std::str::from_utf8(&hdr[0..100])
        .unwrap_or("")
        .trim_end_matches('\0');
    let prefix = std::str::from_utf8(&hdr[345..500])
        .unwrap_or("")
        .trim_end_matches('\0');
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

fn parse_pax_path(pax: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(pax).ok()?;
    for line in text.lines() {
        if let Some((_, kv)) = line.split_once(' ')
            && let Some(val) = kv.strip_prefix("path=")
        {
            return Some(val.to_string());
        }
    }
    None
}

/// Pure-Rust ZIP reader (Stored + Deflate via `flate2`) that parses the Central Directory,
/// skips directories/symlinks and traversal paths (immune to Zip-Slip), and extracts ONLY
/// the matching core executable directly into `out_bin` with strict decompressed size bounds.
/// Works identically across macOS, Linux, and Windows with zero external `unzip` dependency.
fn extract_from_zip_safe(archive_path: &Path, core_name: &str, out_bin: &Path) -> anyhow::Result<()> {
    let meta = fs::metadata(archive_path)?;
    if meta.len() > MAX_DOWNLOAD_ARCHIVE_BYTES {
        anyhow::bail!("zip 归档体积超过上限");
    }
    let data = fs::read(archive_path)?;
    if data.len() < 22 {
        anyhow::bail!("zip 归档过小或已损坏");
    }

    // Locate End of Central Directory record (PK\x05\x06) within the last 65,557 bytes.
    let search_start = data.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for i in (search_start..=data.len() - 22).rev() {
        if data[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            let comment_len = u16::from_le_bytes([data[i + 20], data[i + 21]]) as usize;
            if i + 22 + comment_len == data.len() {
                eocd_pos = Some(i);
                break;
            }
        }
    }
    let eocd = eocd_pos.ok_or_else(|| anyhow::anyhow!("未找到有效的 zip EOCD 记录"))?;
    let total_entries = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        data[eocd + 12],
        data[eocd + 13],
        data[eocd + 14],
        data[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        data[eocd + 16],
        data[eocd + 17],
        data[eocd + 18],
        data[eocd + 19],
    ]) as usize;

    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| anyhow::anyhow!("zip Central Directory 越界"))?;

    let mut cursor = cd_offset;
    for _ in 0..total_entries {
        if cursor + 46 > cd_end || data[cursor..cursor + 4] != [0x50, 0x4b, 0x01, 0x02] {
            anyhow::bail!("zip Central Directory 条目头无效");
        }
        let version_made_by = u16::from_le_bytes([data[cursor + 4], data[cursor + 5]]);
        let method = u16::from_le_bytes([data[cursor + 10], data[cursor + 11]]);
        let comp_size = u32::from_le_bytes([
            data[cursor + 20],
            data[cursor + 21],
            data[cursor + 22],
            data[cursor + 23],
        ]) as usize;
        let uncomp_size = u32::from_le_bytes([
            data[cursor + 24],
            data[cursor + 25],
            data[cursor + 26],
            data[cursor + 27],
        ]) as u64;
        let name_len = u16::from_le_bytes([data[cursor + 28], data[cursor + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[cursor + 30], data[cursor + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[cursor + 32], data[cursor + 33]]) as usize;
        let ext_attr = u32::from_le_bytes([
            data[cursor + 38],
            data[cursor + 39],
            data[cursor + 40],
            data[cursor + 41],
        ]);
        let local_hdr_offset = u32::from_le_bytes([
            data[cursor + 42],
            data[cursor + 43],
            data[cursor + 44],
            data[cursor + 45],
        ]) as usize;

        let name_start = cursor + 46;
        let name_end = name_start + name_len;
        let next_cursor = name_end + extra_len + comment_len;
        if next_cursor > cd_end {
            anyhow::bail!("zip 条目元数据越界");
        }

        let entry_name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
        cursor = next_cursor;

        // Skip directories and Unix symlinks (S_IFLNK = 0o120000)
        let is_unix_made = (version_made_by >> 8) == 3;
        let unix_mode = (ext_attr >> 16) & 0o170000;
        let is_symlink = is_unix_made && unix_mode == 0o120000;
        let is_dir = entry_name.ends_with('/') || (ext_attr & 0x10) != 0;
        if is_dir || is_symlink || !is_safe_archive_entry_path(&entry_name) {
            continue;
        }

        let basename = entry_name.rsplit(['/', '\\']).next().unwrap_or(&entry_name);
        if !is_matching_core_binary_name(basename, core_name) {
            continue;
        }
        if uncomp_size > MAX_DECOMPRESSED_BINARY_BYTES {
            anyhow::bail!("zip 内核文件体积超过上限 ({uncomp_size} 字节)");
        }

        if local_hdr_offset + 30 > data.len()
            || data[local_hdr_offset..local_hdr_offset + 4] != [0x50, 0x4b, 0x03, 0x04]
        {
            anyhow::bail!("zip 本地文件头无效");
        }
        let lfh_name_len =
            u16::from_le_bytes([data[local_hdr_offset + 26], data[local_hdr_offset + 27]]) as usize;
        let lfh_extra_len =
            u16::from_le_bytes([data[local_hdr_offset + 28], data[local_hdr_offset + 29]]) as usize;
        let data_start = local_hdr_offset + 30 + lfh_name_len + lfh_extra_len;
        let data_end = data_start
            .checked_add(comp_size)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| anyhow::anyhow!("zip 压缩数据越界"))?;
        let comp_slice = &data[data_start..data_end];

        let mut out = fs::File::create(out_bin)?;
        match method {
            0 => {
                let mut reader = comp_slice;
                copy_with_limit(&mut reader, &mut out, MAX_DECOMPRESSED_BINARY_BYTES)?;
            }
            8 => {
                let mut decoder = DeflateDecoder::new(comp_slice);
                copy_with_limit(&mut decoder, &mut out, MAX_DECOMPRESSED_BINARY_BYTES)?;
            }
            other => anyhow::bail!("不支持的 zip 压缩方式: {other}"),
        }
        out.sync_all()?;
        return Ok(());
    }

    anyhow::bail!("zip 归档内未找到匹配的可执行文件 {core_name}")
}

fn probe_core_version(kind: CoreKind, bin: &Path) -> Option<String> {
    let args: &[&str] = match kind {
        CoreKind::SingBox => &["version"],
        CoreKind::Mihomo => &["-v"],
        CoreKind::Xray => &["version"],
    };
    let mut cmd = Command::new(bin);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .next()
        .map(|l| l.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    #[test]
    fn test_semver_comparison_and_asset_matching() {
        assert!(is_semver_newer("0.2.0", "0.1.0"));
        assert!(is_semver_newer("v1.0.0", "0.9.9"));
        assert!(!is_semver_newer("0.1.0", "0.1.0"));
        assert!(is_semver_newer("1.0.0", "1.0.0-rc.1"));
        assert!(!is_semver_newer("1.0.0-rc.1", "1.0.0"));
        assert!(is_semver_newer("1.0.0-beta.2", "1.0.0-beta.1"));
        assert!(!is_semver_newer("1.0.0-beta.1", "1.0.0-beta.2"));

        let os_token = if cfg!(target_os = "macos") {
            "darwin"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else {
            "linux"
        };
        let arch_token = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "amd64"
        };
        let ext = if cfg!(target_os = "windows") {
            "zip"
        } else {
            "gz"
        };
        assert!(matches_current_platform_asset(&format!(
            "mihomo-{os_token}-{arch_token}-v1.19.0.{ext}"
        )));
    }

    #[test]
    fn test_release_tag_mirror_checksum_and_safe_tar_extraction() {
        assert!(validate_release_tag("v1.14.6").is_ok());
        assert!(validate_release_tag("../evil").is_err());
        assert!(validate_release_tag("v1.0?foo=bar").is_err());
        assert!(validate_mirror_prefix(Some("https://mirror.example.com")).is_ok());
        assert!(validate_mirror_prefix(Some("http://insecure.example.com")).is_err());

        let sha = "a".repeat(64);
        let other_sha = "b".repeat(64);
        assert_eq!(
            parse_sha256_from_checksum_text(&format!("SHA2-256= {sha}\n"), "Xray-macos-arm64-v8a.zip")
                .as_deref(),
            Some(sha.as_str())
        );
        // Multi-file checksums must match exact `asset_name` and reject mismatched entries
        let multi = format!(
            "{other_sha}  sing-box-1.14.6-linux-amd64.tar.gz\n{sha}  sing-box-1.14.6-darwin-arm64.tar.gz\n"
        );
        assert_eq!(
            parse_sha256_from_checksum_text(&multi, "sing-box-1.14.6-darwin-arm64.tar.gz")
                .as_deref(),
            Some(sha.as_str())
        );
        assert!(
            parse_sha256_from_checksum_text(&multi, "sing-box-1.14.6-windows-amd64.zip").is_none()
        );
        // BSD `SHA256 (file) = hex` format
        let bsd = format!("SHA256 (mihomo-darwin-arm64.gz) = {sha}\n");
        assert_eq!(
            parse_sha256_from_checksum_text(&bsd, "mihomo-darwin-arm64.gz").as_deref(),
            Some(sha.as_str())
        );

        // `is_matching_core_binary_name` must reject shell completions, units, and signatures
        assert!(is_matching_core_binary_name("sing-box", "sing-box"));
        assert!(is_matching_core_binary_name("sing-box.exe", "sing-box"));
        assert!(is_matching_core_binary_name(
            "mihomo-darwin-arm64-v1.19.0",
            "mihomo"
        ));
        assert!(!is_matching_core_binary_name("sing-box.bash", "sing-box"));
        assert!(!is_matching_core_binary_name("sing-box.fish", "sing-box"));
        assert!(!is_matching_core_binary_name("sing-box.service", "sing-box"));
        assert!(!is_matching_core_binary_name("sing-box.sig", "sing-box"));

        // Build an in-memory .tar.gz containing a traversal entry (../evil) + legitimate sing-box binary
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("test.tar.gz");
        let mut tar_bytes = Vec::new();
        let append_entry = |buf: &mut Vec<u8>, name: &str, typeflag: u8, payload: &[u8]| {
            let mut hdr = [0u8; 512];
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            let size_oct = format!("{:011o}\0", payload.len());
            hdr[124..136].copy_from_slice(size_oct.as_bytes());
            hdr[156] = typeflag;
            buf.extend_from_slice(&hdr);
            buf.extend_from_slice(payload);
            let pad = (512 - (payload.len() % 512)) % 512;
            buf.extend(std::iter::repeat_n(0u8, pad));
        };
        append_entry(&mut tar_bytes, "../sing-box", b'0', b"MALICIOUS");
        append_entry(&mut tar_bytes, "sing-box-1.14.6/sing-box.bash", b'0', b"COMPLETION");
        append_entry(&mut tar_bytes, "sing-box-1.14.6/sing-box", b'2', b"SYMLINK");
        append_entry(&mut tar_bytes, "sing-box-1.14.6/sing-box", b'0', b"GOOD_BIN");
        tar_bytes.extend(std::iter::repeat_n(0u8, 1024));

        {
            let f = fs::File::create(&archive).unwrap();
            let mut enc = GzEncoder::new(f, Compression::default());
            enc.write_all(&tar_bytes).unwrap();
            enc.finish().unwrap();
        }

        let out_bin = dir.path().join("extracted-sing-box");
        safe_extract_core_binary(&archive, ".tar.gz", "sing-box", &out_bin).unwrap();
        assert_eq!(fs::read(&out_bin).unwrap(), b"GOOD_BIN");
    }

    #[test]
    fn test_pure_rust_zip_extraction_deflate_and_zip_slip_rejection() {
        use flate2::write::DeflateEncoder;

        fn build_zip(entries: &[(&str, u16, u16, u32, &[u8])]) -> Vec<u8> {
            let mut buf = Vec::new();
            let mut central = Vec::new();
            for &(name, method, version_made_by, ext_attr, raw_payload) in entries {
                let comp_data: Vec<u8> = if method == 8 {
                    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                    enc.write_all(raw_payload).unwrap();
                    enc.finish().unwrap()
                } else {
                    raw_payload.to_vec()
                };
                let lfh_offset = buf.len() as u32;
                let name_bytes = name.as_bytes();
                let name_len = name_bytes.len() as u16;
                let comp_len = comp_data.len() as u32;
                let uncomp_len = raw_payload.len() as u32;

                // Local File Header (30 bytes + name)
                buf.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
                buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
                buf.extend_from_slice(&0u16.to_le_bytes()); // flags
                buf.extend_from_slice(&method.to_le_bytes());
                buf.extend_from_slice(&0u16.to_le_bytes()); // time
                buf.extend_from_slice(&0u16.to_le_bytes()); // date
                buf.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unchecked)
                buf.extend_from_slice(&comp_len.to_le_bytes());
                buf.extend_from_slice(&uncomp_len.to_le_bytes());
                buf.extend_from_slice(&name_len.to_le_bytes());
                buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
                buf.extend_from_slice(name_bytes);
                buf.extend_from_slice(&comp_data);

                // Central Directory Header (46 bytes + name)
                central.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
                central.extend_from_slice(&version_made_by.to_le_bytes());
                central.extend_from_slice(&20u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&method.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u32.to_le_bytes());
                central.extend_from_slice(&comp_len.to_le_bytes());
                central.extend_from_slice(&uncomp_len.to_le_bytes());
                central.extend_from_slice(&name_len.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes()); // extra len
                central.extend_from_slice(&0u16.to_le_bytes()); // comment len
                central.extend_from_slice(&0u16.to_le_bytes()); // disk
                central.extend_from_slice(&0u16.to_le_bytes()); // internal attr
                central.extend_from_slice(&ext_attr.to_le_bytes());
                central.extend_from_slice(&lfh_offset.to_le_bytes());
                central.extend_from_slice(name_bytes);
            }

            let cd_offset = buf.len() as u32;
            let cd_size = central.len() as u32;
            buf.extend_from_slice(&central);

            // End of Central Directory (22 bytes)
            let count = entries.len() as u16;
            buf.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&count.to_le_bytes());
            buf.extend_from_slice(&count.to_le_bytes());
            buf.extend_from_slice(&cd_size.to_le_bytes());
            buf.extend_from_slice(&cd_offset.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf
        }

        let dir = tempfile::tempdir().unwrap();
        let zip_path = dir.path().join("xray-win.zip");
        // Include Zip-Slip traversal, Unix symlink (version_made_by = 3<<8, S_IFLNK = 0o120000<<16),
        // directory entry, and legitimate Deflate-compressed Windows xray.exe.
        let unix_made = 3u16 << 8;
        let symlink_attr = 0o120777u32 << 16;
        let zip_bytes = build_zip(&[
            ("../xray.exe", 0, 0, 0, b"EVIL_TRAVERSAL"),
            ("xray.exe", 0, unix_made, symlink_attr, b"EVIL_SYMLINK"),
            ("xray.exe/", 0, 0, 0x10, b""),
            ("nested/xray.exe", 8, 0, 0, b"MZ_GOOD_XRAY_WINDOWS_BINARY"),
        ]);
        fs::write(&zip_path, zip_bytes).unwrap();

        let out_bin = dir.path().join("xray.exe");
        safe_extract_core_binary(&zip_path, ".zip", "xray", &out_bin).unwrap();
        assert_eq!(fs::read(&out_bin).unwrap(), b"MZ_GOOD_XRAY_WINDOWS_BINARY");
    }
}
