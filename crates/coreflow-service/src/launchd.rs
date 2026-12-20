use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

use coreflow_ir::CoreKind;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::core_manager::CoreBinaryManager;
use crate::platform::TARGET_NOFILE_LIMIT;

pub const LAUNCHD_LABEL: &str = "com.coreflow.service";
pub const LAUNCHD_PLIST_PATH: &str = "/Library/LaunchDaemons/com.coreflow.service.plist";
pub const INSTALLED_SERVICE_BIN: &str = "/Library/Application Support/CoreFlow/bin/coreflow-service";
pub const INSTALLED_CORES_DIR: &str = "/Library/Application Support/CoreFlow/cores";
pub const AUTHORIZED_CLIENTS_PATH: &str =
    "/Library/Application Support/CoreFlow/authorized_clients.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizedClientEntry {
    pub canonical_path: String,
    pub sha256: String,
    /// Kernel-verified Mach-O Code Directory Hash (`kSecCodeInfoUnique` hex) on macOS,
    /// eliminating on-disk path TOCTOU during IPC peer authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdhash: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthorizedClientsManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apple_team_id: Option<String>,
    pub clients: Vec<AuthorizedClientEntry>,
}

fn escape_plist_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

pub fn render_launchd_plist(binary_path: &str) -> String {
    let escaped_bin = escape_plist_xml(binary_path);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped_bin}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>{TARGET_NOFILE_LIMIT}</integer>
    </dict>
    <key>HardResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>{TARGET_NOFILE_LIMIT}</integer>
    </dict>
    <key>StandardOutPath</key>
    <string>/Library/Logs/CoreFlow/service.stdout.log</string>
    <key>StandardErrorPath</key>
    <string>/Library/Logs/CoreFlow/service.stderr.log</string>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#
    )
}

#[cfg(unix)]
pub(crate) fn ensure_root_owned_dir(path: &Path, mode: u32) -> anyhow::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            anyhow::bail!("安全拒绝：目标路径是符号链接 {}", path.display());
        }
        if !meta.is_dir() {
            anyhow::bail!("目标路径不是目录 {}", path.display());
        }
    } else {
        fs::create_dir_all(path)?;
    }
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("路径包含空字符"))?;
    if unsafe { libc::lchown(c_path.as_ptr(), 0, 0) } != 0 {
        anyhow::bail!(
            "设置目录所有权 root:wheel 失败 ({}): {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(unix)]
pub(crate) fn chown_root_and_chmod(path: &Path, mode: u32) -> anyhow::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        anyhow::bail!("安全拒绝：拒绝修改符号链接权限 {}", path.display());
    }
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("路径包含空字符"))?;
    if unsafe { libc::lchown(c_path.as_ptr(), 0, 0) } != 0 {
        anyhow::bail!(
            "设置文件所有权 root:wheel 失败 ({}): {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(unix)]
pub(crate) fn copy_binary_root_0755(canon_src: &Path, bin_dest: &Path) -> anyhow::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(bin_dest)
        && meta.file_type().is_symlink()
    {
        anyhow::bail!("安全拒绝：安装目标存在符号链接 {}", bin_dest.display());
    }
    if canon_src == bin_dest {
        chown_root_and_chmod(bin_dest, 0o755)?;
        return Ok(());
    }
    let bin_parent = bin_dest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("无法解析安装父目录"))?;
    let tmp_bin = bin_parent.join(format!(
        ".{}.tmp.{}",
        bin_dest
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("bin"),
        Uuid::new_v4().simple()
    ));
    let copy_res: anyhow::Result<()> = (|| {
        use std::os::unix::fs::OpenOptionsExt;
        let mut src = fs::File::open(canon_src)?;
        let mut dst = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_bin)?;
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
        drop(dst);
        #[cfg(target_os = "macos")]
        if query_macos_file_cdhash(&tmp_bin).is_none() {
            let _ = Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&tmp_bin)
                .status();
        }
        chown_root_and_chmod(&tmp_bin, 0o755)?;
        fs::rename(&tmp_bin, bin_dest)?;
        Ok(())
    })();
    if copy_res.is_err() {
        let _ = fs::remove_file(&tmp_bin);
    }
    copy_res
}

/// Copies any bundled core binaries (`sing-box`, `mihomo`, `xray`) from the `.app` bundle
/// (`../Resources/cores`, sibling `cores/`, or `/Applications/CoreFlow.app/Contents/Resources/cores`)
/// into the root-owned `dest_cores_dir` (`0755 root:wheel`) so privileged TUN/Proxy modes work
/// out-of-the-box even when `CoreFlow.app` was installed by a standard user (`501:staff`).
#[cfg(unix)]
pub(crate) fn install_bundled_cores_to_dir(
    canon_service_exe: &Path,
    dest_cores_dir: &Path,
) -> anyhow::Result<usize> {
    ensure_root_owned_dir(dest_cores_dir, 0o755)?;

    let mut source_dirs: Vec<PathBuf> = Vec::new();
    if let Some(exe_dir) = canon_service_exe.parent() {
        source_dirs.push(exe_dir.join("cores"));
        if let Some(contents_dir) = exe_dir.parent() {
            source_dirs.push(contents_dir.join("Resources").join("cores"));
        }
    }
    #[cfg(target_os = "macos")]
    source_dirs.push(PathBuf::from(
        "/Applications/CoreFlow.app/Contents/Resources/cores",
    ));

    let mut installed_count = 0usize;
    for kind in CoreKind::all() {
        let bin_name = kind.binary_name();
        let dest_bin = dest_cores_dir.join(bin_name);
        for src_dir in &source_dirs {
            let candidate = src_dir.join(bin_name);
            let Ok(meta) = fs::symlink_metadata(&candidate) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                continue;
            }
            let Ok(canon_cand) = fs::canonicalize(&candidate) else {
                continue;
            };
            if copy_binary_root_0755(&canon_cand, &dest_bin).is_ok() {
                installed_count += 1;
                break;
            }
        }
    }
    Ok(installed_count)
}

pub fn install_launchd_daemon(current_exe: &Path) -> anyhow::Result<()> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = current_exe;
        anyhow::bail!("--install-launchd 仅支持 macOS 平台（Linux 请使用 --install-systemd，Windows 请使用 --install-service）");
    }

    #[cfg(target_os = "macos")]
    {
        if unsafe { libc::geteuid() } != 0 {
            anyhow::bail!("安装 macOS LaunchDaemon 需要 root 权限，请使用 sudo 运行");
        }

        let canon_exe = fs::canonicalize(current_exe)?;
        if !canon_exe.is_file() {
            anyhow::bail!("当前守护服务二进制无效: {}", canon_exe.display());
        }

        let bin_dest = Path::new(INSTALLED_SERVICE_BIN);
        let plist_dest = Path::new(LAUNCHD_PLIST_PATH);

        for target in [bin_dest, plist_dest] {
            if let Ok(meta) = fs::symlink_metadata(target)
                && meta.file_type().is_symlink()
            {
                anyhow::bail!("安全拒绝：安装目标存在符号链接 {}", target.display());
            }
        }

        ensure_root_owned_dir(Path::new("/Library/Application Support/CoreFlow"), 0o755)?;
        ensure_root_owned_dir(Path::new("/Library/Application Support/CoreFlow/bin"), 0o755)?;
        ensure_root_owned_dir(Path::new(INSTALLED_CORES_DIR), 0o755)?;
        ensure_root_owned_dir(Path::new("/Library/Logs/CoreFlow"), 0o755)?;
        ensure_root_owned_dir(Path::new("/var/run/coreflow"), 0o755)?;

        // Stop any previously loaded LaunchDaemon BEFORE atomically replacing the binary & plist.
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", "system", LAUNCHD_PLIST_PATH])
            .status();

        copy_binary_root_0755(&canon_exe, bin_dest)?;

        // Install bundled proxy cores (`sing-box`, `mihomo`, `xray`) as `0755 root:wheel`.
        let copied_cores = install_bundled_cores_to_dir(&canon_exe, Path::new(INSTALLED_CORES_DIR))?;
        tracing::info!(
            copied_cores,
            dest = INSTALLED_CORES_DIR,
            "Installed bundled proxy cores into root-owned directory"
        );

        let plist = render_launchd_plist(INSTALLED_SERVICE_BIN);
        let plist_parent = plist_dest
            .parent()
            .ok_or_else(|| anyhow::anyhow!("无法解析 LaunchDaemons 目录"))?;
        let tmp_plist = plist_parent.join(format!(
            ".{LAUNCHD_LABEL}.plist.tmp.{}",
            Uuid::new_v4().simple()
        ));
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp_plist)?;
            f.write_all(plist.as_bytes())?;
            f.sync_all()?;
        }
        chown_root_and_chmod(&tmp_plist, 0o644)?;
        fs::rename(&tmp_plist, plist_dest)?;

        write_authorized_clients_manifest_to(
            &canon_exe,
            bin_dest,
            Path::new(AUTHORIZED_CLIENTS_PATH),
        )?;

        let status = Command::new("/bin/launchctl")
            .args(["bootstrap", "system", LAUNCHD_PLIST_PATH])
            .status()?;
        if !status.success() {
            anyhow::bail!("launchctl bootstrap system 失败: {status}");
        }
        Ok(())
    }
}

#[cfg(unix)]
pub(crate) fn write_authorized_clients_manifest_to(
    source_service_exe: &Path,
    installed_service_exe: &Path,
    manifest_dest: &Path,
) -> anyhow::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(manifest_dest)
        && meta.file_type().is_symlink()
    {
        anyhow::bail!(
            "安全拒绝：授权客户端清单存在符号链接 {}",
            manifest_dest.display()
        );
    }

    let mut candidates: Vec<PathBuf> = vec![
        source_service_exe.to_path_buf(),
        installed_service_exe.to_path_buf(),
        PathBuf::from("/Applications/CoreFlow.app/Contents/MacOS/coreflow-gui"),
        PathBuf::from("/Applications/CoreFlow.app/Contents/MacOS/coreflow-service"),
        PathBuf::from("/opt/coreflow/coreflow-gui"),
        PathBuf::from("/usr/bin/coreflow-gui"),
        PathBuf::from("/usr/local/bin/coreflow-gui"),
    ];
    if let Some(sibling_dir) = source_service_exe.parent() {
        candidates.push(sibling_dir.join("coreflow-gui"));
        candidates.push(sibling_dir.join("CoreFlow"));
    }

    let mut seen = std::collections::HashSet::new();
    let mut entries = Vec::new();
    for cand in candidates {
        let Ok(meta) = fs::symlink_metadata(&cand) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(canon) = fs::canonicalize(&cand) else {
            continue;
        };
        let canon_str = canon.to_string_lossy().into_owned();
        if !seen.insert(canon_str.clone()) {
            continue;
        }
        #[cfg(target_os = "macos")]
        let mut cdhash = query_macos_file_cdhash(&canon);
        #[cfg(target_os = "macos")]
        if cdhash.is_none() {
            // Ensure unsigned Intel x86_64 local builds receive an ad-hoc CodeDirectory so
            // kernel `SecCodeCheckValidity` + `kSecCodeInfoUnique` CDHash pinning always holds.
            let _ = Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&canon)
                .status();
            cdhash = query_macos_file_cdhash(&canon);
        }
        #[cfg(not(target_os = "macos"))]
        let cdhash = None;

        if let Ok(sha256) = CoreBinaryManager::compute_sha256(&canon) {
            entries.push(AuthorizedClientEntry {
                canonical_path: canon_str,
                sha256,
                cdhash,
            });
        }
    }

    let payload = serde_json::to_vec_pretty(&AuthorizedClientsManifest {
        apple_team_id: option_env!("COREFLOW_APPLE_TEAM_ID").map(str::to_string),
        clients: entries,
    })?;
    let parent = manifest_dest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("无法解析授权清单父目录"))?;
    let tmp = parent.join(format!(
        ".authorized_clients.tmp.{}",
        Uuid::new_v4().simple()
    ));
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        f.write_all(&payload)?;
        f.sync_all()?;
    }
    chown_root_and_chmod(&tmp, 0o600)?;
    fs::rename(&tmp, manifest_dest)?;
    Ok(())
}

/// Extracts the lowercase hex Mach-O Code Directory Hash (`kSecCodeInfoUnique`) from a static or
/// dynamic `SecCodeRef` (`Security.framework`).
#[cfg(target_os = "macos")]
pub fn extract_cdhash_from_sec_code(code_ref: *const std::ffi::c_void) -> Option<String> {
    use std::ffi::c_void;
    use std::ptr;

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecCodeInfoUnique: *const c_void;
        fn SecCodeCopySigningInformation(
            code: *const c_void,
            flags: u32,
            information: *mut *const c_void,
        ) -> i32;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFDictionaryGetValue(dict: *const c_void, key: *const c_void) -> *const c_void;
        fn CFDataGetLength(the_data: *const c_void) -> isize;
        fn CFDataGetBytePtr(the_data: *const c_void) -> *const u8;
        fn CFRelease(cf: *const c_void);
    }

    if code_ref.is_null() {
        return None;
    }
    unsafe {
        let mut info: *const c_void = ptr::null();
        if SecCodeCopySigningInformation(code_ref, 0, &mut info) != 0 || info.is_null() {
            return None;
        }
        let data_ref = CFDictionaryGetValue(info, kSecCodeInfoUnique);
        let mut out = None;
        if !data_ref.is_null() {
            let len = CFDataGetLength(data_ref);
            let ptr_bytes = CFDataGetBytePtr(data_ref);
            if len > 0 && len <= 128 && !ptr_bytes.is_null() {
                let slice = std::slice::from_raw_parts(ptr_bytes, len as usize);
                out = Some(hex::encode(slice));
            }
        }
        CFRelease(info);
        out
    }
}

/// Computes the Mach-O `CDHash` (`kSecCodeInfoUnique`) of an on-disk executable via `SecStaticCodeCreateWithPath`.
#[cfg(target_os = "macos")]
pub fn query_macos_file_cdhash(path: &Path) -> Option<String> {
    use std::ffi::c_void;
    use std::os::unix::ffi::OsStrExt;
    use std::ptr;

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecStaticCodeCreateWithPath(
            path: *const c_void,
            flags: u32,
            static_code: *mut *const c_void,
        ) -> i32;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: *const c_void,
            buffer: *const u8,
            buf_len: isize,
            is_directory: u8,
        ) -> *const c_void;
        fn CFRelease(cf: *const c_void);
    }

    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return None;
    }
    unsafe {
        let url = CFURLCreateFromFileSystemRepresentation(
            ptr::null(),
            bytes.as_ptr(),
            bytes.len() as isize,
            0,
        );
        if url.is_null() {
            return None;
        }
        let mut static_code: *const c_void = ptr::null();
        let rc = SecStaticCodeCreateWithPath(url, 0, &mut static_code);
        CFRelease(url);
        if rc != 0 || static_code.is_null() {
            return None;
        }
        let cdhash = extract_cdhash_from_sec_code(static_code);
        CFRelease(static_code);
        cdhash
    }
}

pub fn uninstall_launchd_daemon() -> anyhow::Result<()> {
    #[cfg(not(target_os = "macos"))]
    {
        anyhow::bail!("--uninstall-launchd 仅支持 macOS 平台");
    }

    #[cfg(target_os = "macos")]
    {
        if unsafe { libc::geteuid() } != 0 {
            anyhow::bail!("卸载 macOS LaunchDaemon 需要 root 权限，请使用 sudo 运行");
        }

        let _ = Command::new("/bin/launchctl")
            .args(["bootout", "system", LAUNCHD_PLIST_PATH])
            .status();
        if let Ok(meta) = fs::symlink_metadata(LAUNCHD_PLIST_PATH)
            && !meta.file_type().is_symlink()
        {
            fs::remove_file(LAUNCHD_PLIST_PATH)?;
        }
        if let Ok(meta) = fs::symlink_metadata(AUTHORIZED_CLIENTS_PATH)
            && !meta.file_type().is_symlink()
        {
            let _ = fs::remove_file(AUTHORIZED_CLIENTS_PATH);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_launchd_plist_contains_nofile_limits_and_xml_escaping() {
        let plist = render_launchd_plist("/Library/Application Support/CoreFlow & Co/bin/svc");
        assert!(plist.contains("<key>SoftResourceLimits</key>"));
        assert!(plist.contains("<key>HardResourceLimits</key>"));
        assert!(plist.contains("<integer>65536</integer>"));
        assert!(plist.contains("CoreFlow &amp; Co"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_macos_live_and_static_cdhash_consistency() {
        use std::ffi::c_void;
        use std::ptr;

        #[link(name = "Security", kind = "framework")]
        unsafe extern "C" {
            static kSecGuestAttributePid: *const c_void;
            fn SecCodeCopyGuestWithAttributes(
                host: *const c_void,
                attributes: *const c_void,
                flags: u32,
                guest: *mut *const c_void,
            ) -> i32;
            fn SecCodeCheckValidity(
                code: *const c_void,
                flags: u32,
                requirement: *const c_void,
            ) -> i32;
        }
        #[link(name = "CoreFoundation", kind = "framework")]
        unsafe extern "C" {
            fn CFNumberCreate(
                allocator: *const c_void,
                the_type: isize,
                value_ptr: *const c_void,
            ) -> *const c_void;
            fn CFDictionaryCreate(
                allocator: *const c_void,
                keys: *const *const c_void,
                values: *const *const c_void,
                num_values: isize,
                key_callbacks: *const c_void,
                value_callbacks: *const c_void,
            ) -> *const c_void;
            fn CFRelease(cf: *const c_void);
            static kCFTypeDictionaryKeyCallBacks: c_void;
            static kCFTypeDictionaryValueCallBacks: c_void;
        }

        let dir = tempfile::tempdir().unwrap();
        let signed_bin = dir.path().join("cf-cdhash-probe");
        fs::copy("/bin/sleep", &signed_bin).unwrap();
        let status = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&signed_bin)
            .status()
            .unwrap();
        assert!(status.success(), "ad-hoc codesign failed");

        let file_cdhash =
            query_macos_file_cdhash(&signed_bin).expect("ad-hoc signed Mach-O must expose CDHash");
        assert!(file_cdhash.len() >= 40);

        let mut child = Command::new(&signed_bin).arg("5").spawn().unwrap();
        let pid = child.id() as i32;

        let live_cdhash = unsafe {
            let cf_pid = CFNumberCreate(
                ptr::null(),
                3,
                (&pid as *const i32) as *const c_void,
            );
            let keys = [kSecGuestAttributePid];
            let vals = [cf_pid];
            let attrs = CFDictionaryCreate(
                ptr::null(),
                keys.as_ptr(),
                vals.as_ptr(),
                1,
                &kCFTypeDictionaryKeyCallBacks as *const c_void,
                &kCFTypeDictionaryValueCallBacks as *const c_void,
            );
            CFRelease(cf_pid);
            let mut guest: *const c_void = ptr::null();
            assert_eq!(SecCodeCopyGuestWithAttributes(ptr::null(), attrs, 0, &mut guest), 0);
            CFRelease(attrs);
            assert_eq!(SecCodeCheckValidity(guest, 0, ptr::null()), 0);
            let h = extract_cdhash_from_sec_code(guest);
            CFRelease(guest);
            h
        }
        .expect("live guest SecCodeRef must expose kSecCodeInfoUnique CDHash");

        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(file_cdhash, live_cdhash);
    }
}
