//! Cross-platform privilege detection, file-descriptor resource limits, Windows SDDL DACL
//! enforcement (`NamedPipeServer` + `%ProgramData%\CoreFlow`), Linux `systemd` unit installation,
//! and Windows SCM service registration.

use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::fs;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::process::Command;

pub const TARGET_NOFILE_LIMIT: u64 = 65_536;
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const LINUX_SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/coreflow-service.service";
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const LINUX_INSTALLED_SERVICE_BIN: &str = "/opt/coreflow/coreflow-service";
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const LINUX_PRIVILEGED_BASE_DIR: &str = "/var/lib/coreflow";
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const LINUX_AUTHORIZED_CLIENTS_PATH: &str = "/etc/coreflow/authorized_clients.json";
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub const WINDOWS_SCM_SERVICE_NAME: &str = "CoreFlowService";

/// Returns `true` when the current `coreflow-service` process runs with OS-level administrative
/// privileges:
/// - **Unix (macOS / Linux)**: `geteuid() == 0` (`root`)
/// - **Windows**: Elevated Administrator token (`TokenElevation != 0`) OR `NT AUTHORITY\SYSTEM` (`S-1-5-18`)
pub fn is_privileged_process() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }

    #[cfg(windows)]
    {
        static ELEVATED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ELEVATED.get_or_init(query_windows_token_elevated_or_system)
    }
}

/// Returns the root/administrator-owned base directory for `coreflow-service`:
/// - **macOS**: `/Library/Application Support/CoreFlow`
/// - **Linux**: `/var/lib/coreflow`
/// - **Windows**: `%ProgramData%\CoreFlow` (typically `C:\ProgramData\CoreFlow`)
pub fn default_privileged_base_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/CoreFlow")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from(LINUX_PRIVILEGED_BASE_DIR)
    }
    #[cfg(target_os = "windows")]
    {
        let prog_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        PathBuf::from(prog_data).join("CoreFlow")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        PathBuf::from("/var/lib/coreflow")
    }
}

/// Raises `RLIMIT_NOFILE` at daemon startup so `SmoltcpNetstack` (`4096` TCP + `2048` UDP sessions)
/// and sidecar cores never hit macOS/Linux default soft descriptor limits (`256` / `1024`).
pub fn raise_fd_limits() {
    #[cfg(unix)]
    unsafe {
        let mut rlim = std::mem::zeroed::<libc::rlimit>();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) != 0 {
            return;
        }
        let is_root = libc::geteuid() == 0;
        for target in [TARGET_NOFILE_LIMIT, 32_768, 16_384, 10_240] {
            let desired = target as libc::rlim_t;
            let new_max = if is_root && rlim.rlim_max != libc::RLIM_INFINITY && rlim.rlim_max < desired
            {
                desired
            } else {
                rlim.rlim_max
            };
            let new_cur = if new_max == libc::RLIM_INFINITY {
                desired
            } else {
                desired.min(new_max)
            };
            if new_cur <= rlim.rlim_cur {
                return;
            }
            let candidate = libc::rlimit {
                rlim_cur: new_cur,
                rlim_max: new_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &candidate) == 0 {
                tracing::debug!(nofile = new_cur, "Raised RLIMIT_NOFILE descriptor limit");
                return;
            }
        }
    }
}

/// Builds the SDDL DACL string for the Windows Named Pipe `\\.\pipe\coreflow-service`:
/// - **Privileged**: `SYSTEM` (`SY`) + `Administrators` (`BA`) full control, `Interactive Users` (`IU`) read/write
/// - **User-mode**: `SYSTEM` + `Administrators` + exact current user SID (or `OW`) full control
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn windows_pipe_sddl(is_privileged: bool, current_user_sid: Option<&str>) -> String {
    if is_privileged {
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)".to_string()
    } else if let Some(sid) = current_user_sid.filter(|s| is_valid_sid_string(s)) {
        format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})")
    } else {
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)".to_string()
    }
}

/// Builds the SDDL DACL string for `ipc.token`:
/// - **Privileged (`%ProgramData%\CoreFlow\run\ipc.token`)**: `SYSTEM` + `Administrators` full control;
///   authenticated interactive desktop users (`IU`) read-only (`GR`) so the desktop GUI can authenticate
///   to a `LocalSystem` Windows service while blocking non-interactive/network/service accounts.
/// - **User-mode**: `SYSTEM` + `Administrators` + exact current user SID full control.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn windows_ipc_token_sddl(is_privileged: bool, current_user_sid: Option<&str>) -> String {
    if is_privileged {
        "D:PAI(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;IU)".to_string()
    } else if let Some(sid) = current_user_sid.filter(|s| is_valid_sid_string(s)) {
        format!("D:PAI(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})")
    } else {
        "D:PAI(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)".to_string()
    }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn windows_admin_only_dir_sddl() -> &'static str {
    "D:PAI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn windows_cores_dir_sddl() -> &'static str {
    "D:PAI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;AU)"
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn windows_run_dir_sddl() -> &'static str {
    "D:PAI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;IU)"
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn is_valid_sid_string(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid.len() <= 128
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b's' | b'-'))
}

#[cfg(windows)]
mod win_security {
    use super::*;
    use std::ffi::c_void;
    use std::io;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const WIN_LOCAL_SYSTEM_SID: u32 = 22;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn CreateWellKnownSid(
            well_known_sid_type: u32,
            domain_sid: *mut c_void,
            p_sid: *mut u8,
            cb_sid: *mut u32,
        ) -> i32;
        fn CheckTokenMembership(
            token_handle: *mut c_void,
            sid_to_check: *mut c_void,
            is_member: *mut i32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
    }

    struct LocalAllocGuard(*mut c_void);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub fn query_windows_token_elevated_or_system() -> bool {
        unsafe {
            // 1. Check `NT AUTHORITY\SYSTEM` membership (`WinLocalSystemSid = 22`)
            let mut sid_buf = [0u8; 68];
            let mut sid_len = sid_buf.len() as u32;
            if CreateWellKnownSid(
                WIN_LOCAL_SYSTEM_SID,
                std::ptr::null_mut(),
                sid_buf.as_mut_ptr(),
                &mut sid_len,
            ) != 0
            {
                let mut is_system: i32 = 0;
                if CheckTokenMembership(
                    std::ptr::null_mut(),
                    sid_buf.as_mut_ptr().cast::<c_void>(),
                    &mut is_system,
                ) != 0
                    && is_system != 0
                {
                    return true;
                }
            }

            // 2. Check `TokenElevation` (`TokenIsElevated != 0`)
            let mut token: *mut c_void = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
                || token.is_null()
            {
                return false;
            }
            let _token_guard = HandleGuard(token);

            let mut elevation = TokenElevation {
                token_is_elevated: 0,
            };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&mut elevation as *mut TokenElevation).cast::<c_void>(),
                std::mem::size_of::<TokenElevation>() as u32,
                &mut ret_len,
            );
            ok != 0 && elevation.token_is_elevated != 0
        }
    }

    pub fn current_process_user_sid() -> Option<String> {
        unsafe {
            let mut token: *mut c_void = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
                || token.is_null()
            {
                return None;
            }
            let _token_guard = HandleGuard(token);

            let mut needed: u32 = 0;
            let _ = GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                std::ptr::null_mut(),
                0,
                &mut needed,
            );
            if needed == 0 || needed > 4096 {
                return None;
            }
            let mut buf = vec![0u8; needed as usize];
            if GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            ) == 0
            {
                return None;
            }
            let user = std::ptr::read_unaligned(buf.as_ptr().cast::<SidAndAttributes>());
            if user.sid.is_null() {
                return None;
            }
            let mut wide_ptr: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.sid, &mut wide_ptr) == 0 || wide_ptr.is_null() {
                return None;
            }
            let _free = LocalAllocGuard(wide_ptr.cast::<c_void>());
            let mut len = 0usize;
            while len < 256 && *wide_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_ptr, len);
            Some(String::from_utf16_lossy(slice))
        }
    }

    pub fn create_named_pipe_with_sddl(
        pipe_name: &str,
        first_instance: bool,
        is_privileged: bool,
    ) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        use tokio::net::windows::named_pipe::ServerOptions;

        let sid = (!is_privileged).then(current_process_user_sid).flatten();
        let sddl = windows_pipe_sddl(is_privileged, sid.as_deref());
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

        unsafe {
            let mut sd: *mut c_void = std::ptr::null_mut();
            let mut sd_size: u32 = 0;
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut sd_size,
            ) == 0
                || sd.is_null()
            {
                return Err(io::Error::last_os_error());
            }
            let _sd_guard = LocalAllocGuard(sd);

            let mut sa = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: sd,
                b_inherit_handle: 0,
            };

            let mut opts = ServerOptions::new();
            opts.first_pipe_instance(first_instance)
                .reject_remote_clients(true);
            opts.create_with_security_attributes_raw(
                pipe_name,
                (&mut sa as *mut SecurityAttributes).cast::<c_void>(),
            )
        }
    }

    pub fn apply_windows_path_sddl(path: &Path, sddl: &str) -> io::Result<()> {
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        use std::os::windows::ffi::OsStrExt;

        unsafe {
            let mut sd: *mut c_void = std::ptr::null_mut();
            let mut sd_size: u32 = 0;
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut sd_size,
            ) == 0
                || sd.is_null()
            {
                return Err(io::Error::last_os_error());
            }
            let _sd_guard = LocalAllocGuard(sd);

            let mut dacl_present: i32 = 0;
            let mut dacl_ptr: *mut c_void = std::ptr::null_mut();
            let mut dacl_defaulted: i32 = 0;
            if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted)
                == 0
                || dacl_present == 0
            {
                return Err(io::Error::last_os_error());
            }

            let rc = SetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl_ptr,
                std::ptr::null_mut(),
            );
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc as i32));
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
pub use win_security::{
    apply_windows_path_sddl, create_named_pipe_with_sddl, current_process_user_sid,
    query_windows_token_elevated_or_system,
};

#[cfg(windows)]
pub fn harden_windows_service_dirs(base_dir: &Path) -> anyhow::Result<()> {
    if !is_privileged_process() {
        return Ok(());
    }
    fs::create_dir_all(base_dir)?;
    let _ = apply_windows_path_sddl(base_dir, windows_cores_dir_sddl());

    let cores_dir = base_dir.join("cores");
    fs::create_dir_all(&cores_dir)?;
    apply_windows_path_sddl(&cores_dir, windows_cores_dir_sddl())
        .map_err(|e| anyhow::anyhow!("加固 Windows cores 目录 ACL 失败: {e}"))?;

    for admin_sub in ["state", "runtime"] {
        let dir = base_dir.join(admin_sub);
        fs::create_dir_all(&dir)?;
        apply_windows_path_sddl(&dir, windows_admin_only_dir_sddl())
            .map_err(|e| anyhow::anyhow!("加固 Windows {admin_sub} 目录 ACL 失败: {e}"))?;
    }

    let run_dir = base_dir.join("run");
    fs::create_dir_all(&run_dir)?;
    apply_windows_path_sddl(&run_dir, windows_run_dir_sddl())
        .map_err(|e| anyhow::anyhow!("加固 Windows run 目录 ACL 失败: {e}"))?;

    Ok(())
}

#[cfg(windows)]
pub fn harden_windows_ipc_token_acl(token_path: &Path) -> anyhow::Result<()> {
    let privileged = is_privileged_process();
    let sid = (!privileged).then(current_process_user_sid).flatten();
    let sddl = windows_ipc_token_sddl(privileged, sid.as_deref());
    apply_windows_path_sddl(token_path, &sddl)
        .map_err(|e| anyhow::anyhow!("加固 Windows ipc.token ACL 失败: {e}"))
}

/// Renders a hardened `systemd` unit file for Linux privileged `coreflow-service`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub fn render_systemd_unit(binary_path: &str, data_dir: &str) -> String {
    format!(
        "[Unit]\n\
Description=CoreFlow Privileged Proxy Daemon\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={binary_path} --data-dir {data_dir}\n\
Restart=on-failure\n\
RestartSec=2s\n\
LimitNOFILE={TARGET_NOFILE_LIMIT}\n\
ProtectSystem=false\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

pub fn install_systemd_service(current_exe: &Path) -> anyhow::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = current_exe;
        anyhow::bail!("--install-systemd 仅支持 Linux 平台");
    }

    #[cfg(target_os = "linux")]
    {
        use uuid::Uuid;

        if unsafe { libc::geteuid() } != 0 {
            anyhow::bail!("安装 Linux systemd 守护服务需要 root 权限（请通过 pkexec 或 sudo 运行）");
        }
        let canon_exe = fs::canonicalize(current_exe)?;
        if !canon_exe.is_file() {
            anyhow::bail!("当前守护服务二进制无效: {}", canon_exe.display());
        }

        crate::launchd::ensure_root_owned_dir(Path::new("/opt/coreflow"), 0o755)?;
        crate::launchd::ensure_root_owned_dir(Path::new(LINUX_PRIVILEGED_BASE_DIR), 0o755)?;
        crate::launchd::ensure_root_owned_dir(
            &Path::new(LINUX_PRIVILEGED_BASE_DIR).join("cores"),
            0o755,
        )?;
        crate::launchd::ensure_root_owned_dir(Path::new("/var/run/coreflow"), 0o755)?;
        crate::launchd::ensure_root_owned_dir(Path::new("/etc/coreflow"), 0o755)?;

        let _ = Command::new("systemctl")
            .args(["stop", "coreflow-service"])
            .status();

        let bin_dest = Path::new(LINUX_INSTALLED_SERVICE_BIN);
        crate::launchd::copy_binary_root_0755(&canon_exe, bin_dest)?;
        crate::launchd::install_bundled_cores_to_dir(
            &canon_exe,
            &Path::new(LINUX_PRIVILEGED_BASE_DIR).join("cores"),
        )?;
        crate::launchd::write_authorized_clients_manifest_to(
            &canon_exe,
            bin_dest,
            Path::new(LINUX_AUTHORIZED_CLIENTS_PATH),
        )?;

        let unit = render_systemd_unit(LINUX_INSTALLED_SERVICE_BIN, LINUX_PRIVILEGED_BASE_DIR);
        let unit_dest = Path::new(LINUX_SYSTEMD_UNIT_PATH);
        let tmp_unit = Path::new("/etc/systemd/system")
            .join(format!(".coreflow-service.tmp.{}", Uuid::new_v4().simple()));
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&tmp_unit)?;
            f.write_all(unit.as_bytes())?;
            f.sync_all()?;
        }
        crate::launchd::chown_root_and_chmod(&tmp_unit, 0o644)?;
        fs::rename(&tmp_unit, unit_dest)?;

        let _ = Command::new("systemctl").arg("daemon-reload").status();
        let status = Command::new("systemctl")
            .args(["enable", "--now", "coreflow-service"])
            .status()?;
        if !status.success() {
            anyhow::bail!("systemctl enable --now coreflow-service 失败: {status}");
        }
        Ok(())
    }
}

pub fn uninstall_systemd_service() -> anyhow::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        anyhow::bail!("--uninstall-systemd 仅支持 Linux 平台");
    }

    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            anyhow::bail!("卸载 Linux systemd 守护服务需要 root 权限");
        }
        let _ = Command::new("systemctl")
            .args(["disable", "--now", "coreflow-service"])
            .status();
        if let Ok(meta) = fs::symlink_metadata(LINUX_SYSTEMD_UNIT_PATH)
            && !meta.file_type().is_symlink()
        {
            let _ = fs::remove_file(LINUX_SYSTEMD_UNIT_PATH);
        }
        if let Ok(meta) = fs::symlink_metadata(LINUX_AUTHORIZED_CLIENTS_PATH)
            && !meta.file_type().is_symlink()
        {
            let _ = fs::remove_file(LINUX_AUTHORIZED_CLIENTS_PATH);
        }
        let _ = Command::new("systemctl").arg("daemon-reload").status();
        Ok(())
    }
}

pub fn install_windows_service(current_exe: &Path) -> anyhow::Result<()> {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = current_exe;
        anyhow::bail!("--install-service 仅支持 Windows 平台");
    }

    #[cfg(target_os = "windows")]
    {
        if !is_privileged_process() {
            anyhow::bail!("注册 Windows 系统服务需要管理员 (Administrator) 权限");
        }
        let canon_exe = fs::canonicalize(current_exe)?;
        let prog_files =
            std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        let install_dir = PathBuf::from(prog_files).join("CoreFlow");
        fs::create_dir_all(&install_dir)?;
        let _ = apply_windows_path_sddl(&install_dir, windows_cores_dir_sddl());

        let base_dir = default_privileged_base_dir();
        harden_windows_service_dirs(&base_dir)?;

        let _ = Command::new("sc.exe")
            .args(["stop", WINDOWS_SCM_SERVICE_NAME])
            .status();
        let _ = Command::new("sc.exe")
            .args(["delete", WINDOWS_SCM_SERVICE_NAME])
            .status();

        let dest_exe = install_dir.join("coreflow-service.exe");
        if canon_exe != dest_exe {
            fs::copy(&canon_exe, &dest_exe)?;
        }

        // Copy bundled cores into `%ProgramData%\CoreFlow\cores`
        let dest_cores = base_dir.join("cores");
        if let Some(exe_dir) = canon_exe.parent() {
            for src_dir in [exe_dir.join("cores"), exe_dir.to_path_buf()] {
                for kind in coreflow_ir::CoreKind::all() {
                    let bin_name = format!("{}.exe", kind.binary_name());
                    let src_bin = src_dir.join(&bin_name);
                    if src_bin.is_file() {
                        let _ = fs::copy(&src_bin, dest_cores.join(&bin_name));
                    }
                }
            }
        }

        let bin_arg = format!("\"{}\"", dest_exe.display());
        let create_status = Command::new("sc.exe")
            .args([
                "create",
                WINDOWS_SCM_SERVICE_NAME,
                &format!("binPath= {bin_arg}"),
                "start= auto",
                "DisplayName= CoreFlow Proxy Service",
            ])
            .status()?;
        if !create_status.success() {
            anyhow::bail!("sc.exe create {WINDOWS_SCM_SERVICE_NAME} 失败: {create_status}");
        }
        let _ = Command::new("sc.exe")
            .args(["start", WINDOWS_SCM_SERVICE_NAME])
            .status();
        Ok(())
    }
}

pub fn uninstall_windows_service() -> anyhow::Result<()> {
    #[cfg(not(target_os = "windows"))]
    {
        anyhow::bail!("--uninstall-service 仅支持 Windows 平台");
    }

    #[cfg(target_os = "windows")]
    {
        if !is_privileged_process() {
            anyhow::bail!("卸载 Windows 系统服务需要管理员 (Administrator) 权限");
        }
        let _ = Command::new("sc.exe")
            .args(["stop", WINDOWS_SCM_SERVICE_NAME])
            .status();
        let status = Command::new("sc.exe")
            .args(["delete", WINDOWS_SCM_SERVICE_NAME])
            .status()?;
        if !status.success() {
            anyhow::bail!("sc.exe delete {WINDOWS_SCM_SERVICE_NAME} 失败: {status}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windows_sddl_builders_and_systemd_unit_rendering() {
        let priv_pipe = windows_pipe_sddl(true, None);
        assert_eq!(priv_pipe, "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");

        let priv_tok = windows_ipc_token_sddl(true, None);
        assert_eq!(priv_tok, "D:PAI(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;IU)");

        let user_tok = windows_ipc_token_sddl(false, Some("S-1-5-21-100-200-300-1001"));
        assert_eq!(
            user_tok,
            "D:PAI(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-100-200-300-1001)"
        );

        // Malicious SID injection attempt falls back to OW
        let bad_sid = windows_ipc_token_sddl(false, Some("S-1-5)(A;;GA;;;WD"));
        assert_eq!(bad_sid, "D:PAI(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)");

        assert_eq!(
            windows_admin_only_dir_sddl(),
            "D:PAI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
        );
        assert_eq!(
            windows_cores_dir_sddl(),
            "D:PAI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;AU)"
        );
        assert_eq!(
            windows_run_dir_sddl(),
            "D:PAI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;IU)"
        );
        assert_eq!(WINDOWS_SCM_SERVICE_NAME, "CoreFlowService");
        assert_eq!(
            LINUX_SYSTEMD_UNIT_PATH,
            "/etc/systemd/system/coreflow-service.service"
        );
        assert_eq!(
            LINUX_AUTHORIZED_CLIENTS_PATH,
            "/etc/coreflow/authorized_clients.json"
        );

        let unit = render_systemd_unit(LINUX_INSTALLED_SERVICE_BIN, LINUX_PRIVILEGED_BASE_DIR);
        assert!(unit.contains("LimitNOFILE=65536"));
        assert!(unit.contains("ExecStart=/opt/coreflow/coreflow-service --data-dir /var/lib/coreflow"));
    }
}
