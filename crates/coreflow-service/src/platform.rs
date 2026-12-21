//! Cross-platform privilege detection, file-descriptor resource limits, Windows SDDL DACL
//! enforcement (`NamedPipeServer` + `%ProgramData%\CoreFlow`), Linux `systemd` unit installation,
//! and Windows SCM service registration.

#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;

use serde::{Deserialize, Serialize};

pub const TARGET_NOFILE_LIMIT: u64 = 65_536;
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const LINUX_SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/coreflow-service.service";
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const LINUX_INSTALLED_SERVICE_BIN: &str = "/opt/coreflow/coreflow-service";
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const LINUX_PRIVILEGED_BASE_DIR: &str = "/var/lib/coreflow";
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const LINUX_AUTHORIZED_CLIENTS_PATH: &str = "/etc/coreflow/authorized_clients.json";
#[cfg_attr(not(any(windows, test)), allow(unused_imports))]
pub use coreflow_ir::WINDOWS_SCM_SERVICE_NAME;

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
            let new_max =
                if is_root && rlim.rlim_max != libc::RLIM_INFINITY && rlim.rlim_max < desired {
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

/// Persisted list of clients allowed to drive the privileged daemon (`authorized_clients.json`),
/// written by the elevated installer into an administrator-owned location.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(windows, allow(dead_code))]
pub struct AuthorizedClientEntry {
    pub canonical_path: String,
    pub sha256: String,
    /// Kernel-verified Mach-O Code Directory Hash (`kSecCodeInfoUnique` hex) on macOS,
    /// eliminating on-disk path TOCTOU during IPC peer authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdhash: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(windows, allow(dead_code))]
pub struct AuthorizedClientsManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apple_team_id: Option<String>,
    #[serde(default)]
    pub clients: Vec<AuthorizedClientEntry>,
    /// Linux: desktop user IDs allowed to connect (the user who authorized the installation).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_uids: Vec<u32>,
    /// Windows: desktop user SIDs allowed to connect to the LocalSystem service pipe.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_user_sids: Vec<String>,
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn sid_aces(rights: &str, inherit: &str, sids: &[String]) -> String {
    sids.iter()
        .filter(|sid| is_valid_sid_string(sid))
        .map(|sid| format!("(A;{inherit};{rights};;;{sid})"))
        .collect()
}

/// Builds the SDDL DACL string for the Windows Named Pipe `\\.\pipe\coreflow-service`:
/// - **Privileged**: `SYSTEM` (`SY`) + `Administrators` (`BA`) full control, read/write only for the
///   desktop user SIDs authorized at installation time (`authorized_clients.json`)
/// - **User-mode**: `SYSTEM` + `Administrators` + exact current user SID (or `OW`) full control
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn windows_pipe_sddl(
    is_privileged: bool,
    current_user_sid: Option<&str>,
    authorized_sids: &[String],
) -> String {
    if is_privileged {
        format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA){}",
            sid_aces("GRGW", "", authorized_sids)
        )
    } else if let Some(sid) = current_user_sid.filter(|s| is_valid_sid_string(s)) {
        format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})")
    } else {
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)".to_string()
    }
}

/// Builds the SDDL DACL string for `ipc.token`:
/// - **Privileged (`%ProgramData%\CoreFlow\run\ipc.token`)**: `SYSTEM` + `Administrators` full control;
///   read-only (`GR`) for the authorized desktop user SIDs only.
/// - **User-mode**: `SYSTEM` + `Administrators` + exact current user SID full control.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn windows_ipc_token_sddl(
    is_privileged: bool,
    current_user_sid: Option<&str>,
    authorized_sids: &[String],
) -> String {
    if is_privileged {
        format!(
            "D:PAI(A;;GA;;;SY)(A;;GA;;;BA){}",
            sid_aces("GR", "", authorized_sids)
        )
    } else if let Some(sid) = current_user_sid.filter(|s| is_valid_sid_string(s)) {
        format!("D:PAI(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})")
    } else {
        "D:PAI(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)".to_string()
    }
}

/// Owner `Administrators` + `SYSTEM`/`Administrators` full control only.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn windows_admin_only_dir_sddl() -> &'static str {
    "O:BAD:PAI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
}

/// Owner `Administrators`; authenticated users may read and execute (core binaries, manifest).
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn windows_cores_dir_sddl() -> &'static str {
    "O:BAD:PAI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;AU)"
}

/// Owner `Administrators`; the authorized desktop users may read the IPC token directory.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn windows_run_dir_sddl(authorized_sids: &[String]) -> String {
    format!(
        "O:BAD:PAI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA){}",
        sid_aces("GRGX", "OICI", authorized_sids)
    )
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn is_valid_sid_string(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid.len() <= 128
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b'-'))
}

#[cfg(windows)]
mod win_security {
    use super::*;
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const WIN_LOCAL_SYSTEM_SID: u32 = 22;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Luid {
        low_part: u32,
        high_part: i32,
    }

    #[repr(C)]
    struct LuidAndAttributes {
        luid: Luid,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenPrivileges {
        privilege_count: u32,
        privileges: [LuidAndAttributes; 1],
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
        fn GetSecurityDescriptorOwner(
            security_descriptor: *mut c_void,
            p_owner: *mut *mut c_void,
            lpb_owner_defaulted: *mut i32,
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
        fn GetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn LookupPrivilegeValueW(system_name: *const u16, name: *const u16, luid: *mut Luid)
        -> i32;
        fn AdjustTokenPrivileges(
            token_handle: *mut c_void,
            disable_all_privileges: i32,
            new_state: *const TokenPrivileges,
            buffer_length: u32,
            previous_state: *mut TokenPrivileges,
            return_length: *mut u32,
        ) -> i32;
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

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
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

    /// Enables a privilege (e.g. `SeTakeOwnershipPrivilege`) on the current process token.
    fn enable_privilege(name: &str) -> bool {
        let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let mut token: *mut c_void = std::ptr::null_mut();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            ) == 0
                || token.is_null()
            {
                return false;
            }
            let _token_guard = HandleGuard(token);
            let mut luid = Luid {
                low_part: 0,
                high_part: 0,
            };
            if LookupPrivilegeValueW(std::ptr::null(), wide_name.as_ptr(), &mut luid) == 0 {
                return false;
            }
            let privileges = TokenPrivileges {
                privilege_count: 1,
                privileges: [LuidAndAttributes {
                    luid,
                    attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            AdjustTokenPrivileges(
                token,
                0,
                &privileges,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) != 0
        }
    }

    pub fn create_named_pipe_with_sddl(
        pipe_name: &str,
        first_instance: bool,
        is_privileged: bool,
        authorized_sids: &[String],
    ) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        use tokio::net::windows::named_pipe::ServerOptions;

        let sid = (!is_privileged)
            .then(coreflow_ir::winsec::current_process_user_sid)
            .flatten();
        let sddl = windows_pipe_sddl(is_privileged, sid.as_deref(), authorized_sids);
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

    /// Applies an SDDL security descriptor to a file or directory: the protected DACL, plus the
    /// owner when the SDDL specifies one (`O:BA`). Taking ownership away from a squatting user
    /// enables `SeTakeOwnershipPrivilege` / `SeRestorePrivilege` and retries.
    pub fn apply_windows_path_sddl(path: &Path, sddl: &str) -> io::Result<()> {
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let wide_path = wide(path);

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

            let mut owner_ptr: *mut c_void = std::ptr::null_mut();
            let mut owner_defaulted: i32 = 0;
            if GetSecurityDescriptorOwner(sd, &mut owner_ptr, &mut owner_defaulted) == 0 {
                owner_ptr = std::ptr::null_mut();
            }

            let mut info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
            if !owner_ptr.is_null() {
                info |= OWNER_SECURITY_INFORMATION;
            }
            let apply = || {
                SetNamedSecurityInfoW(
                    wide_path.as_ptr(),
                    SE_FILE_OBJECT,
                    info,
                    owner_ptr,
                    std::ptr::null_mut(),
                    dacl_ptr,
                    std::ptr::null_mut(),
                )
            };
            let mut rc = apply();
            if rc != 0 && !owner_ptr.is_null() {
                let _ = enable_privilege("SeTakeOwnershipPrivilege");
                let _ = enable_privilege("SeRestorePrivilege");
                rc = apply();
            }
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc as i32));
            }
            Ok(())
        }
    }

    /// String SID of the owner of a file or directory.
    pub fn path_owner_sid(path: &Path) -> Option<String> {
        let wide_path = wide(path);
        unsafe {
            let mut owner: *mut c_void = std::ptr::null_mut();
            let mut sd: *mut c_void = std::ptr::null_mut();
            let rc = GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            );
            if rc != 0 || sd.is_null() {
                return None;
            }
            let _sd_guard = LocalAllocGuard(sd);
            coreflow_ir::winsec::sid_to_string(owner)
        }
    }
}

#[cfg(windows)]
pub use win_security::{
    apply_windows_path_sddl, create_named_pipe_with_sddl, path_owner_sid,
    query_windows_token_elevated_or_system,
};

/// Owners allowed for CoreFlow's privileged directories and executables on Windows.
#[cfg(windows)]
pub fn windows_owner_is_trusted(sid: &str) -> bool {
    use coreflow_ir::winsec::{
        BUILTIN_ADMINISTRATORS_SID, LOCAL_SYSTEM_SID, TRUSTED_INSTALLER_SID,
    };
    sid == LOCAL_SYSTEM_SID || sid == BUILTIN_ADMINISTRATORS_SID || sid == TRUSTED_INSTALLER_SID
}

#[cfg(windows)]
pub fn windows_path_owner_is_trusted(path: &Path) -> bool {
    path_owner_sid(path).is_some_and(|sid| windows_owner_is_trusted(&sid))
}

/// Creates `dir`, applies `sddl` (owner `Administrators` + protected DACL), verifies the owner and
/// removes entries a non-administrator planted there before the directory was secured.
#[cfg(windows)]
fn harden_windows_dir(dir: &Path, sddl: &str) -> anyhow::Result<()> {
    use coreflow_ir::trf;

    fs::create_dir_all(dir)?;
    let shown = dir.display();
    apply_windows_path_sddl(dir, sddl).map_err(|e| {
        anyhow::anyhow!(trf!(
            "加固 Windows 目录 ACL 失败 ({shown}): {e}",
            "Failed to secure Windows directory ACL ({shown}): {e}"
        ))
    })?;
    if !windows_path_owner_is_trusted(dir) {
        anyhow::bail!(trf!(
            "安全拒绝：目录 {shown} 的所有者不是 SYSTEM / Administrators",
            "Refusing to continue: {shown} is not owned by SYSTEM / Administrators"
        ));
    }
    for entry in fs::read_dir(dir)?.flatten() {
        let path = entry.path();
        if windows_path_owner_is_trusted(&path) {
            continue;
        }
        tracing::warn!(
            "Removing {} planted by an unprivileged owner inside a privileged CoreFlow directory",
            path.display()
        );
        let is_real_dir = fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir());
        let removed = if is_real_dir {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        let shown = path.display();
        removed.map_err(|e| {
            anyhow::anyhow!(trf!(
                "无法清理非管理员写入的文件 {shown}: {e}",
                "Failed to remove {shown} written by a non-administrator: {e}"
            ))
        })?;
    }
    Ok(())
}

#[cfg(windows)]
pub fn harden_windows_service_dirs(base_dir: &Path) -> anyhow::Result<()> {
    if !is_privileged_process() {
        return Ok(());
    }
    harden_windows_dir(base_dir, windows_cores_dir_sddl())?;
    harden_windows_dir(&base_dir.join("cores"), windows_cores_dir_sddl())?;
    for admin_sub in ["state", "runtime"] {
        harden_windows_dir(&base_dir.join(admin_sub), windows_admin_only_dir_sddl())?;
    }
    let sids = load_windows_authorized_sids(base_dir);
    harden_windows_dir(&base_dir.join("run"), &windows_run_dir_sddl(&sids))?;
    Ok(())
}

#[cfg(windows)]
pub fn harden_windows_ipc_token_acl(
    token_path: &Path,
    authorized_sids: &[String],
) -> anyhow::Result<()> {
    let privileged = is_privileged_process();
    let sid = (!privileged)
        .then(coreflow_ir::winsec::current_process_user_sid)
        .flatten();
    let sddl = windows_ipc_token_sddl(privileged, sid.as_deref(), authorized_sids);
    apply_windows_path_sddl(token_path, &sddl).map_err(|e| {
        anyhow::anyhow!(coreflow_ir::trf!(
            "加固 Windows ipc.token ACL 失败: {e}",
            "Failed to secure the Windows ipc.token ACL: {e}"
        ))
    })
}

#[cfg(windows)]
pub fn windows_authorized_clients_path(base_dir: &Path) -> PathBuf {
    base_dir.join("authorized_clients.json")
}

/// Desktop user SIDs the elevated installer authorized to use the LocalSystem service.
#[cfg(windows)]
pub fn load_windows_authorized_sids(base_dir: &Path) -> Vec<String> {
    let path = windows_authorized_clients_path(base_dir);
    if !windows_path_owner_is_trusted(&path) {
        return Vec::new();
    }
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<AuthorizedClientsManifest>(&raw).ok())
        .map(|m| {
            m.allowed_user_sids
                .into_iter()
                .filter(|sid| is_valid_sid_string(sid))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(windows)]
fn write_windows_authorized_manifest(base_dir: &Path, sids: &[String]) -> anyhow::Result<()> {
    let manifest = AuthorizedClientsManifest {
        allowed_user_sids: sids.to_vec(),
        ..Default::default()
    };
    let dest = windows_authorized_clients_path(base_dir);
    let tmp = base_dir.join(format!(
        ".authorized_clients.{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    fs::write(&tmp, serde_json::to_vec_pretty(&manifest)?)?;
    // Ensure owner is `BUILTIN\Administrators` (`O:BA`) even when GPO sets `TokenOwner` to the
    // elevated user's own SID, so `windows_path_owner_is_trusted` always trusts the manifest.
    let _ = apply_windows_path_sddl(&tmp, windows_cores_dir_sddl());
    fs::rename(&tmp, &dest)?;
    let _ = apply_windows_path_sddl(&dest, windows_cores_dir_sddl());
    Ok(())
}

/// Deterministic Windows Firewall rule name for a CoreFlow daemon or proxy core executable.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn windows_firewall_rule_name(exe_path: &Path) -> Option<String> {
    let raw = exe_path.to_string_lossy();
    let fname = raw.rsplit(['/', '\\']).next()?.trim();
    let stem = fname
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(fname)
        .trim()
        .to_ascii_lowercase();
    if stem.is_empty()
        || !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    Some(format!("CoreFlow TUN - {stem}"))
}

/// Registers program-scoped inbound/outbound Windows Defender Firewall rules so Wintun adapters
/// (classified as `Public` / `Unidentified network` by NLA) do not silently drop `TunStack::System`
/// or `TunStack::Mixed` redirected TCP packets when cores run non-interactively in Session 0.
#[cfg(windows)]
pub fn ensure_windows_firewall_allow_rule(exe_path: &Path) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let Some(rule_name) = windows_firewall_rule_name(exe_path) else {
        return;
    };
    let clean_prog = coreflow_ir::strip_windows_verbatim_prefix_str(&exe_path.to_string_lossy());
    if clean_prog.is_empty() || clean_prog.chars().any(|c| c.is_control() || c == '"') {
        return;
    }
    let _ = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={rule_name}"),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    for dir in ["in", "out"] {
        let _ = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={rule_name}"),
                &format!("dir={dir}"),
                "action=allow",
                &format!("program={clean_prog}"),
                "enable=yes",
                "profile=any",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
}

#[cfg(windows)]
fn remove_windows_firewall_rules() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    for stem in ["coreflow-service", "sing-box", "mihomo", "xray"] {
        let _ = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name=CoreFlow TUN - {stem}"),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
}

/// Ensures `wintun.dll` exists inside `cores_dir` (next to `sing-box.exe` and `mihomo.exe`, which
/// load `wintun.dll` with `LOAD_LIBRARY_SEARCH_APPLICATION_DIR`).
#[cfg(windows)]
pub fn ensure_windows_wintun_in_cores_dir(cores_dir: &Path) {
    let target = cores_dir.join("wintun.dll");
    if target.is_file() && windows_path_owner_is_trusted(&target) {
        return;
    }
    let mut sources = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        sources.push(dir.join("wintun.dll"));
        sources.push(dir.join("cores").join("wintun.dll"));
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        sources.push(PathBuf::from(pf).join("CoreFlow").join("wintun.dll"));
    }
    for src in sources {
        if src.is_file() && fs::copy(&src, &target).is_ok() {
            let _ = apply_windows_path_sddl(&target, windows_cores_dir_sddl());
            break;
        }
    }
}

/// Renders a hardened `systemd` unit file for Linux privileged `coreflow-service`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub fn render_systemd_unit(binary_path: &str, data_dir: &str) -> String {
    include_str!("../../../platforms/linux/coreflow-service.service.in")
        .replace("@BINARY_PATH@", binary_path)
        .replace("@DATA_DIR@", data_dir)
        .replace("@NOFILE_LIMIT@", &TARGET_NOFILE_LIMIT.to_string())
}

/// Desktop user who authorized the installation through `pkexec` (`PKEXEC_UID`) or `sudo`
/// (`SUDO_UID`); only that user may drive the privileged daemon afterwards.
#[cfg(target_os = "linux")]
fn installing_desktop_uids() -> Vec<u32> {
    ["PKEXEC_UID", "SUDO_UID"]
        .iter()
        .filter_map(|var| std::env::var(var).ok())
        .filter_map(|v| v.trim().parse::<u32>().ok())
        .filter(|&uid| uid != 0)
        .take(1)
        .collect()
}

pub fn install_systemd_service(current_exe: &Path) -> anyhow::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = current_exe;
        anyhow::bail!(coreflow_ir::trf!(
            "--install-systemd 仅支持 Linux 平台",
            "--install-systemd is Linux only"
        ));
    }

    #[cfg(target_os = "linux")]
    {
        use uuid::Uuid;

        if unsafe { libc::geteuid() } != 0 {
            anyhow::bail!(coreflow_ir::trf!(
                "安装 Linux systemd 守护服务需要 root 权限（请通过 pkexec 或 sudo 运行）",
                "Installing the Linux systemd service requires root (run it through pkexec or sudo)"
            ));
        }
        let canon_exe = fs::canonicalize(current_exe)?;
        if !canon_exe.is_file() {
            anyhow::bail!(coreflow_ir::trf!(
                "当前守护服务二进制无效: {}",
                "The current service binary is invalid: {}",
                canon_exe.display()
            ));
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
            &installing_desktop_uids(),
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
            anyhow::bail!(coreflow_ir::trf!(
                "systemctl enable --now coreflow-service 失败: {status}",
                "systemctl enable --now coreflow-service failed: {status}"
            ));
        }
        Ok(())
    }
}

pub fn uninstall_systemd_service() -> anyhow::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        anyhow::bail!(coreflow_ir::trf!(
            "--uninstall-systemd 仅支持 Linux 平台",
            "--uninstall-systemd is Linux only"
        ));
    }

    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } != 0 {
            anyhow::bail!(coreflow_ir::trf!(
                "卸载 Linux systemd 守护服务需要 root 权限",
                "Uninstalling the Linux systemd service requires root"
            ));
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

pub fn install_windows_service(
    current_exe: &Path,
    authorized_sids: &[String],
) -> anyhow::Result<()> {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (current_exe, authorized_sids);
        anyhow::bail!(coreflow_ir::trf!(
            "--install-service 仅支持 Windows 平台",
            "--install-service is Windows only"
        ));
    }

    #[cfg(target_os = "windows")]
    {
        use std::ffi::{OsStr, OsString};
        use std::time::Duration;

        use windows_service::service::{
            ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl,
            ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType,
            ServiceType,
        };
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

        if !is_privileged_process() {
            anyhow::bail!(coreflow_ir::trf!(
                "注册 Windows 系统服务需要管理员 (Administrator) 权限",
                "Registering the Windows service requires administrator rights"
            ));
        }

        let mut sids: Vec<String> = authorized_sids
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| is_valid_sid_string(s))
            .collect();
        if sids.is_empty()
            && let Some(own) = coreflow_ir::winsec::current_process_user_sid()
            && own != coreflow_ir::winsec::LOCAL_SYSTEM_SID
        {
            sids.push(own);
        }
        sids.sort();
        sids.dedup();

        let canon_exe = fs::canonicalize(current_exe)?;
        let prog_files =
            std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        let install_dir = PathBuf::from(prog_files).join("CoreFlow");
        let base_dir = default_privileged_base_dir();

        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )?;
        let access = ServiceAccess::QUERY_STATUS
            | ServiceAccess::START
            | ServiceAccess::STOP
            | ServiceAccess::CHANGE_CONFIG
            | ServiceAccess::DELETE;
        let existing = manager.open_service(WINDOWS_SCM_SERVICE_NAME, access).ok();
        // Stop any running service and stale core child BEFORE overwriting `.exe` / `wintun.dll`.
        if let Some(service) = existing.as_ref() {
            stop_windows_service_and_wait(service);
        }
        coreflow_adapter::SidecarManager::sweep_stale_orphan(
            &base_dir.join("state").join("core.pid"),
        );

        fs::create_dir_all(&install_dir)?;
        apply_windows_path_sddl(&install_dir, windows_cores_dir_sddl())?;

        fs::create_dir_all(&base_dir)?;
        apply_windows_path_sddl(&base_dir, windows_cores_dir_sddl())?;
        write_windows_authorized_manifest(&base_dir, &sids)?;
        harden_windows_service_dirs(&base_dir)?;

        let dest_exe = install_dir.join("coreflow-service.exe");
        if fs::canonicalize(&dest_exe).ok().as_deref() != Some(canon_exe.as_path()) {
            fs::copy(&canon_exe, &dest_exe)?;
        }
        apply_windows_path_sddl(&dest_exe, windows_cores_dir_sddl())?;
        ensure_windows_firewall_allow_rule(&dest_exe);

        // Stage `wintun.dll` into BOTH `%ProgramFiles%\CoreFlow\wintun.dll` (for `WinTunSplitBackend`)
        // AND `%ProgramData%\CoreFlow\cores\wintun.dll` (next to `sing-box.exe` and `mihomo.exe`,
        // which load `wintun.dll` via `LOAD_LIBRARY_SEARCH_APPLICATION_DIR`).
        let dest_cores = base_dir.join("cores");
        let mut dll_sources = Vec::new();
        if let Some(src_dir) = canon_exe.parent() {
            dll_sources.push(src_dir.join("wintun.dll"));
            dll_sources.push(src_dir.join("cores").join("wintun.dll"));
        }
        dll_sources.push(install_dir.join("wintun.dll"));
        if let Some(src_dll) = dll_sources.into_iter().find(|p| p.is_file()) {
            let src_canon = fs::canonicalize(&src_dll).ok();
            for dst_dll in [
                install_dir.join("wintun.dll"),
                dest_cores.join("wintun.dll"),
            ] {
                if fs::canonicalize(&dst_dll).ok() != src_canon {
                    fs::copy(&src_dll, &dst_dll)?;
                }
                apply_windows_path_sddl(&dst_dll, windows_cores_dir_sddl())?;
            }
        }

        // Copy bundled cores into `%ProgramData%\CoreFlow\cores` and pin their digests.
        if let Some(exe_dir) = canon_exe.parent() {
            for src_dir in [exe_dir.join("cores"), exe_dir.to_path_buf()] {
                for kind in coreflow_ir::CoreKind::all() {
                    let bin_name = format!("{}.exe", kind.binary_name());
                    let src_bin = src_dir.join(&bin_name);
                    if src_bin.is_file() {
                        let dest_bin = dest_cores.join(&bin_name);
                        if fs::canonicalize(&dest_bin).ok() != fs::canonicalize(&src_bin).ok() {
                            fs::copy(&src_bin, &dest_bin)?;
                        }
                        apply_windows_path_sddl(&dest_bin, windows_cores_dir_sddl())?;
                        crate::core_manager::record_trusted_core_digest(&base_dir, &dest_bin)?;
                        if kind == coreflow_ir::CoreKind::Xray {
                            for data in ["geoip.dat", "geosite.dat"] {
                                let data_src = src_dir.join(data);
                                if data_src.is_file() {
                                    let data_dst = dest_cores.join(data);
                                    if fs::canonicalize(&data_dst).ok()
                                        != fs::canonicalize(&data_src).ok()
                                    {
                                        fs::copy(&data_src, &data_dst)?;
                                    }
                                    apply_windows_path_sddl(&data_dst, windows_cores_dir_sddl())?;
                                }
                            }
                        }
                    }
                }
            }
        }
        for kind in coreflow_ir::CoreKind::all() {
            let dest_bin = dest_cores.join(format!("{}.exe", kind.binary_name()));
            if dest_bin.is_file() {
                ensure_windows_firewall_allow_rule(&dest_bin);
            }
        }

        let info = ServiceInfo {
            name: OsString::from(WINDOWS_SCM_SERVICE_NAME),
            display_name: OsString::from("CoreFlow Proxy Service"),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: dest_exe,
            launch_arguments: vec![OsString::from("--windows-service")],
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };
        let service = match existing {
            Some(service) => {
                service.change_config(&info)?;
                service
            }
            None => manager.create_service(&info, access)?,
        };
        let _ = service.set_description(
            "CoreFlow privileged proxy daemon: TUN, routes, DNS and system proxy with fail-safe recovery",
        );
        let restart = |secs: u64| ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(secs),
        };
        let _ = service.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart(5), restart(15), restart(60)]),
        });
        let _ = service.set_failure_actions_on_non_crash_failures(true);
        service.start::<&OsStr>(&[])?;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn stop_windows_service_and_wait(service: &windows_service::service::Service) {
    use std::time::{Duration, Instant};
    use windows_service::service::ServiceState;

    if service
        .query_status()
        .is_ok_and(|st| st.current_state == ServiceState::Stopped)
    {
        return;
    }
    let _ = service.stop();
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        match service.query_status() {
            Ok(st) if st.current_state == ServiceState::Stopped => return,
            Ok(_) => std::thread::sleep(Duration::from_millis(250)),
            Err(_) => return,
        }
    }
}

pub fn uninstall_windows_service() -> anyhow::Result<()> {
    #[cfg(not(target_os = "windows"))]
    {
        anyhow::bail!(coreflow_ir::trf!(
            "--uninstall-service 仅支持 Windows 平台",
            "--uninstall-service is Windows only"
        ));
    }

    #[cfg(target_os = "windows")]
    {
        use windows_service::service::ServiceAccess;
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

        if !is_privileged_process() {
            anyhow::bail!(coreflow_ir::trf!(
                "卸载 Windows 系统服务需要管理员 (Administrator) 权限",
                "Uninstalling the Windows service requires administrator rights"
            ));
        }
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let service = manager.open_service(
            WINDOWS_SCM_SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        )?;
        stop_windows_service_and_wait(&service);
        service.delete()?;
        remove_windows_firewall_rules();
        let _ = fs::remove_file(windows_authorized_clients_path(
            &default_privileged_base_dir(),
        ));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windows_sddl_builders_and_systemd_unit_rendering() {
        let authorized = vec![
            "S-1-5-21-100-200-300-1001".to_string(),
            "S-1-5)(A;;GA;;;WD".to_string(),
        ];
        let priv_pipe = windows_pipe_sddl(true, None, &authorized);
        assert_eq!(
            priv_pipe,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-21-100-200-300-1001)"
        );
        // Without an installation-time authorization only SYSTEM / Administrators may connect;
        // interactive users (`IU`) are never granted access.
        assert_eq!(
            windows_pipe_sddl(true, None, &[]),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        );

        let priv_tok = windows_ipc_token_sddl(true, None, &authorized);
        assert_eq!(
            priv_tok,
            "D:PAI(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;S-1-5-21-100-200-300-1001)"
        );
        assert!(!priv_tok.contains(";IU)"));

        let user_tok = windows_ipc_token_sddl(false, Some("S-1-5-21-100-200-300-1001"), &[]);
        assert_eq!(
            user_tok,
            "D:PAI(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-100-200-300-1001)"
        );

        // Malicious SID injection attempt falls back to OW
        let bad_sid = windows_ipc_token_sddl(false, Some("S-1-5)(A;;GA;;;WD"), &[]);
        assert_eq!(bad_sid, "D:PAI(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)");

        assert_eq!(
            windows_admin_only_dir_sddl(),
            "O:BAD:PAI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
        );
        assert_eq!(
            windows_cores_dir_sddl(),
            "O:BAD:PAI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;AU)"
        );
        assert_eq!(
            windows_run_dir_sddl(&authorized),
            "O:BAD:PAI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;S-1-5-21-100-200-300-1001)"
        );
        assert_eq!(WINDOWS_SCM_SERVICE_NAME, "CoreFlowService");
        assert_eq!(
            windows_firewall_rule_name(Path::new(r"C:\ProgramData\CoreFlow\cores\sing-box.exe")),
            Some("CoreFlow TUN - sing-box".to_string())
        );
        assert_eq!(windows_firewall_rule_name(Path::new("bad;name.exe")), None);
        assert_eq!(
            coreflow_ir::strip_windows_verbatim_prefix_str(
                r"\\?\C:\Program Files\CoreFlow\coreflow-service.exe"
            ),
            r"C:\Program Files\CoreFlow\coreflow-service.exe"
        );
        assert_eq!(
            coreflow_ir::strip_windows_verbatim_prefix_str(r"\\?\UNC\srv\share\coreflow.exe"),
            r"\\srv\share\coreflow.exe"
        );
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
        assert!(
            unit.contains("ExecStart=/opt/coreflow/coreflow-service --data-dir /var/lib/coreflow")
        );
        for directive in [
            "NoNewPrivileges=yes",
            "ProtectSystem=full",
            "PrivateTmp=yes",
            "RestrictSUIDSGID=yes",
            "CapabilityBoundingSet=CAP_NET_ADMIN ",
        ] {
            assert!(unit.contains(directive), "missing {directive}");
        }
        assert!(!unit.contains("CAP_SYS_ADMIN"));
        assert!(!unit.contains("ProtectSystem=false"));
    }
}
