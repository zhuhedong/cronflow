//! Local IPC client authentication for `coreflow-service`: kernel-attested peer identity
//! (`LOCAL_PEERCRED` / `LOCAL_PEERTOKEN` / `SO_PEERCRED`), code-signature and install-location trust
//! checks, the installing-user allowlist, and the rejection frame sent to unauthorized clients.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::time::Duration;

use coreflow_ir::{IpcFrame, IpcResult};
use futures::SinkExt;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

#[cfg(target_os = "linux")]
use crate::core_manager::CoreBinaryManager;
#[cfg(unix)]
use crate::core_manager::is_trusted_binary_path;
#[cfg(target_os = "macos")]
use crate::launchd::{AUTHORIZED_CLIENTS_PATH, extract_cdhash_from_sec_code};
#[cfg(unix)]
use crate::platform::AuthorizedClientsManifest;

/// Maximum allowed IPC frame payload before `AuthHello` completes (4 KiB), preventing unauthenticated
/// memory exhaustion prior to token validation.
pub(crate) const MAX_PREAUTH_FRAME_BYTES: usize = 4 * 1024;

/// Error code sent to a client the daemon refuses to serve; the GUI stops reconnecting to this
/// endpoint and offers re-authorization or the unprivileged user-mode daemon instead.
pub(crate) const CLIENT_NOT_AUTHORIZED_CODE: &str = "CLIENT_NOT_AUTHORIZED";

fn client_not_authorized_message() -> String {
    coreflow_ir::i18n::tr(
        "守护服务未授权当前客户端（应用升级、移动位置或重新编译后需要重新授权）。请在「设置」中重新执行一键授权启用守护服务，或改用免授权的系统代理模式。",
        "The privileged service did not authorize this client (re-authorization is required after an upgrade, move or rebuild). Re-run the one-click service authorization in Settings, or switch to the unprivileged System Proxy mode.",
    )
    .to_string()
}

/// Writes one `CLIENT_NOT_AUTHORIZED` response frame and closes the stream.
pub(crate) async fn reject_ipc_client<S>(stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let frame = IpcFrame::Response {
        request_id: Uuid::nil(),
        result: IpcResult::Err {
            code: CLIENT_NOT_AUTHORIZED_CODE.to_string(),
            message: client_not_authorized_message(),
        },
    };
    let mut framed = Framed::new(
        stream,
        LengthDelimitedCodec::builder()
            .max_frame_length(MAX_PREAUTH_FRAME_BYTES)
            .new_codec(),
    );
    if let Ok(raw) = serde_json::to_vec(&frame) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            framed.send(tokio_util::bytes::Bytes::from(raw)),
        )
        .await;
    }
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        SinkExt::<tokio_util::bytes::Bytes>::close(&mut framed),
    )
    .await;
}

/// Kernel-attested identity of a Unix-socket peer, captured right after `accept`.
#[cfg(unix)]
pub(crate) struct UnixPeerIdentity {
    uid: u32,
    pid: Option<i32>,
    #[cfg(target_os = "macos")]
    audit_token: Option<[u32; 8]>,
}

#[cfg(unix)]
pub(crate) fn collect_unix_peer_identity(stream: &UnixStream) -> Result<UnixPeerIdentity, String> {
    let cred = stream
        .peer_cred()
        .map_err(|e| format!("cannot read peer credentials: {e}"))?;
    Ok(UnixPeerIdentity {
        uid: cred.uid(),
        pid: cred.pid(),
        #[cfg(target_os = "macos")]
        audit_token: macos_peer_audit_token(stream),
    })
}

/// Reads the peer's `audit_token_t` (`LOCAL_PEERTOKEN`), which — unlike a PID — cannot be reused
/// by another process between `connect` and verification.
#[cfg(target_os = "macos")]
fn macos_peer_audit_token(stream: &UnixStream) -> Option<[u32; 8]> {
    use std::os::fd::AsRawFd;
    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERTOKEN: libc::c_int = 0x006;
    let mut token = [0u32; 8];
    let mut len = std::mem::size_of_val(&token) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            SOL_LOCAL,
            LOCAL_PEERTOKEN,
            token.as_mut_ptr().cast::<std::ffi::c_void>(),
            &mut len,
        )
    };
    (rc == 0 && len as usize == std::mem::size_of_val(&token)).then_some(token)
}

/// Verifies local Unix peer credentials (`LOCAL_PEERCRED` / `LOCAL_PEERTOKEN` on macOS,
/// `SO_PEERCRED` on Linux):
/// - Non-root daemon: strictly requires `peer_uid == my_uid`.
/// - Root daemon: allows `peer_uid == 0`, or the authorized desktop user running a verified
///   CoreFlow client (audit-token `SecCode` with Hardened Runtime + TeamID / pinned CDHash on
///   macOS; installing user + root-owned or manifest-pinned binary on Linux).
#[cfg(unix)]
pub(crate) fn verify_unix_peer(peer: &UnixPeerIdentity) -> Result<(), String> {
    let peer_uid = peer.uid;
    let my_uid = unsafe { libc::geteuid() };

    if my_uid != 0 {
        if peer_uid != my_uid {
            return Err(format!("UID mismatch (peer={peer_uid}, self={my_uid})"));
        }
        return Ok(());
    }

    if peer_uid == 0 {
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata("/dev/console")
            .map_err(|e| format!("cannot read /dev/console ownership ({e})"))?;
        let console_uid = meta.uid();
        if peer_uid != console_uid {
            return Err(format!(
                "peer is not the console user (peer_uid={peer_uid}, console_uid={console_uid})"
            ));
        }
        let Some(token) = peer.audit_token else {
            return Err("cannot read the peer audit token (LOCAL_PEERTOKEN)".to_string());
        };
        // `audit_token_t.val[5]` is the PID; it must match the credential the kernel reported.
        if let Some(pid) = peer.pid
            && token[5] as i32 != pid
        {
            return Err("peer audit token does not match the PID".to_string());
        }
        let manifest = load_verified_authorized_clients(Path::new(AUTHORIZED_CLIENTS_PATH));
        verify_macos_peer_codesign_and_trust(&token, manifest.as_ref())?;
        tracing::debug!(
            peer_uid = peer_uid,
            "Authorized macOS console user IPC peer"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        verify_linux_peer_process(peer_uid, peer.pid)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(format!(
            "non-root peers are not supported by the root daemon on this Unix platform (peer_uid={peer_uid})"
        ))
    }
}

#[cfg(unix)]
fn load_verified_authorized_clients(path: &Path) -> Option<AuthorizedClientsManifest> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 || meta.len() > 256 * 1024 {
        return None;
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw).ok()?;
    serde_json::from_str::<AuthorizedClientsManifest>(&raw).ok()
}

#[cfg(target_os = "macos")]
fn verify_macos_peer_codesign_and_trust(
    audit_token: &[u32; 8],
    manifest: Option<&AuthorizedClientsManifest>,
) -> Result<(), String> {
    use std::ffi::c_void;
    use std::ptr;

    use crate::launchd::{
        MACOS_CODE_SIGNATURE_RUNTIME, extract_main_executable_from_sec_code,
        extract_signature_flags_from_sec_code,
    };

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecGuestAttributeAudit: *const c_void;
        fn SecCodeCopyGuestWithAttributes(
            host: *const c_void,
            attributes: *const c_void,
            flags: u32,
            guest: *mut *const c_void,
        ) -> i32;
        fn SecCodeCheckValidity(code: *const c_void, flags: u32, requirement: *const c_void)
        -> i32;
        fn SecRequirementCreateWithString(
            text: *const c_void,
            flags: u32,
            requirement: *mut *const c_void,
        ) -> i32;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFDataCreate(allocator: *const c_void, bytes: *const u8, length: isize)
        -> *const c_void;
        fn CFDictionaryCreate(
            allocator: *const c_void,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> *const c_void;
        fn CFStringCreateWithBytes(
            alloc: *const c_void,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> *const c_void;
        fn CFRelease(cf: *const c_void);
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
    }

    struct CfRef(*const c_void);
    impl Drop for CfRef {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    let guest = unsafe {
        let token_bytes = std::slice::from_raw_parts(
            audit_token.as_ptr().cast::<u8>(),
            std::mem::size_of_val(audit_token),
        );
        let cf_token = CfRef(CFDataCreate(
            ptr::null(),
            token_bytes.as_ptr(),
            token_bytes.len() as isize,
        ));
        if cf_token.0.is_null() {
            return Err("cannot create CFData(audit_token)".to_string());
        }
        let keys = [kSecGuestAttributeAudit];
        let vals = [cf_token.0];
        let attrs = CfRef(CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            vals.as_ptr(),
            1,
            &kCFTypeDictionaryKeyCallBacks as *const c_void,
            &kCFTypeDictionaryValueCallBacks as *const c_void,
        ));
        if attrs.0.is_null() {
            return Err("cannot create the SecCode attribute dictionary".to_string());
        }
        let mut raw_guest: *const c_void = ptr::null();
        let copy_status = SecCodeCopyGuestWithAttributes(ptr::null(), attrs.0, 0, &mut raw_guest);
        if copy_status != 0 || raw_guest.is_null() {
            return Err(format!(
                "cannot obtain the peer code object (OSStatus={copy_status})"
            ));
        }
        let g = CfRef(raw_guest);
        let valid_status = SecCodeCheckValidity(g.0, 0, ptr::null());
        if valid_status != 0 {
            return Err(format!(
                "peer code signature is invalid (OSStatus={valid_status})"
            ));
        }
        g
    };

    // The verified code object, not a racy `proc_pidpath`, names the executable. Its main
    // executable is asked for because the path of a packaged client's code object is the bundle
    // directory (`CoreFlow.app`).
    let canon_peer = extract_main_executable_from_sec_code(guest.0)
        .ok_or_else(|| "cannot resolve the peer executable path".to_string())?;
    let fname = canon_peer
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if !matches!(fname, "coreflow-gui" | "coreflow-service" | "CoreFlow") {
        return Err(format!("peer process ({fname}) is not a CoreFlow client"));
    }

    // Without the Hardened Runtime a pinned binary can still be driven through `DYLD_*` injection.
    let signature_flags = extract_signature_flags_from_sec_code(guest.0).unwrap_or(0);
    if signature_flags & MACOS_CODE_SIGNATURE_RUNTIME == 0 {
        return Err(format!(
            "peer client ({}) is not signed with the Hardened Runtime",
            canon_peer.display()
        ));
    }

    // Trust Anchor A: Apple Developer Team ID + CoreFlow Bundle Identifier (`DIV-SVC-05`)
    let configured_team_id = option_env!("COREFLOW_APPLE_TEAM_ID")
        .or_else(|| manifest.and_then(|m| m.apple_team_id.as_deref()));
    if let Some(team_id) = configured_team_id
        .map(str::trim)
        .filter(|s| (1..=16).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric()))
    {
        let req_str = format!(
            "anchor apple generic and certificate leaf[subject.OU] = \"{team_id}\" and (identifier \"com.coreflow.gui\" or identifier \"com.coreflow.service\")"
        );
        let team_ok = unsafe {
            let cf_req_str = CfRef(CFStringCreateWithBytes(
                ptr::null(),
                req_str.as_ptr(),
                req_str.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                0,
            ));
            if !cf_req_str.0.is_null() {
                let mut raw_req: *const c_void = ptr::null();
                if SecRequirementCreateWithString(cf_req_str.0, 0, &mut raw_req) == 0
                    && !raw_req.is_null()
                {
                    let req = CfRef(raw_req);
                    SecCodeCheckValidity(guest.0, 0, req.0) == 0
                } else {
                    false
                }
            } else {
                false
            }
        };
        if team_ok {
            return Ok(());
        }
    }

    // Trust Anchor B1: Live kernel-verified `kSecCodeInfoUnique` CDHash pinned in root-owned
    // `authorized_clients.json` (eliminates TOCTOU file-swap / hardlink bypasses!).
    let live_cdhash = extract_cdhash_from_sec_code(guest.0);
    if let (Some(live_hash), Some(mf)) = (live_cdhash.as_deref(), manifest)
        && mf.clients.iter().any(|entry| {
            entry
                .cdhash
                .as_deref()
                .is_some_and(|expected| expected.eq_ignore_ascii_case(live_hash))
        })
    {
        return Ok(());
    }

    // Trust Anchor B2: executable whose file and every ancestor directory are root-owned and not
    // group/world-writable (e.g. a root-installed bundle under `/Library`).
    if is_trusted_binary_path(&canon_peer, true) {
        return Ok(());
    }

    Err(format!(
        "peer client ({}) matches neither the Team ID nor a pinned CDHash",
        canon_peer.display()
    ))
}

#[cfg(target_os = "linux")]
fn verify_linux_peer_process(peer_uid: u32, peer_pid: Option<i32>) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    if peer_uid < 1000 || peer_uid == 65534 {
        return Err(format!(
            "system accounts may not connect (peer_uid={peer_uid})"
        ));
    }
    let manifest =
        load_verified_authorized_clients(Path::new(crate::platform::LINUX_AUTHORIZED_CLIENTS_PATH));
    match manifest.as_ref().map(|m| m.allowed_uids.as_slice()) {
        Some(allowed) if !allowed.is_empty() => {
            if !allowed.contains(&peer_uid) {
                return Err(format!(
                    "user {peer_uid} is not the desktop user who authorized the service"
                ));
            }
        }
        _ => tracing::warn!(
            "authorized_clients.json carries no installing-user allowlist; re-run --install-systemd through pkexec to restrict the daemon to that user"
        ),
    }
    let runtime_session_dir = PathBuf::from(format!("/run/user/{peer_uid}"));
    let session_meta = fs::symlink_metadata(&runtime_session_dir).map_err(|e| {
        format!(
            "no active desktop session directory {} ({e})",
            runtime_session_dir.display()
        )
    })?;
    if !session_meta.is_dir() || session_meta.uid() != peer_uid {
        return Err(format!(
            "unexpected owner of the desktop session directory ({})",
            runtime_session_dir.display()
        ));
    }

    let Some(pid) = peer_pid.filter(|&p| p > 0) else {
        return Err("cannot read the peer PID".to_string());
    };
    let proc_exe = PathBuf::from(format!("/proc/{pid}/exe"));
    let target = fs::read_link(&proc_exe)
        .map_err(|e| format!("cannot read {} ({e})", proc_exe.display()))?;
    let target_str = target.to_string_lossy();
    if target_str.ends_with(" (deleted)") {
        return Err("peer executable was replaced or deleted".to_string());
    }
    let fname = target.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if !matches!(fname, "coreflow-gui" | "coreflow-service" | "CoreFlow") {
        return Err(format!("peer process ({fname}) is not a CoreFlow client"));
    }

    if is_trusted_binary_path(&target, true) {
        return Ok(());
    }

    if let Some(mf) = manifest
        && let Ok(live_sha) = CoreBinaryManager::compute_sha256(&proc_exe)
        && mf
            .clients
            .iter()
            .any(|c| c.sha256.eq_ignore_ascii_case(&live_sha))
    {
        return Ok(());
    }

    Err(format!(
        "Linux peer client ({}) is not installed in a trusted system directory",
        target.display()
    ))
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::process::{Command, Stdio};

    use super::*;
    use crate::launchd::{ADHOC_HARDENED_CODESIGN_ARGS, query_macos_file_cdhash};
    use crate::platform::AuthorizedClientEntry;

    /// Queries the live kernel `audit_token_t` of an owned child process via `task_name_for_pid` +
    /// `task_info(TASK_AUDIT_TOKEN)` (works without root, special entitlements, or outbound sockets).
    fn process_audit_token(pid: i32) -> [u32; 8] {
        const TASK_AUDIT_TOKEN: i32 = 15;
        unsafe extern "C" {
            static mach_task_self_: u32;
            fn task_name_for_pid(target_tport: u32, pid: i32, tn: *mut u32) -> i32;
            fn task_info(
                target_task: u32,
                flavor: i32,
                task_info_out: *mut u32,
                task_info_out_cnt: *mut u32,
            ) -> i32;
            fn mach_port_deallocate(task: u32, name: u32) -> i32;
        }

        let mut task_name: u32 = 0;
        let mut token = [0u32; 8];
        let mut count: u32 = token.len() as u32;
        unsafe {
            let self_port = mach_task_self_;
            let kr_name = task_name_for_pid(self_port, pid, &mut task_name);
            assert_eq!(kr_name, 0, "task_name_for_pid({pid}) failed: {kr_name}");
            let kr_info = task_info(task_name, TASK_AUDIT_TOKEN, token.as_mut_ptr(), &mut count);
            let _ = mach_port_deallocate(self_port, task_name);
            assert_eq!(kr_info, 0, "task_info(TASK_AUDIT_TOKEN) failed: {kr_info}");
        }
        assert_eq!(token[5] as i32, pid, "audit_token PID slot mismatch");
        token
    }

    /// The packaged client runs from `CoreFlow.app`, where `SecCodeCopyPath` is the bundle
    /// directory (`CoreFlow.app`) rather than the `coreflow-gui` Mach-O executable.
    #[test]
    fn test_macos_app_bundle_client_is_trusted_by_pinned_cdhash() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("CoreFlow.app");
        let gui = app.join("Contents/MacOS/coreflow-gui");
        fs::create_dir_all(gui.parent().unwrap()).unwrap();
        fs::write(
            app.join("Contents/Info.plist"),
            include_str!("../../../platforms/macos/Info.plist"),
        )
        .unwrap();
        fs::copy("/bin/sleep", &gui).unwrap();
        let signed = Command::new("/usr/bin/codesign")
            .args(ADHOC_HARDENED_CODESIGN_ARGS)
            .arg(&app)
            .status()
            .unwrap();
        assert!(signed.success(), "ad-hoc codesign of the app bundle failed");

        let mut child = Command::new(&gui)
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let token = process_audit_token(child.id() as i32);
        let pinned = AuthorizedClientsManifest {
            clients: vec![AuthorizedClientEntry {
                canonical_path: gui.to_string_lossy().into_owned(),
                sha256: String::new(),
                cdhash: query_macos_file_cdhash(&gui),
            }],
            ..Default::default()
        };
        let pinned_verdict = verify_macos_peer_codesign_and_trust(&token, Some(&pinned));
        let unpinned_verdict = verify_macos_peer_codesign_and_trust(
            &token,
            Some(&AuthorizedClientsManifest::default()),
        );
        let _ = child.kill();
        let _ = child.wait();

        assert_eq!(pinned_verdict, Ok(()));
        // A root-owned temporary directory would satisfy the trusted-install-location anchor.
        if unsafe { libc::geteuid() } != 0 {
            let reason = unpinned_verdict.expect_err("an unpinned ad-hoc client must be refused");
            assert!(reason.contains("pinned CDHash"), "{reason}");
        }
    }

    #[test]
    fn test_macos_app_bundle_non_coreflow_executable_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Other.app");
        let bin = app.join("Contents/MacOS/other-helper");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        let plist = include_str!("../../../platforms/macos/Info.plist").replace(
            "<string>coreflow-gui</string>",
            "<string>other-helper</string>",
        );
        fs::write(app.join("Contents/Info.plist"), plist).unwrap();
        fs::copy("/bin/sleep", &bin).unwrap();
        let signed = Command::new("/usr/bin/codesign")
            .args(ADHOC_HARDENED_CODESIGN_ARGS)
            .arg(&app)
            .status()
            .unwrap();
        assert!(signed.success(), "ad-hoc codesign of the app bundle failed");

        let mut child = Command::new(&bin)
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let token = process_audit_token(child.id() as i32);
        let pinned = AuthorizedClientsManifest {
            clients: vec![AuthorizedClientEntry {
                canonical_path: bin.to_string_lossy().into_owned(),
                sha256: String::new(),
                cdhash: query_macos_file_cdhash(&bin),
            }],
            ..Default::default()
        };
        let verdict = verify_macos_peer_codesign_and_trust(&token, Some(&pinned));
        let _ = child.kill();
        let _ = child.wait();

        let reason = verdict.expect_err("non-CoreFlow executable inside a bundle must be refused");
        assert!(reason.contains("not a CoreFlow client"), "{reason}");
    }
}
