//! Windows process and named-pipe identity helpers shared by the desktop client and the daemon:
//! the daemon verifies which user connected to `\\.\pipe\coreflow-service`, and the client
//! verifies that the pipe is served by the LocalSystem service or by its own user-mode daemon
//! before sending the IPC token and configuration secrets.

use std::ffi::c_void;
use std::os::windows::io::RawHandle;

/// `NT AUTHORITY\SYSTEM`.
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
/// `BUILTIN\Administrators`.
pub const BUILTIN_ADMINISTRATORS_SID: &str = "S-1-5-32-544";
/// `NT SERVICE\TrustedInstaller`.
pub const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
    fn GetNamedPipeClientProcessId(pipe: *mut c_void, client_process_id: *mut u32) -> i32;
    fn GetNamedPipeServerProcessId(pipe: *mut c_void, server_process_id: *mut u32) -> i32;
    fn QueryFullProcessImageNameW(
        process: *mut c_void,
        flags: u32,
        exe_name: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn ProcessIdToSessionId(process_id: u32, session_id: *mut u32) -> i32;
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
    fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
}

struct OwnedHandle(*mut c_void);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Returns whether `sid` looks like a string SID (`S-1-...`) safe to embed into SDDL.
pub fn is_valid_sid_string(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid.len() <= 128
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b'-'))
}

/// Converts a binary SID into its `S-1-...` string form.
///
/// # Safety
/// `sid` must point to a valid SID structure.
pub unsafe fn sid_to_string(sid: *mut c_void) -> Option<String> {
    if sid.is_null() {
        return None;
    }
    unsafe {
        let mut wide_ptr: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut wide_ptr) == 0 || wide_ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while len < 256 && *wide_ptr.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(wide_ptr, len));
        let _ = LocalFree(wide_ptr.cast::<c_void>());
        Some(text)
    }
}

fn token_user_sid(token: *mut c_void) -> Option<String> {
    unsafe {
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
        sid_to_string(user.sid)
    }
}

/// SID of the user the current process runs as.
pub fn current_process_user_sid() -> Option<String> {
    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return None;
        }
        let token = OwnedHandle(token);
        token_user_sid(token.0)
    }
}

/// SID of the user another process runs as (`None` when its token cannot be opened, which is the
/// normal outcome for LocalSystem processes queried from a standard user).
pub fn process_user_sid(pid: u32) -> Option<String> {
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let process = OwnedHandle(process);
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(process.0, TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return None;
        }
        let token = OwnedHandle(token);
        token_user_sid(token.0)
    }
}

/// Full Win32 image path of a process.
pub fn process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let process = OwnedHandle(process);
        let mut buf = vec![0u16; 32_768];
        let mut size = buf.len() as u32;
        if QueryFullProcessImageNameW(process.0, 0, buf.as_mut_ptr(), &mut size) == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..size as usize]))
    }
}

/// Terminal Services session of a process (`0` is the non-interactive services session).
pub fn process_session_id(pid: u32) -> Option<u32> {
    let mut session = 0u32;
    (unsafe { ProcessIdToSessionId(pid, &mut session) } != 0).then_some(session)
}

/// PID of the client connected to a named-pipe server handle.
pub fn named_pipe_client_pid(handle: RawHandle) -> Option<u32> {
    let mut pid = 0u32;
    (unsafe { GetNamedPipeClientProcessId(handle.cast::<c_void>(), &mut pid) } != 0 && pid != 0)
        .then_some(pid)
}

/// PID of the server owning the named pipe a client handle is connected to.
pub fn named_pipe_server_pid(handle: RawHandle) -> Option<u32> {
    let mut pid = 0u32;
    (unsafe { GetNamedPipeServerProcessId(handle.cast::<c_void>(), &mut pid) } != 0 && pid != 0)
        .then_some(pid)
}
