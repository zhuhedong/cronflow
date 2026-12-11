#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

/// Bundle/LaunchAgent identifier for CoreFlow's desktop GUI.
pub const LAUNCH_AGENT_LABEL: &str = "com.coreflow.gui";

/// LaunchAgent filename inside `~/Library/LaunchAgents/`.
pub const LAUNCH_AGENT_PLIST_NAME: &str = "com.coreflow.gui.plist";

/// Canonical packaged executable path when installed in `/Applications/CoreFlow.app`.
pub const PACKAGED_APP_EXECUTABLE: &str = "/Applications/CoreFlow.app/Contents/MacOS/coreflow-gui";
pub const PACKAGED_SERVICE_EXECUTABLE: &str =
    "/Applications/CoreFlow.app/Contents/MacOS/coreflow-service";
pub const INSTALLED_DAEMON_EXECUTABLE: &str =
    "/Library/Application Support/CoreFlow/bin/coreflow-service";

#[cfg(target_os = "macos")]
const NS_APPLICATION_ACTIVATION_POLICY_REGULAR: isize = 0;
#[cfg(target_os = "macos")]
const NS_APPLICATION_ACTIVATION_POLICY_ACCESSORY: isize = 1;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
type ObjCBool = bool;
#[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
type ObjCBool = i8;

#[cfg(target_os = "macos")]
#[link(name = "objc")]
#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {
    fn objc_getClass(name: *const std::ffi::c_char) -> *mut std::ffi::c_void;
    fn sel_registerName(name: *const std::ffi::c_char) -> *mut std::ffi::c_void;
    fn objc_msgSend();
}

/// Returns the user-level LaunchAgent plist path:
/// `~/Library/LaunchAgents/com.coreflow.gui.plist`.
pub fn launch_agent_plist_path() -> Result<PathBuf, String> {
    let home = dirs::home_dir()
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .ok_or_else(|| "unable to determine user home directory".to_string())?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join(LAUNCH_AGENT_PLIST_NAME))
}

/// Resolves the executable path to register in the LaunchAgent plist.
/// Prefers the currently running binary when already launched from inside a `.app` bundle,
/// then `/Applications/CoreFlow.app` or `~/Applications/CoreFlow.app`, falling back to `current_exe()`.
pub fn resolve_gui_executable_path() -> Result<PathBuf, String> {
    if let Ok(cur) = std::env::current_exe() {
        let cur_str = cur.to_string_lossy();
        if cur_str.contains(".app/Contents/MacOS/") && cur.is_file() {
            return Ok(cur);
        }
    }
    let system_app = Path::new(PACKAGED_APP_EXECUTABLE);
    if system_app.is_file() {
        return Ok(system_app.to_path_buf());
    }
    if let Some(home) = dirs::home_dir() {
        let user_app = home
            .join("Applications")
            .join("CoreFlow.app")
            .join("Contents")
            .join("MacOS")
            .join("coreflow-gui");
        if user_app.is_file() {
            return Ok(user_app);
        }
    }
    std::env::current_exe().map_err(|e| format!("failed to resolve current executable path: {e}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegedSetupAction {
    Install,
    Uninstall,
}

impl PrivilegedSetupAction {
    pub fn cli_flag(self) -> &'static str {
        match self {
            Self::Install => "--install-launchd",
            Self::Uninstall => "--uninstall-launchd",
        }
    }

    pub fn prompt(self) -> &'static str {
        match self {
            Self::Install => "CoreFlow 需要管理员权限以安装并启用 TUN 虚拟网卡全局分流守护服务",
            Self::Uninstall => "CoreFlow 需要管理员权限以停止并卸载系统级 TUN 守护服务",
        }
    }
}

/// Locates and validates the `coreflow-service` binary.
/// On uninstall, prefers the installed root daemon binary first; rejects paths with control characters.
pub fn resolve_service_executable_for_action(
    action: PrivilegedSetupAction,
) -> Result<PathBuf, String> {
    let mut candidates = Vec::new();
    if action == PrivilegedSetupAction::Uninstall {
        candidates.push(PathBuf::from(INSTALLED_DAEMON_EXECUTABLE));
    }
    if let Ok(cur) = std::env::current_exe()
        && let Some(dir) = cur.parent()
    {
        let bin_name = if cfg!(target_os = "windows") {
            "coreflow-service.exe"
        } else {
            "coreflow-service"
        };
        candidates.push(dir.join(bin_name));
    }
    candidates.push(PathBuf::from(PACKAGED_SERVICE_EXECUTABLE));
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join("Applications/CoreFlow.app/Contents/MacOS/coreflow-service"));
    }
    if action == PrivilegedSetupAction::Install {
        candidates.push(PathBuf::from(INSTALLED_DAEMON_EXECUTABLE));
    }

    for cand in candidates {
        if let Ok(canon) = fs::canonicalize(&cand)
            && canon.is_file()
            && !canon
                .to_string_lossy()
                .chars()
                .any(|c| c.is_control())
        {
            return Ok(canon);
        }
    }
    Err("未找到有效的 coreflow-service 二进制文件，请先编译或安装完整应用包".to_string())
}

/// Locates the `coreflow-service` binary adjacent to the running GUI executable, inside `.app`,
/// or in `/Library/Application Support/CoreFlow/bin/coreflow-service`.
pub fn resolve_service_executable_path() -> Result<PathBuf, String> {
    resolve_service_executable_for_action(PrivilegedSetupAction::Install)
}

/// Spawns `coreflow-service` in background user mode when no daemon socket is active yet,
/// ensuring zero-command out-of-the-box startup for System Proxy, Subscription Sync, and Core Downloads.
pub fn try_autostart_user_daemon() -> bool {
    use std::process::{Command, Stdio};
    let Ok(bin) = resolve_service_executable_path() else {
        return false;
    };
    let mut cmd = Command::new(bin);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        unsafe extern "C" {
            fn setsid() -> i32;
        }
        cmd.pre_exec(|| {
            let _ = setsid();
            Ok(())
        });
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn().is_ok()
}

/// Installs (or uninstalls) the root LaunchDaemon via macOS native Administrator authentication
/// dialog (`osascript` reading script via stdin -> SecurityAgent Touch ID / Password sheet) or Linux `pkexec`.
pub fn run_privileged_daemon_setup(install: bool) -> Result<String, String> {
    let action = if install {
        PrivilegedSetupAction::Install
    } else {
        PrivilegedSetupAction::Uninstall
    };
    let service_bin = resolve_service_executable_for_action(action)?;

    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let script = build_osascript_admin_command(&service_bin, action)?;
        let mut child = Command::new("/usr/bin/osascript")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("调用 macOS 授权框失败: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("向 osascript 传递脚本失败: {e}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("等待 macOS 授权框失败: {e}"))?;
        if output.status.success() {
            Ok(if install {
                "已通过系统授权安装并启动 CoreFlow 提权守护服务（TUN 虚拟网卡就绪）".to_string()
            } else {
                "已卸载 CoreFlow 系统级守护服务".to_string()
            })
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("canceled") {
                Err("已取消管理员授权".to_string())
            } else {
                Err(format!("提权执行失败: {}", stderr.trim()))
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let status = std::process::Command::new("pkexec")
            .arg(&service_bin)
            .arg(action.cli_flag())
            .status()
            .map_err(|e| format!("调用 pkexec 授权失败: {e}"))?;
        if status.success() {
            Ok("已完成守护服务授权配置".to_string())
        } else {
            Err(format!("pkexec 退出状态码: {status}"))
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (service_bin, action);
        Err("当前系统请以管理员身份运行安装程序".to_string())
    }
}

pub fn build_osascript_admin_command(
    service_bin: &Path,
    action: PrivilegedSetupAction,
) -> Result<String, String> {
    let raw = service_bin.to_string_lossy();
    if raw.is_empty() || raw.chars().any(|c| c.is_control()) {
        return Err("安全拒绝：守护服务路径包含非法控制字符".to_string());
    }
    let single_quoted_bin = format!("'{}'", raw.replace('\'', "'\\''"));
    let shell_cmd = format!("{single_quoted_bin} {}", action.cli_flag());
    let applescript_escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let prompt = action.prompt();
    Ok(format!(
        "do shell script \"{applescript_escaped}\" with prompt \"{prompt}\" with administrator privileges"
    ))
}

/// Enables or disables Launch at Login:
/// - macOS: `~/Library/LaunchAgents/com.coreflow.gui.plist` (works on unnotarized builds without root).
/// - Windows: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (`CoreFlow` value).
pub fn set_launch_at_login(enabled: bool) -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let exe_path = resolve_gui_executable_path()?;
        let status = if enabled {
            let clean_exe: String = exe_path
                .to_string_lossy()
                .chars()
                .filter(|c| !c.is_control() && *c != '"')
                .collect();
            let value = format!("\"{clean_exe}\"");
            Command::new("reg")
                .args(["add", RUN_KEY, "/v", "CoreFlow", "/t", "REG_SZ", "/d", &value, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map_err(|e| format!("写入 Windows 开机自启注册表失败: {e}"))?
        } else {
            let st = Command::new("reg")
                .args(["delete", RUN_KEY, "/v", "CoreFlow", "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map_err(|e| format!("移除 Windows 开机自启注册表失败: {e}"))?;
            // Exit code 1 simply means the value was already absent.
            if st.success() || !is_launch_at_login_enabled() {
                return Ok(exe_path);
            }
            st
        };
        if !status.success() {
            return Err(format!("配置 Windows 开机自启失败 (exit={status})"));
        }
        Ok(exe_path)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let plist_path = launch_agent_plist_path()?;
        let exe_path = resolve_gui_executable_path()?;
        set_launch_at_login_at_path(&plist_path, &exe_path, enabled)?;
        Ok(plist_path)
    }
}

/// Checks whether Launch at Login is currently enabled on macOS (LaunchAgent) or Windows (HKCU Run).
pub fn is_launch_at_login_enabled() -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new("reg")
            .args(["query", RUN_KEY, "/v", "CoreFlow"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let Ok(plist_path) = launch_agent_plist_path() else {
            return false;
        };
        is_launch_at_login_enabled_at_path(&plist_path)
    }
}

/// Dynamically shows or hides the macOS Dock icon at runtime without restarting the app.
///
/// - `hidden = false`: `NSApplicationActivationPolicyRegular` (`0`) — standard Dock + Menu Bar app.
/// - `hidden = true`: `NSApplicationActivationPolicyAccessory` (`1`) — hides Dock icon while keeping
///   Menu Bar tray icon and GPUI windows fully interactive.
pub fn set_dock_icon_hidden(hidden: bool) {
    #[cfg(target_os = "macos")]
    {
        type MsgSendId =
            unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) -> *mut std::ffi::c_void;
        type MsgSendSetPolicy = unsafe extern "C" fn(
            *mut std::ffi::c_void,
            *mut std::ffi::c_void,
            isize,
        ) -> ObjCBool;

        let policy = if hidden {
            NS_APPLICATION_ACTIVATION_POLICY_ACCESSORY
        } else {
            NS_APPLICATION_ACTIVATION_POLICY_REGULAR
        };

        unsafe {
            let cls = objc_getClass(c"NSApplication".as_ptr());
            if cls.is_null() {
                return;
            }
            let shared_sel = sel_registerName(c"sharedApplication".as_ptr());
            let msg_send_id: MsgSendId = std::mem::transmute(objc_msgSend as *const ());
            let app = msg_send_id(cls, shared_sel);
            if app.is_null() {
                return;
            }
            let set_policy_sel = sel_registerName(c"setActivationPolicy:".as_ptr());
            let msg_send_set_policy: MsgSendSetPolicy =
                std::mem::transmute(objc_msgSend as *const ());
            let _ = msg_send_set_policy(app, set_policy_sel, policy);
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = hidden;
    }
}

/// Queries whether the current `NSApplication` activation policy is `Accessory` (Dock icon hidden).
pub fn is_dock_icon_hidden() -> bool {
    #[cfg(target_os = "macos")]
    {
        type MsgSendId =
            unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) -> *mut std::ffi::c_void;
        type MsgSendGetPolicy =
            unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) -> isize;

        unsafe {
            let cls = objc_getClass(c"NSApplication".as_ptr());
            if cls.is_null() {
                return false;
            }
            let shared_sel = sel_registerName(c"sharedApplication".as_ptr());
            let msg_send_id: MsgSendId = std::mem::transmute(objc_msgSend as *const ());
            let app = msg_send_id(cls, shared_sel);
            if app.is_null() {
                return false;
            }
            let get_policy_sel = sel_registerName(c"activationPolicy".as_ptr());
            let msg_send_get_policy: MsgSendGetPolicy =
                std::mem::transmute(objc_msgSend as *const ());
            msg_send_get_policy(app, get_policy_sel) == NS_APPLICATION_ACTIVATION_POLICY_ACCESSORY
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

fn set_launch_at_login_at_path(
    plist_path: &Path,
    exe_path: &Path,
    enabled: bool,
) -> Result<(), String> {
    if enabled {
        if let Some(parent) = plist_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create LaunchAgents directory {}: {e}", parent.display()))?;
        }
        let xml = build_launch_agent_plist_xml(exe_path);
        fs::write(plist_path, xml.as_bytes())
            .map_err(|e| format!("failed to write LaunchAgent plist {}: {e}", plist_path.display()))?;
    } else if plist_path.exists() {
        fs::remove_file(plist_path)
            .map_err(|e| format!("failed to remove LaunchAgent plist {}: {e}", plist_path.display()))?;
    }
    Ok(())
}

fn is_launch_at_login_enabled_at_path(plist_path: &Path) -> bool {
    let Ok(content) = fs::read_to_string(plist_path) else {
        return false;
    };
    plist_has_run_at_load_true(&content)
}

fn build_launch_agent_plist_xml(exe_path: &Path) -> String {
    let escaped_exe = escape_xml(&exe_path.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#,
        label = LAUNCH_AGENT_LABEL,
        exe = escaped_exe,
    )
}

fn plist_has_run_at_load_true(xml: &str) -> bool {
    let Some(idx) = xml.find("<key>RunAtLoad</key>") else {
        return false;
    };
    let after = xml[idx + "<key>RunAtLoad</key>".len()..].trim_start();
    after.starts_with("<true/>") || after.starts_with("<true />")
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_launch_agent_plist_roundtrip_and_xml_escape() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "coreflow_launch_agent_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let plist_path = tmp_dir.join(LAUNCH_AGENT_PLIST_NAME);
        let exe_path = Path::new("/Applications/CoreFlow & Beta.app/Contents/MacOS/coreflow-gui");

        assert!(!is_launch_at_login_enabled_at_path(&plist_path));

        set_launch_at_login_at_path(&plist_path, exe_path, true).expect("enable launch agent");
        assert!(plist_path.exists());
        assert!(is_launch_at_login_enabled_at_path(&plist_path));

        let xml = fs::read_to_string(&plist_path).expect("read plist");
        assert!(xml.contains("<string>com.coreflow.gui</string>"));
        assert!(xml.contains("CoreFlow &amp; Beta.app"));

        set_launch_at_login_at_path(&plist_path, exe_path, false).expect("disable launch agent");
        assert!(!plist_path.exists());
        assert!(!is_launch_at_login_enabled_at_path(&plist_path));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_osascript_rejects_control_chars_and_uses_distinct_prompts() {
        let bad = Path::new("/tmp/bad\nbin");
        assert!(build_osascript_admin_command(bad, PrivilegedSetupAction::Install).is_err());

        let good = Path::new("/Library/Application Support/CoreFlow/bin/coreflow-service");
        let inst = build_osascript_admin_command(good, PrivilegedSetupAction::Install).unwrap();
        let uninst = build_osascript_admin_command(good, PrivilegedSetupAction::Uninstall).unwrap();
        assert!(inst.contains("--install-launchd"));
        assert!(uninst.contains("--uninstall-launchd"));
        assert_ne!(inst, uninst);
    }

    #[test]
    fn test_objc_symbol_resolution_does_not_crash() {
        #[cfg(target_os = "macos")]
        unsafe {
            let cls = objc_getClass(c"NSApplication".as_ptr());
            assert!(!cls.is_null());
            let sel = sel_registerName(c"setActivationPolicy:".as_ptr());
            assert!(!sel.is_null());
        }
    }
}
