use std::collections::HashMap;
use std::fs;
use std::path::Path;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::path::PathBuf;
use std::sync::OnceLock;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

use coreflow_ir::{InstalledAppInfo, RunningProcessInfo};
use parking_lot::Mutex;

#[cfg(target_os = "macos")]
const PROC_PIDTBSDINFO: libc::c_int = 3;

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcBsdInfo {
    pbi_flags: u32,
    pbi_status: u32,
    pbi_xstatus: u32,
    pbi_pid: u32,
    pbi_ppid: u32,
    pbi_uid: u32,
    pbi_gid: u32,
    pbi_ruid: u32,
    pbi_rgid: u32,
    pbi_svuid: u32,
    pbi_svgid: u32,
    rfu_1: u32,
    pbi_comm: [u8; 16],
    pbi_name: [u8; 32],
    pbi_nfiles: u32,
    pbi_pgid: u32,
    pbi_pjobc: u32,
    e_tdev: u32,
    e_tpgid: u32,
    pbi_nice: i32,
    pbi_start_tvsec: u64,
    pbi_start_tvusec: u64,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
    fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
    fn proc_pidinfo(
        pid: libc::c_int,
        flavor: libc::c_int,
        arg: u64,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
}

/// Scans installed desktop applications on the host platform:
/// - **macOS**: `/Applications`, `/System/Applications`, `~/Applications` (`.app/Contents/Info.plist`)
/// - **Linux**: XDG `.desktop` entries (`/usr/share/applications`, Flatpak, Snap, `~/.local/share/applications`)
/// - **Windows**: Registry `App Paths` / `Uninstall` & `Program Files`
pub fn scan_installed_apps() -> Vec<InstalledAppInfo> {
    #[cfg(target_os = "macos")]
    {
        let mut dirs_to_scan = vec![
            PathBuf::from("/Applications"),
            PathBuf::from("/System/Applications"),
        ];
        if let Some(home) = dirs::home_dir() {
            dirs_to_scan.push(home.join("Applications"));
        }

        let mut apps = Vec::new();
        let mut seen_paths = std::collections::HashSet::new();

        for root in dirs_to_scan {
            if !root.exists() {
                continue;
            }
            collect_apps_in_dir(&root, 0, &mut seen_paths, &mut apps);
        }

        apps.sort_by(|a, b| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
        });
        apps
    }

    #[cfg(target_os = "linux")]
    {
        scan_linux_xdg_apps()
    }

    #[cfg(target_os = "windows")]
    {
        crate::windows::win_net::scan_windows_installed_apps()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
fn collect_apps_in_dir(
    dir: &Path,
    depth: usize,
    seen: &mut std::collections::HashSet<PathBuf>,
    out: &mut Vec<InstalledAppInfo>,
) {
    if depth > 2 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("app") {
            if seen.insert(path.clone())
                && let Some(info) = inspect_app_bundle(&path)
            {
                out.push(info);
            }
        } else if path.is_dir() && depth < 2 {
            // Traverse subfolders like `/Applications/Utilities`
            collect_apps_in_dir(&path, depth + 1, seen, out);
        }
    }
}

pub fn inspect_app_bundle(app_path: &Path) -> Option<InstalledAppInfo> {
    let info_plist = app_path.join("Contents/Info.plist");
    let val = plist::Value::from_file(&info_plist).ok()?;
    let dict = val.as_dictionary()?;

    let fallback_name = app_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("App")
        .to_string();

    let display_name = dict
        .get("CFBundleDisplayName")
        .or_else(|| dict.get("CFBundleName"))
        .and_then(|v| v.as_string())
        .map(ToOwned::to_owned)
        .unwrap_or(fallback_name);

    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(ToOwned::to_owned);

    let executable_name = dict
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .unwrap_or(&display_name);
    let executable_path = app_path
        .join("Contents/MacOS")
        .join(executable_name)
        .to_string_lossy()
        .into_owned();

    let icon_path = dict
        .get("CFBundleIconFile")
        .and_then(|v| v.as_string())
        .map(|icon_name| {
            let file = if icon_name.ends_with(".icns") {
                icon_name.to_string()
            } else {
                format!("{icon_name}.icns")
            };
            app_path.join("Contents/Resources").join(file)
        })
        .filter(|p| p.exists())
        .map(|p| p.to_string_lossy().into_owned());

    Some(InstalledAppInfo {
        display_name,
        bundle_id,
        app_path: app_path.to_string_lossy().into_owned(),
        executable_path,
        icon_path,
    })
}

#[cfg(target_os = "linux")]
fn scan_linux_xdg_apps() -> Vec<InstalledAppInfo> {
    let mut dirs_to_scan = vec![
        PathBuf::from("/usr/share/applications"),
        PathBuf::from("/usr/local/share/applications"),
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/snapd/desktop/applications"),
    ];
    if let Some(data_dir) = dirs::data_local_dir() {
        dirs_to_scan.push(data_dir.join("applications"));
    } else if let Some(home) = dirs::home_dir() {
        dirs_to_scan.push(home.join(".local/share/applications"));
    }

    let mut apps = Vec::new();
    let mut seen_execs = std::collections::HashSet::new();

    for root in dirs_to_scan {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            if let Some(info) = parse_xdg_desktop_entry(&path, &content) {
                let dedup_key = format!(
                    "{}::{}",
                    info.display_name.to_ascii_lowercase(),
                    info.executable_path
                );
                if seen_execs.insert(dedup_key) {
                    apps.push(info);
                }
            }
        }
    }

    apps.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
    });
    apps
}

/// Parses an XDG `.desktop` file's `[Desktop Entry]` section into `InstalledAppInfo`.
#[cfg(any(target_os = "linux", test))]
pub fn parse_xdg_desktop_entry(path: &Path, content: &str) -> Option<InstalledAppInfo> {
    let mut in_desktop_entry = false;
    let mut name: Option<String> = None;
    let mut exec_raw: Option<String> = None;
    let mut icon_raw: Option<String> = None;
    let mut entry_type: Option<String> = None;
    let mut no_display = false;
    let mut hidden = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "Type" => entry_type = Some(val.to_string()),
            "Name" if name.is_none() => {
                if !val.is_empty() {
                    name = Some(val.to_string());
                }
            }
            "Exec" if exec_raw.is_none() => {
                if !val.is_empty() {
                    exec_raw = Some(val.to_string());
                }
            }
            "Icon" if icon_raw.is_none() => {
                if !val.is_empty() {
                    icon_raw = Some(val.to_string());
                }
            }
            "NoDisplay" => no_display = val.eq_ignore_ascii_case("true"),
            "Hidden" => hidden = val.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    if no_display || hidden {
        return None;
    }
    if let Some(t) = entry_type.as_deref()
        && !t.eq_ignore_ascii_case("Application")
    {
        return None;
    }

    let display_name = name?;
    let exec_line = exec_raw?;
    let executable_path = extract_desktop_exec_binary(&exec_line)?;

    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let bundle_id = stem.contains('.').then(|| stem.to_string());
    let icon_path = icon_raw.filter(|p| Path::new(p).is_absolute() && Path::new(p).exists());

    Some(InstalledAppInfo {
        display_name,
        bundle_id,
        app_path: path.to_string_lossy().into_owned(),
        executable_path,
        icon_path,
    })
}

#[cfg(any(target_os = "linux", test))]
fn extract_desktop_exec_binary(exec_line: &str) -> Option<String> {
    let trimmed = exec_line.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Tokenize respecting double quotes and skipping leading `env FOO=bar` wrappers
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '\\' if in_quotes => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }

    let mut idx = 0;
    if tokens
        .first()
        .is_some_and(|t| t == "env" || t == "/usr/bin/env")
    {
        idx += 1;
        while idx < tokens.len() && tokens[idx].contains('=') && !tokens[idx].starts_with('/') {
            idx += 1;
        }
    }
    let bin = tokens.get(idx)?.trim();
    if bin.is_empty() || bin.starts_with('%') {
        return None;
    }
    if Path::new(bin).is_absolute() {
        return Some(bin.to_string());
    }
    for prefix in ["/usr/bin", "/usr/local/bin", "/bin", "/snap/bin"] {
        let candidate = Path::new(prefix).join(bin);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    Some(bin.to_string())
}

/// Builds a map from lowercase `CFBundleIdentifier` -> executable paths under `.app/Contents/MacOS/`
/// so sing-box / Mihomo compilers can expand macOS `BundleId` rules natively.
pub fn build_bundle_path_map() -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for app in scan_installed_apps() {
        if let Some(bundle_id) = app.bundle_id {
            let key = bundle_id.to_ascii_lowercase();
            let entry = map.entry(key).or_default();
            if !entry.contains(&app.executable_path) {
                entry.push(app.executable_path);
            }
            // Include helper executables inside Contents/MacOS if present
            let macos_dir = Path::new(&app.app_path).join("Contents/MacOS");
            if let Ok(items) = fs::read_dir(macos_dir) {
                for item in items.flatten() {
                    let p = item.path();
                    if p.is_file() {
                        let s = p.to_string_lossy().into_owned();
                        if !entry.contains(&s) {
                            entry.push(s);
                        }
                    }
                }
            }
        }
    }
    map
}

/// Resolves a macOS executable path (e.g. `/Applications/Zed.app/Contents/MacOS/zed`)
/// back to its enclosing `.app` `CFBundleIdentifier`, memoized in an in-memory bounded cache
/// so hot-path packet attribution never touches disk repeatedly.
pub fn resolve_bundle_id_from_exe(exe_path: &str) -> Option<String> {
    static BUNDLE_ID_CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();
    let cache = BUNDLE_ID_CACHE.get_or_init(|| Mutex::new(HashMap::with_capacity(256)));
    if let Some(cached) = cache.lock().get(exe_path).cloned() {
        return cached;
    }

    let mut resolved = None;
    let mut current = Path::new(exe_path);
    while let Some(parent) = current.parent() {
        if parent.extension().and_then(|e| e.to_str()) == Some("app") {
            resolved = inspect_app_bundle(parent).and_then(|info| info.bundle_id);
            break;
        }
        current = parent;
    }

    let mut guard = cache.lock();
    if guard.len() >= 1024 {
        guard.clear();
    }
    guard.insert(exe_path.to_string(), resolved.clone());
    resolved
}

/// Lists active running processes across platforms:
/// - **macOS**: Darwin `libproc` (`proc_listallpids` + `proc_pidpath`)
/// - **Linux**: `/proc/<pid>/{exe,comm}`
/// - **Windows**: Win32 `CreateToolhelp32Snapshot` + `QueryFullProcessImageNameW`
pub fn list_running_processes() -> Vec<RunningProcessInfo> {
    #[cfg(target_os = "macos")]
    {
        let mut pids = vec![0i32; 4096];
        let byte_len = (pids.len() * std::mem::size_of::<i32>()) as libc::c_int;
        let count = unsafe { proc_listallpids(pids.as_mut_ptr() as *mut libc::c_void, byte_len) };
        if count <= 0 {
            return Vec::new();
        }
        let pid_count = (count as usize).min(pids.len());
        let mut out = Vec::new();
        let mut path_buf = vec![0u8; 4096];
        let mut bundle_cache: HashMap<String, Option<String>> = HashMap::new();

        for &pid in &pids[..pid_count] {
            if pid <= 0 {
                continue;
            }
            let ret = unsafe {
                proc_pidpath(
                    pid,
                    path_buf.as_mut_ptr() as *mut libc::c_void,
                    path_buf.len() as u32,
                )
            };
            if ret <= 0 {
                continue;
            }
            let exe_path = String::from_utf8_lossy(&path_buf[..ret as usize]).into_owned();
            let name = Path::new(&exe_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string();
            let bundle_id = bundle_cache
                .entry(exe_path.clone())
                .or_insert_with(|| resolve_bundle_id_from_exe(&exe_path))
                .clone();

            out.push(RunningProcessInfo {
                pid: pid as u32,
                name,
                executable_path: exe_path,
                bundle_id,
            });
        }
        out.sort_by_key(|p| p.pid);
        out
    }

    #[cfg(target_os = "linux")]
    {
        crate::linux::list_linux_running_processes()
    }

    #[cfg(target_os = "windows")]
    {
        crate::windows::win_net::list_windows_running_processes()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Vec::new()
    }
}

/// Resolves the immediate parent process (`ppid`) of `pid` for `AppRule.include_child_processes`
/// ancestor-chain matching. Never returns PID 0 or PID 1 (`launchd`/`init`).
pub fn lookup_parent_process(pid: u32) -> Option<RunningProcessInfo> {
    if pid <= 1 {
        return None;
    }

    #[cfg(target_os = "macos")]
    {
        let pid_i32 = i32::try_from(pid).ok().filter(|&p| p > 1)?;
        let (ppid, _, _) = query_proc_bsdinfo(pid_i32)?;
        if ppid <= 1 || ppid == pid {
            return None;
        }
        resolve_process_info_by_pid(i32::try_from(ppid).ok()?)
    }

    #[cfg(target_os = "linux")]
    {
        crate::linux::lookup_linux_parent_process(pid)
    }

    #[cfg(target_os = "windows")]
    {
        crate::windows::win_net::lookup_windows_parent_process(pid)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

/// Looks up the owning process info for a local TCP/UDP port:
/// - **macOS**: Darwin `sysctlbyname("net.inet.{tcp,udp}.pcblist_n")` + PID start-time verified cache
/// - **Linux**: `NETLINK_SOCK_DIAG` targeted socket lookup + `/proc` fallback
/// - **Windows**: `GetExtendedTcpTable` / `GetExtendedUdpTable`
pub fn lookup_process_by_local_port(local_port: u16, is_tcp: bool) -> Option<RunningProcessInfo> {
    #[cfg(target_os = "macos")]
    {
        static PORT_OWNERS: std::sync::LazyLock<crate::stack::PortOwnerCache> =
            std::sync::LazyLock::new(|| {
                crate::stack::PortOwnerCache::new(Duration::from_secs(1), Duration::from_millis(5))
            });
        let pid = PORT_OWNERS.lookup(local_port, is_tcp, || pcblist_port_owners(is_tcp))?;
        resolve_process_info_by_pid(i32::try_from(pid).ok().filter(|p| *p > 0)?)
    }

    #[cfg(target_os = "linux")]
    {
        crate::linux::lookup_linux_process_by_port(local_port, is_tcp)
    }

    #[cfg(target_os = "windows")]
    {
        crate::windows::lookup_windows_process_by_port(local_port, is_tcp)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (local_port, is_tcp);
        None
    }
}

#[cfg(target_os = "macos")]
fn query_proc_bsdinfo(pid: i32) -> Option<(u32, u64, u64)> {
    let mut info = unsafe { std::mem::zeroed::<ProcBsdInfo>() };
    let expected = std::mem::size_of::<ProcBsdInfo>() as libc::c_int;
    let ret = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut ProcBsdInfo).cast::<libc::c_void>(),
            expected,
        )
    };
    if ret == expected {
        Some((info.pbi_ppid, info.pbi_start_tvsec, info.pbi_start_tvusec))
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
#[derive(Clone)]
struct CachedPidEntry {
    info: RunningProcessInfo,
    start_time: Option<(u64, u64)>,
    verified_at: Instant,
}

#[cfg(target_os = "macos")]
fn resolve_process_info_by_pid(pid: i32) -> Option<RunningProcessInfo> {
    const FAST_REUSE_WINDOW: Duration = Duration::from_millis(500);
    const UNPRIVILEGED_FALLBACK_TTL: Duration = Duration::from_secs(2);

    static PID_PATH_CACHE: OnceLock<Mutex<HashMap<i32, CachedPidEntry>>> = OnceLock::new();
    let pid_cache = PID_PATH_CACHE.get_or_init(|| Mutex::new(HashMap::with_capacity(512)));
    let now = Instant::now();

    // 1. Check cache BEFORE invoking `proc_pidpath` to avoid kernel vnode walks on every SYN.
    let cached_snapshot = pid_cache.lock().get(&pid).cloned();
    if let Some(cached) = cached_snapshot {
        if now.saturating_duration_since(cached.verified_at) < FAST_REUSE_WINDOW {
            return Some(cached.info);
        }
        match query_proc_bsdinfo(pid) {
            Some((_, tvsec, tvusec)) if cached.start_time == Some((tvsec, tvusec)) => {
                if let Some(entry) = pid_cache.lock().get_mut(&pid) {
                    entry.verified_at = now;
                }
                return Some(cached.info);
            }
            Some(_) => {
                // `start_time` changed -> PID was recycled by XNU; fall through to re-resolve `proc_pidpath`.
            }
            None => {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::ESRCH) {
                    pid_cache.lock().remove(&pid);
                    return None;
                }
                // `EPERM` when unprivileged inspecting root daemons: short TTL before re-checking `proc_pidpath`.
                if cached.start_time.is_none()
                    && now.saturating_duration_since(cached.verified_at) < UNPRIVILEGED_FALLBACK_TTL
                {
                    return Some(cached.info);
                }
            }
        }
    }

    // 2. Cache miss, expired unprivileged entry, or PID reuse detected: resolve via `proc_pidpath`.
    let mut path_buf = [0u8; 4096];
    let ret = unsafe {
        proc_pidpath(
            pid,
            path_buf.as_mut_ptr() as *mut libc::c_void,
            path_buf.len() as u32,
        )
    };
    if ret <= 0 {
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            pid_cache.lock().remove(&pid);
        }
        return None;
    }

    let exe_path = String::from_utf8_lossy(&path_buf[..ret as usize]).into_owned();
    let start_time = query_proc_bsdinfo(pid).map(|(_, tvsec, tvusec)| (tvsec, tvusec));
    let name = Path::new(&exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let bundle_id = resolve_bundle_id_from_exe(&exe_path);
    let info = RunningProcessInfo {
        pid: pid as u32,
        name,
        executable_path: exe_path,
        bundle_id,
    };

    let mut guard = pid_cache.lock();
    if guard.len() >= 2048 {
        guard.retain(|_, v| now.saturating_duration_since(v.verified_at) < Duration::from_secs(60));
        if guard.len() >= 2048 {
            guard.clear();
        }
    }
    guard.insert(
        pid,
        CachedPidEntry {
            info: info.clone(),
            start_time,
            verified_at: now,
        },
    );
    Some(info)
}

/// Parses Darwin XNU `net.inet.{tcp,udp}.pcblist_n` self-describing TLV records:
/// - `XSO_INPCB` (`0x10`): `inp_lport` (network byte-order `u16`) at offset `18..20`
/// - `XSO_SOCKET` (`0x01`): `so_last_pid` (host little-endian `i32`) at offset `68..72`
#[cfg(target_os = "macos")]
fn pcblist_port_owners(is_tcp: bool) -> Option<HashMap<u16, u32>> {
    const XSO_SOCKET: u32 = 0x001;
    const XSO_INPCB: u32 = 0x010;

    let mib = if is_tcp {
        c"net.inet.tcp.pcblist_n"
    } else {
        c"net.inet.udp.pcblist_n"
    };

    let mut len: libc::size_t = 0;
    if unsafe {
        libc::sysctlbyname(
            mib.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || len < 24
    {
        return None;
    }

    // Add headroom for sockets opened between the sizing call and the fetch call
    let alloc_len = len.saturating_add(16 * 1024);
    let mut buf = vec![0u8; alloc_len];
    let mut actual_len = alloc_len;
    if unsafe {
        libc::sysctlbyname(
            mib.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut actual_len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || actual_len < 24
    {
        return None;
    }

    let data = &buf[..actual_len.min(buf.len())];
    let xig_len = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if xig_len < 8 || xig_len >= data.len() {
        return None;
    }

    let mut off = xig_len;
    let mut current_lport: Option<u16> = None;
    let mut current_fport: u16 = 0;
    let mut owners: HashMap<u16, u32> = HashMap::with_capacity(256);
    let mut connected_ports: std::collections::HashSet<u16> = std::collections::HashSet::new();

    while off + 8 <= data.len() {
        let block_len =
            u32::from_ne_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
        let block_kind =
            u32::from_ne_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]);
        if block_len < 8 || off + block_len > data.len() {
            break;
        }
        let chunk = &data[off..off + block_len];
        match block_kind {
            XSO_INPCB if chunk.len() >= 20 => {
                current_fport = u16::from_be_bytes([chunk[16], chunk[17]]);
                current_lport = Some(u16::from_be_bytes([chunk[18], chunk[19]]));
            }
            XSO_SOCKET if chunk.len() >= 72 => {
                if let Some(lport) = current_lport {
                    let pid = i32::from_ne_bytes([chunk[68], chunk[69], chunk[70], chunk[71]]);
                    if pid > 0 {
                        // Prefer active connected PCB (`fport != 0`) over wildcard listener if both exist
                        if current_fport != 0 {
                            connected_ports.insert(lport);
                            owners.insert(lport, pid as u32);
                        } else if !connected_ports.contains(&lport) {
                            owners.entry(lport).or_insert(pid as u32);
                        }
                    }
                }
                current_lport = None;
                current_fport = 0;
            }
            0 => break, // trailing `xinpgen`
            _ => {}
        }
        off += block_len;
    }

    Some(owners)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_xdg_desktop_entry_extracts_app_info_and_skips_hidden() {
        let desktop = r#"
[Desktop Entry]
Type=Application
Name=Mozilla Firefox
Exec=env MOZ_ENABLE_WAYLAND=1 /usr/lib/firefox/firefox %u
Icon=firefox
"#;
        let parsed = parse_xdg_desktop_entry(
            Path::new("/usr/share/applications/org.mozilla.firefox.desktop"),
            desktop,
        )
        .expect("valid desktop entry");
        assert_eq!(parsed.display_name, "Mozilla Firefox");
        assert_eq!(parsed.bundle_id.as_deref(), Some("org.mozilla.firefox"));
        assert_eq!(parsed.executable_path, "/usr/lib/firefox/firefox");

        let hidden =
            "[Desktop Entry]\nType=Application\nName=Helper\nExec=/bin/true\nNoDisplay=true\n";
        assert!(
            parse_xdg_desktop_entry(Path::new("/usr/share/applications/helper.desktop"), hidden)
                .is_none()
        );
    }
}
