use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use coreflow_ir::{InstalledAppInfo, RunningProcessInfo};
use parking_lot::Mutex;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
    fn proc_pidpath(
        pid: libc::c_int,
        buffer: *mut libc::c_void,
        buffersize: u32,
    ) -> libc::c_int;
}

/// Scans standard macOS application directories (`/Applications`, `/System/Applications`, `~/Applications`)
/// and extracts real `CFBundleIdentifier`, display name, executable path, and `.icns` icon path.
pub fn scan_installed_apps() -> Vec<InstalledAppInfo> {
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
                && let Some(info) = inspect_app_bundle(&path) {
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

/// Lists active macOS processes via Darwin `libproc` (`proc_listallpids` + `proc_pidpath`).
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

    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

/// Looks up the owning process info for a local TCP/UDP port on macOS in microseconds
/// using Darwin's native `sysctlbyname("net.inet.tcp.pcblist_n" / "net.inet.udp.pcblist_n")`
/// kernel PCB table + `proc_pidpath` + in-memory Bundle ID cache (zero child-process spawning!).
pub fn lookup_process_by_local_port(local_port: u16, is_tcp: bool) -> Option<RunningProcessInfo> {
    #[cfg(target_os = "macos")]
    {
        if local_port == 0 {
            return None;
        }
        let pid = lookup_pid_from_pcblist_n(local_port, is_tcp)?;
        if pid <= 0 {
            return None;
        }
        resolve_process_info_by_pid(pid)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (local_port, is_tcp);
        None
    }
}

#[cfg(target_os = "macos")]
fn resolve_process_info_by_pid(pid: i32) -> Option<RunningProcessInfo> {
    static PID_PATH_CACHE: OnceLock<Mutex<HashMap<i32, String>>> = OnceLock::new();
    let pid_cache = PID_PATH_CACHE.get_or_init(|| Mutex::new(HashMap::with_capacity(512)));

    let mut path_buf = [0u8; 4096];
    let ret = unsafe {
        proc_pidpath(
            pid,
            path_buf.as_mut_ptr() as *mut libc::c_void,
            path_buf.len() as u32,
        )
    };
    let exe_path = if ret > 0 {
        let s = String::from_utf8_lossy(&path_buf[..ret as usize]).into_owned();
        let mut g = pid_cache.lock();
        if g.len() >= 2048 {
            g.clear();
        }
        g.insert(pid, s.clone());
        s
    } else {
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            pid_cache.lock().remove(&pid);
            return None;
        }
        pid_cache.lock().get(&pid).cloned()?
    };

    let name = Path::new(&exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let bundle_id = resolve_bundle_id_from_exe(&exe_path);
    Some(RunningProcessInfo {
        pid: pid as u32,
        name,
        executable_path: exe_path,
        bundle_id,
    })
}

/// Parses Darwin XNU `net.inet.{tcp,udp}.pcblist_n` self-describing TLV records:
/// - `XSO_INPCB` (`0x10`): `inp_lport` (network byte-order `u16`) at offset `18..20`
/// - `XSO_SOCKET` (`0x01`): `so_last_pid` (host little-endian `i32`) at offset `68..72`
#[cfg(target_os = "macos")]
fn lookup_pid_from_pcblist_n(local_port: u16, is_tcp: bool) -> Option<i32> {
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
    let mut fallback_pid: Option<i32> = None;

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
                if current_lport == Some(local_port) {
                    let pid = i32::from_ne_bytes([chunk[68], chunk[69], chunk[70], chunk[71]]);
                    if pid > 0 {
                        // Prefer active connected PCB (`fport != 0`) over wildcard listener if both exist
                        if current_fport != 0 {
                            return Some(pid);
                        }
                        fallback_pid = Some(pid);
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

    fallback_pid
}
