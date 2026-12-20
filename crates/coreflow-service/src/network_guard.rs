use std::fs;
use std::io::Write;
#[cfg(target_os = "macos")]
use std::net::IpAddr;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use std::process::Command;

use chrono::{DateTime, Utc};
use coreflow_divert::InstalledRoute;
#[cfg(target_os = "macos")]
use coreflow_divert::macos::{MacSystemProxyBackend, system_proxy::sanitize_bypass_domains};
use coreflow_divert::macos::{detect_network_environment, enumerate_active_interfaces};
use coreflow_ir::NetworkGuardStatus;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

fn default_true() -> bool {
    true
}

/// Fingerprint of the host's active physical network attachment. Includes local interface IPs
/// and Wi-Fi SSID (when available) across macOS, Windows, and Linux so switching SSIDs or
/// renewing to a new subnet on the same NIC/gateway still flushes dead sockets immediately.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrimaryRouteKey {
    pub interface: Option<String>,
    pub gateway: Option<String>,
    pub local_addrs: Vec<String>,
    pub ssid: Option<String>,
}

impl PrimaryRouteKey {
    pub fn detect() -> Self {
        let (interface, gateway) = NetworkGuard::detect_primary_route();
        let env = detect_network_environment();
        let mut local_addrs = Vec::new();
        if let Some(iface_name) = &interface {
            for snap in enumerate_active_interfaces() {
                if &snap.name == iface_name {
                    local_addrs.extend(snap.ipv4);
                    local_addrs.extend(snap.ipv6);
                }
            }
        }
        if local_addrs.is_empty() {
            local_addrs = env.intranet_ips();
        }
        local_addrs.sort();
        local_addrs.dedup();
        Self {
            interface,
            gateway,
            local_addrs,
            ssid: env.ssid,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyEndpointSnapshot {
    pub enabled: bool,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteSnapshot {
    pub dest_cidr: String,
    pub is_ipv6: bool,
    pub via_interface: Option<String>,
    pub via_gateway: Option<String>,
}

impl From<InstalledRoute> for RouteSnapshot {
    fn from(value: InstalledRoute) -> Self {
        Self {
            dest_cidr: value.dest_cidr,
            is_ipv6: value.is_ipv6,
            via_interface: value.via_interface,
            via_gateway: value.via_gateway,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceDnsSnapshot {
    pub service_name: String,
    /// Empty means DHCP auto DNS (`networksetup -setdnsservers <svc> Empty`).
    pub dns_servers: Vec<String>,
    pub had_web_proxy: bool,
    pub had_secure_web_proxy: bool,
    pub had_socks_proxy: bool,
    #[serde(default)]
    pub web_proxy: ProxyEndpointSnapshot,
    #[serde(default)]
    pub secure_web_proxy: ProxyEndpointSnapshot,
    #[serde(default)]
    pub socks_proxy: ProxyEndpointSnapshot,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsHiveProxySnapshot {
    pub hive_root: String,
    pub proxy_enable: bool,
    #[serde(default)]
    pub proxy_server: Option<String>,
    #[serde(default)]
    pub proxy_override: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinuxDesktopProxySnapshot {
    #[serde(default)]
    pub gnome_mode: Option<String>,
    #[serde(default)]
    pub kde_proxy_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub created_at: DateTime<Utc>,
    pub primary_interface: Option<String>,
    pub primary_gateway: Option<String>,
    pub active_utun: Option<String>,
    pub services: Vec<ServiceDnsSnapshot>,
    #[serde(default)]
    pub installed_routes: Vec<RouteSnapshot>,
    #[serde(default)]
    pub windows_proxies: Vec<WindowsHiveProxySnapshot>,
    #[serde(default)]
    pub linux_proxy: Option<LinuxDesktopProxySnapshot>,
    #[serde(default = "default_true")]
    pub modified_dns: bool,
    #[serde(default = "default_true")]
    pub modified_proxy: bool,
}

/// Cross-platform Fail-Safe Network Guard ensuring host networking (DNS, routes, and system proxy)
/// is NEVER left broken after crashes, forced kills, sleep/wake cycles, or NIC transitions.
pub struct NetworkGuard {
    snapshot_path: PathBuf,
    snapshot_write_lock: Mutex<()>,
    last_reconciled: Mutex<Option<DateTime<Utc>>>,
    active_utun: Mutex<Option<String>>,
    system_proxy_active: Mutex<bool>,
}

impl NetworkGuard {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            snapshot_path: state_dir.join("network_snapshot.json"),
            snapshot_write_lock: Mutex::new(()),
            last_reconciled: Mutex::new(None),
            active_utun: Mutex::new(None),
            system_proxy_active: Mutex::new(false),
        }
    }

    #[allow(dead_code)]
    pub fn snapshot_path(&self) -> &Path {
        &self.snapshot_path
    }

    pub fn has_dirty_snapshot(&self) -> bool {
        self.snapshot_path.exists()
    }

    pub fn set_active_flags(&self, utun: Option<String>, sys_proxy: bool) {
        *self.active_utun.lock() = utun;
        *self.system_proxy_active.lock() = sys_proxy;
        *self.last_reconciled.lock() = Some(Utc::now());
    }

    pub fn status_flags(&self) -> (Option<String>, bool) {
        (
            self.active_utun.lock().clone(),
            *self.system_proxy_active.lock(),
        )
    }

    /// Updates the persisted snapshot with the active TUN name and installed static routes
    /// so hard-crash (`kill -9` / power loss) recovery tears down dangling routes across all OSes.
    pub fn update_snapshot_routes(
        &self,
        active_utun: Option<String>,
        installed_routes: Vec<RouteSnapshot>,
    ) -> anyhow::Result<()> {
        let _guard = self.snapshot_write_lock.lock();
        if !self.snapshot_path.exists() {
            return Ok(());
        }
        let raw = fs::read_to_string(&self.snapshot_path)?;
        let mut snapshot: NetworkSnapshot = serde_json::from_str(&raw)?;
        snapshot.active_utun = active_utun;
        snapshot.installed_routes = installed_routes;
        write_snapshot_atomically(&self.snapshot_path, &snapshot)
    }

    /// Snapshots newly attached macOS network services (e.g. USB Ethernet / iPhone Hotspot) BEFORE
    /// `MacSystemProxyBackend` or `MacUtunSplitBackend` mutates their proxy/DNS settings.
    #[cfg(target_os = "macos")]
    pub fn append_missing_macos_services(&self, service_names: &[String]) {
        if service_names.is_empty() {
            return;
        }
        let _guard = self.snapshot_write_lock.lock();
        if !self.snapshot_path.exists() {
            return;
        }
        let Ok(raw) = fs::read_to_string(&self.snapshot_path) else {
            return;
        };
        let Ok(mut snapshot) = serde_json::from_str::<NetworkSnapshot>(&raw) else {
            return;
        };
        if !snapshot.modified_dns && !snapshot.modified_proxy {
            return;
        }

        let mut changed = false;
        for svc in service_names {
            if snapshot.services.iter().any(|s| &s.service_name == svc) {
                continue;
            }
            snapshot.services.push(capture_single_macos_service(
                svc,
                snapshot.modified_dns,
                snapshot.modified_proxy,
            ));
            changed = true;
        }
        if changed {
            let _ = write_snapshot_atomically(&self.snapshot_path, &snapshot);
        }
    }

    /// Queries the host's primary physical interface and IPv4 default gateway across platforms,
    /// ignoring virtual TUN default routes (`utun*`, `cftun*`, `CoreFlowTun`).
    pub fn detect_primary_route() -> (Option<String>, Option<String>) {
        #[cfg(target_os = "macos")]
        {
            if let Some((iface, gw)) = query_route_get(&["-n", "get", "default"])
                && !iface.starts_with("utun")
                && !iface.starts_with("tun")
                && !iface.starts_with("ipsec")
            {
                return (Some(iface), gw);
            }

            // Global default route is currently hijacked by `utun*`; probe scoped physical interfaces!
            let active_phys = enumerate_active_interfaces();
            for snap in &active_phys {
                if let Some((scoped_iface, gw)) =
                    query_route_get(&["-n", "get", "-ifscope", &snap.name, "default"])
                    && gw.is_some()
                {
                    return (Some(scoped_iface), gw);
                }
            }

            if let Some(first) = active_phys.first() {
                return (Some(first.name.clone()), None);
            }

            (None, None)
        }

        #[cfg(target_os = "windows")]
        {
            coreflow_divert::windows::detect_windows_primary_route()
        }

        #[cfg(target_os = "linux")]
        {
            coreflow_divert::linux::detect_linux_primary_route()
        }

        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            (None, None)
        }
    }

    /// Captures current host network state atomically (`write tmp -> sync -> rename`).
    #[allow(dead_code)]
    pub fn capture_snapshot(&self, active_utun: Option<String>) -> anyhow::Result<NetworkSnapshot> {
        let modified_dns = active_utun.is_some();
        self.capture_snapshot_with_scope(active_utun, modified_dns, true)
    }

    /// Captures only the host network settings (`modified_dns` / `modified_proxy`) that the
    /// upcoming engine mode can actually touch.
    pub fn capture_snapshot_with_scope(
        &self,
        active_utun: Option<String>,
        modified_dns: bool,
        modified_proxy: bool,
    ) -> anyhow::Result<NetworkSnapshot> {
        let _guard = self.snapshot_write_lock.lock();
        if let Some(parent) = self.snapshot_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let (primary_interface, primary_gateway) = Self::detect_primary_route();

        #[cfg(target_os = "macos")]
        let services = if modified_dns || modified_proxy {
            MacSystemProxyBackend::list_active_network_services()
                .into_iter()
                .map(|svc| capture_single_macos_service(&svc, modified_dns, modified_proxy))
                .collect()
        } else {
            Vec::new()
        };
        #[cfg(not(target_os = "macos"))]
        let services = Vec::new();

        #[cfg(target_os = "windows")]
        let windows_proxies = if modified_proxy {
            capture_windows_proxy_snapshots()
        } else {
            Vec::new()
        };
        #[cfg(not(target_os = "windows"))]
        let windows_proxies = Vec::new();

        #[cfg(target_os = "linux")]
        let linux_proxy = if modified_proxy {
            Some(capture_linux_proxy_snapshot())
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let linux_proxy = None;

        let snapshot = NetworkSnapshot {
            created_at: Utc::now(),
            primary_interface,
            primary_gateway,
            active_utun,
            services,
            installed_routes: Vec::new(),
            windows_proxies,
            linux_proxy,
            modified_dns,
            modified_proxy,
        };

        write_snapshot_atomically(&self.snapshot_path, &snapshot)?;
        Ok(snapshot)
    }

    /// Restores host state only when a dirty snapshot exists on disk; no-op when already clean.
    pub fn recover_if_dirty(&self) -> anyhow::Result<bool> {
        if !self.snapshot_path.exists() {
            self.set_active_flags(None, false);
            return Ok(false);
        }
        self.recover_from_snapshot()
    }

    /// Restores host DNS, full pre-existing system proxy settings (macOS / Windows / Linux),
    /// deletes any recorded static routes, and removes the dirty snapshot file.
    pub fn recover_from_snapshot(&self) -> anyhow::Result<bool> {
        let _guard = self.snapshot_write_lock.lock();
        if !self.snapshot_path.exists() {
            #[cfg(target_os = "macos")]
            for svc in MacSystemProxyBackend::list_active_network_services() {
                clear_coreflow_loopback_proxy_if_enabled(&svc);
            }
            #[cfg(target_os = "windows")]
            {
                disable_windows_proxies_fallback();
            }
            #[cfg(target_os = "linux")]
            {
                restore_linux_proxy_snapshot(&LinuxDesktopProxySnapshot::default());
            }
            self.set_active_flags(None, false);
            return Ok(false);
        }

        let raw = fs::read_to_string(&self.snapshot_path)?;
        let snapshot: NetworkSnapshot = serde_json::from_str(&raw)?;
        tracing::info!(
            "Fail-Safe NetworkGuard recovering {} service(s) and {} route(s) from snapshot created at {}",
            snapshot.services.len(),
            snapshot.installed_routes.len(),
            snapshot.created_at
        );

        // 1. Delete recorded static routes + fallback split default routes per OS
        #[cfg(target_os = "macos")]
        {
            for r in snapshot.installed_routes.iter().rev() {
                let family = if r.is_ipv6 { "-inet6" } else { "-inet" };
                if let Some(iface) = &r.via_interface {
                    let _ = Command::new("/sbin/route")
                        .args([
                            "-n",
                            "delete",
                            family,
                            "-net",
                            &r.dest_cidr,
                            "-interface",
                            iface,
                        ])
                        .status();
                } else if let Some(gw) = &r.via_gateway {
                    let _ = Command::new("/sbin/route")
                        .args(["-n", "delete", family, "-net", &r.dest_cidr, gw])
                        .status();
                }
            }
            if let Some(utun) = &snapshot.active_utun {
                for (family, cidr) in [
                    ("-inet", "0.0.0.0/1"),
                    ("-inet", "128.0.0.0/1"),
                    ("-inet6", "::/1"),
                    ("-inet6", "8000::/1"),
                ] {
                    let _ = Command::new("/sbin/route")
                        .args(["-n", "delete", family, "-net", cidr, "-interface", utun])
                        .status();
                }
            }
        }

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            for r in snapshot.installed_routes.iter().rev() {
                let fam = if r.is_ipv6 { "ipv6" } else { "ipv4" };
                let mut cmd = Command::new("netsh");
                cmd.creation_flags(CREATE_NO_WINDOW).args([
                    "interface",
                    fam,
                    "delete",
                    "route",
                    &r.dest_cidr,
                ]);
                if let Some(iface) = &r.via_interface {
                    cmd.arg(iface);
                }
                let _ = cmd.status();
            }
            if let Some(tun) = &snapshot.active_utun {
                for (fam, cidr) in [
                    ("ipv4", "0.0.0.0/1"),
                    ("ipv4", "128.0.0.0/1"),
                    ("ipv6", "::/1"),
                    ("ipv6", "8000::/1"),
                ] {
                    let _ = Command::new("netsh")
                        .creation_flags(CREATE_NO_WINDOW)
                        .args(["interface", fam, "delete", "route", cidr, tun])
                        .status();
                }
            }
        }

        #[cfg(target_os = "linux")]
        {
            for r in snapshot.installed_routes.iter().rev() {
                let fam = if r.is_ipv6 { "-6" } else { "-4" };
                let mut cmd = Command::new("ip");
                cmd.args([fam, "route", "del", &r.dest_cidr]);
                if let Some(gw) = &r.via_gateway {
                    cmd.args(["via", gw]);
                }
                if let Some(iface) = &r.via_interface {
                    cmd.args(["dev", iface]);
                }
                let _ = cmd.status();
            }
            if let Some(tun) = &snapshot.active_utun {
                for (fam, cidr) in [
                    ("-4", "0.0.0.0/1"),
                    ("-4", "128.0.0.0/1"),
                    ("-6", "::/1"),
                    ("-6", "8000::/1"),
                ] {
                    let _ = Command::new("ip")
                        .args([fam, "route", "del", cidr, "dev", tun])
                        .status();
                }
            }
        }

        // 2. Restore system proxy & DNS state per OS
        #[cfg(target_os = "macos")]
        for svc in &snapshot.services {
            if snapshot.modified_proxy {
                restore_proxy_endpoint(
                    &svc.service_name,
                    "-getwebproxy",
                    "-setwebproxy",
                    "-setwebproxystate",
                    &svc.web_proxy,
                    svc.had_web_proxy,
                );
                restore_proxy_endpoint(
                    &svc.service_name,
                    "-getsecurewebproxy",
                    "-setsecurewebproxy",
                    "-setsecurewebproxystate",
                    &svc.secure_web_proxy,
                    svc.had_secure_web_proxy,
                );
                restore_proxy_endpoint(
                    &svc.service_name,
                    "-getsocksfirewallproxy",
                    "-setsocksfirewallproxy",
                    "-setsocksfirewallproxystate",
                    &svc.socks_proxy,
                    svc.had_socks_proxy,
                );
                restore_bypass_domains(&svc.service_name, &svc.bypass_domains);
            }
            if snapshot.modified_dns {
                restore_dns_servers(&svc.service_name, &svc.dns_servers);
            }
        }

        #[cfg(target_os = "windows")]
        if snapshot.modified_proxy {
            if snapshot.windows_proxies.is_empty() {
                disable_windows_proxies_fallback();
            } else {
                restore_windows_proxy_snapshots(&snapshot.windows_proxies);
            }
        }

        #[cfg(target_os = "linux")]
        if snapshot.modified_proxy {
            let snap = snapshot.linux_proxy.unwrap_or_default();
            restore_linux_proxy_snapshot(&snap);
        }

        let _ = fs::remove_file(&self.snapshot_path);
        self.set_active_flags(None, false);
        Ok(true)
    }

    pub fn status(&self) -> NetworkGuardStatus {
        let (primary_interface, primary_gateway) = Self::detect_primary_route();
        NetworkGuardStatus {
            snapshot_present: self.snapshot_path.exists(),
            snapshot_path: self.snapshot_path.to_string_lossy().into_owned(),
            primary_interface,
            primary_gateway,
            active_utun: self.active_utun.lock().clone(),
            system_proxy_active: *self.system_proxy_active.lock(),
            last_reconciled_at: *self.last_reconciled.lock(),
        }
    }
}

fn write_snapshot_atomically(dest: &Path, snapshot: &NetworkSnapshot) -> anyhow::Result<()> {
    let parent = dest.parent().ok_or_else(|| {
        anyhow::anyhow!(coreflow_ir::trf!(
            "快照路径缺少父目录",
            "The snapshot path has no parent directory"
        ))
    })?;
    let tmp_path = parent.join(format!(".network_snapshot.{}.tmp", Uuid::new_v4().simple()));
    let payload = serde_json::to_vec_pretty(snapshot)?;
    {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp_path)?
        };
        #[cfg(not(unix))]
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(&payload)?;
        file.sync_all()?;
    }
    fs::rename(&tmp_path, dest)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn capture_single_macos_service(
    svc: &str,
    modified_dns: bool,
    modified_proxy: bool,
) -> ServiceDnsSnapshot {
    let (web_proxy, secure_web_proxy, socks_proxy, bypass_domains) = if modified_proxy {
        (
            read_proxy_endpoint(svc, "-getwebproxy"),
            read_proxy_endpoint(svc, "-getsecurewebproxy"),
            read_proxy_endpoint(svc, "-getsocksfirewallproxy"),
            read_bypass_domains(svc),
        )
    } else {
        (
            ProxyEndpointSnapshot::default(),
            ProxyEndpointSnapshot::default(),
            ProxyEndpointSnapshot::default(),
            Vec::new(),
        )
    };
    let dns_servers = if modified_dns {
        read_dns_servers(svc)
    } else {
        Vec::new()
    };
    ServiceDnsSnapshot {
        service_name: svc.to_string(),
        dns_servers,
        had_web_proxy: web_proxy.enabled,
        had_secure_web_proxy: secure_web_proxy.enabled,
        had_socks_proxy: socks_proxy.enabled,
        web_proxy,
        secure_web_proxy,
        socks_proxy,
        bypass_domains,
    }
}

/// Parses `reg query <Hive>\Software\Microsoft\Windows\CurrentVersion\Internet Settings` output.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn parse_windows_reg_proxy_snapshot(hive_root: &str, text: &str) -> WindowsHiveProxySnapshot {
    let mut snap = WindowsHiveProxySnapshot {
        hive_root: hive_root.to_string(),
        proxy_enable: false,
        proxy_server: None,
        proxy_override: None,
    };
    for line in text.lines() {
        let mut cols = line.split_whitespace();
        let Some(name) = cols.next() else {
            continue;
        };
        let Some(_reg_type) = cols.next() else {
            continue;
        };
        let val = cols.collect::<Vec<_>>().join(" ");
        if name.eq_ignore_ascii_case("ProxyEnable") {
            snap.proxy_enable = val.eq_ignore_ascii_case("0x1") || val == "1";
        } else if name.eq_ignore_ascii_case("ProxyServer") && !val.is_empty() {
            snap.proxy_server = Some(val);
        } else if name.eq_ignore_ascii_case("ProxyOverride") && !val.is_empty() {
            snap.proxy_override = Some(val);
        }
    }
    snap
}

#[cfg(target_os = "windows")]
fn list_windows_target_hives() -> Vec<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut roots = Vec::new();
    if crate::platform::is_privileged_process()
        && let Ok(out) = Command::new("reg")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["query", "HKU"])
            .output()
        && out.status.success()
    {
        roots = coreflow_divert::windows::parse_windows_interactive_user_sids(
            &String::from_utf8_lossy(&out.stdout),
        );
    }
    if roots.is_empty() {
        roots.push("HKCU".to_string());
    }
    roots
}

#[cfg(target_os = "windows")]
fn capture_windows_proxy_snapshots() -> Vec<WindowsHiveProxySnapshot> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut out = Vec::new();
    for root in list_windows_target_hives() {
        let key = format!(r"{root}\Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        if let Ok(res) = Command::new("reg")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["query", &key])
            .output()
            && res.status.success()
        {
            out.push(parse_windows_reg_proxy_snapshot(
                &root,
                &String::from_utf8_lossy(&res.stdout),
            ));
        } else {
            out.push(WindowsHiveProxySnapshot {
                hive_root: root,
                proxy_enable: false,
                proxy_server: None,
                proxy_override: None,
            });
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn restore_windows_proxy_snapshots(snaps: &[WindowsHiveProxySnapshot]) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    for snap in snaps {
        let key = format!(
            r"{}\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            snap.hive_root
        );
        let enable_str = if snap.proxy_enable { "1" } else { "0" };
        let _ = Command::new("reg")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "add",
                &key,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                enable_str,
                "/f",
            ])
            .status();
        if let Some(srv) = &snap.proxy_server {
            let _ = Command::new("reg")
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "add",
                    &key,
                    "/v",
                    "ProxyServer",
                    "/t",
                    "REG_SZ",
                    "/d",
                    srv,
                    "/f",
                ])
                .status();
        }
        if let Some(ov) = &snap.proxy_override {
            let _ = Command::new("reg")
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "add",
                    &key,
                    "/v",
                    "ProxyOverride",
                    "/t",
                    "REG_SZ",
                    "/d",
                    ov,
                    "/f",
                ])
                .status();
        }
    }
    coreflow_divert::windows::notify_wininet_proxy_changed();
}

#[cfg(target_os = "windows")]
fn disable_windows_proxies_fallback() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    for root in list_windows_target_hives() {
        let _ = Command::new("reg")
            .creation_flags(CREATE_NO_WINDOW)
            .args(
                coreflow_divert::windows::WinSystemProxyBackend::build_disable_reg_command_for_root(
                    &root,
                ),
            )
            .status();
    }
    coreflow_divert::windows::notify_wininet_proxy_changed();
}

#[cfg(target_os = "linux")]
fn linux_desktop_cmd(program: &str) -> Command {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(program);
    if unsafe { libc::geteuid() } == 0
        && let Ok(entries) = fs::read_dir("/run/user")
    {
        for entry in entries.flatten() {
            if let Some(uid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
                && uid >= 1000
                && entry.path().join("bus").exists()
            {
                let runtime_dir = format!("/run/user/{uid}");
                cmd.uid(uid);
                cmd.gid(uid);
                cmd.env("XDG_RUNTIME_DIR", &runtime_dir);
                cmd.env(
                    "DBUS_SESSION_BUS_ADDRESS",
                    format!("unix:path={runtime_dir}/bus"),
                );
                break;
            }
        }
    }
    cmd
}

#[cfg(target_os = "linux")]
fn capture_linux_proxy_snapshot() -> LinuxDesktopProxySnapshot {
    let gnome_mode = linux_desktop_cmd("gsettings")
        .args(["get", "org.gnome.system.proxy", "mode"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .trim_matches('\'')
                .to_string()
        })
        .filter(|s| !s.is_empty());

    let mut kde_proxy_type = None;
    for reader in ["kreadconfig6", "kreadconfig5"] {
        if let Ok(out) = linux_desktop_cmd(reader)
            .args([
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                "ProxyType",
            ])
            .output()
            && out.status.success()
        {
            let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !val.is_empty() {
                kde_proxy_type = Some(val);
                break;
            }
        }
    }
    LinuxDesktopProxySnapshot {
        gnome_mode,
        kde_proxy_type,
    }
}

#[cfg(target_os = "linux")]
fn restore_linux_proxy_snapshot(snap: &LinuxDesktopProxySnapshot) {
    let mode = snap.gnome_mode.as_deref().unwrap_or("none");
    let mode = if matches!(mode, "none" | "manual" | "auto") {
        mode
    } else {
        "none"
    };
    let _ = linux_desktop_cmd("gsettings")
        .args(["set", "org.gnome.system.proxy", "mode", mode])
        .status();

    let kde_type = snap.kde_proxy_type.as_deref().unwrap_or("0");
    for writer in ["kwriteconfig6", "kwriteconfig5"] {
        if linux_desktop_cmd(writer)
            .args([
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                "ProxyType",
                kde_type,
            ])
            .status()
            .is_ok_and(|s| s.success())
        {
            let _ = linux_desktop_cmd("dbus-send")
                .args([
                    "--type=signal",
                    "/KIO/Scheduler",
                    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                    "string:",
                ])
                .status();
            break;
        }
    }
}

#[cfg(target_os = "macos")]
fn read_dns_servers(service: &str) -> Vec<String> {
    let Ok(out) = Command::new("/usr/sbin/networksetup")
        .args(["-getdnsservers", service])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .map(str::trim)
        .filter(|l| l.parse::<IpAddr>().is_ok() && *l != "198.18.0.2")
        .map(ToOwned::to_owned)
        .collect()
}

#[cfg(target_os = "macos")]
fn restore_dns_servers(service: &str, servers: &[String]) {
    let valid: Vec<String> = servers
        .iter()
        .map(|s| s.trim())
        .filter(|s| s.parse::<IpAddr>().is_ok() && *s != "198.18.0.2")
        .map(ToOwned::to_owned)
        .collect();
    // Note: `read_dns_servers` filters out `198.18.0.2`, so also check raw output for sentinel `198.18.0.2`!
    let raw_has_sentinel = Command::new("/usr/sbin/networksetup")
        .args(["-getdnsservers", service])
        .output()
        .ok()
        .is_some_and(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l.trim() == "198.18.0.2")
        });
    if !raw_has_sentinel && read_dns_servers(service) == valid {
        return;
    }
    if valid.is_empty() {
        let _ = run_networksetup(&["-setdnsservers", service, "Empty"]);
    } else {
        let mut args: Vec<&str> = vec!["-setdnsservers", service];
        args.extend(valid.iter().map(String::as_str));
        let _ = run_networksetup(&args);
    }
}

#[cfg(target_os = "macos")]
fn clear_coreflow_loopback_proxy_if_enabled(service: &str) {
    for (get_flag, state_flag) in [
        ("-getwebproxy", "-setwebproxystate"),
        ("-getsecurewebproxy", "-setsecurewebproxystate"),
        ("-getsocksfirewallproxy", "-setsocksfirewallproxystate"),
    ] {
        let cur = read_proxy_endpoint(service, get_flag);
        if cur.enabled && matches!(cur.server.as_str(), "127.0.0.1" | "localhost" | "::1") {
            let _ = run_networksetup(&[state_flag, service, "off"]);
        }
    }
}

#[cfg(target_os = "macos")]
fn read_proxy_endpoint(service: &str, flag: &str) -> ProxyEndpointSnapshot {
    let Ok(out) = Command::new("/usr/sbin/networksetup")
        .args([flag, service])
        .output()
    else {
        return ProxyEndpointSnapshot::default();
    };
    if !out.status.success() {
        return ProxyEndpointSnapshot::default();
    }
    parse_networksetup_proxy_output(&String::from_utf8_lossy(&out.stdout))
}

#[allow(dead_code)]
fn parse_networksetup_proxy_output(text: &str) -> ProxyEndpointSnapshot {
    let mut snap = ProxyEndpointSnapshot::default();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Enabled:") {
            snap.enabled = val.trim().eq_ignore_ascii_case("Yes");
        } else if let Some(val) = trimmed.strip_prefix("Server:") {
            snap.server = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("Port:") {
            snap.port = val.trim().parse::<u16>().unwrap_or(0);
        }
    }
    snap
}

#[cfg(target_os = "macos")]
fn restore_proxy_endpoint(
    service: &str,
    get_flag: &str,
    set_flag: &str,
    state_flag: &str,
    snap: &ProxyEndpointSnapshot,
    legacy_had_proxy: bool,
) {
    let current = read_proxy_endpoint(service, get_flag);
    if snap.enabled && !snap.server.is_empty() && snap.port > 0 {
        if current.enabled && current.server == snap.server && current.port == snap.port {
            return;
        }
        let port_str = snap.port.to_string();
        let _ = run_networksetup(&[set_flag, service, &snap.server, &port_str]);
        let _ = run_networksetup(&[state_flag, service, "on"]);
    } else if !legacy_had_proxy && !snap.enabled && current.enabled {
        let _ = run_networksetup(&[state_flag, service, "off"]);
    }
}

#[cfg(target_os = "macos")]
fn read_bypass_domains(service: &str) -> Vec<String> {
    let Ok(out) = Command::new("/usr/sbin/networksetup")
        .args(["-getproxybypassdomains", service])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if text.contains("There aren't any Bypass Domains") {
        return Vec::new();
    }
    let raw: Vec<String> = text.lines().map(|l| l.trim().to_string()).collect();
    sanitize_bypass_domains(&raw)
}

#[cfg(target_os = "macos")]
fn restore_bypass_domains(service: &str, domains: &[String]) {
    let clean = sanitize_bypass_domains(domains);
    if read_bypass_domains(service) == clean {
        return;
    }
    if clean.is_empty() {
        let _ = run_networksetup(&["-setproxybypassdomains", service, "Empty"]);
    } else {
        let mut args: Vec<&str> = vec!["-setproxybypassdomains", service];
        args.extend(clean.iter().map(String::as_str));
        let _ = run_networksetup(&args);
    }
}

#[cfg(target_os = "macos")]
fn query_route_get(args: &[&str]) -> Option<(String, Option<String>)> {
    let out = Command::new("/sbin/route").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut iface = None;
    let mut gateway = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("interface:") {
            let candidate = val.trim();
            if !candidate.is_empty() {
                iface = Some(candidate.to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("gateway:") {
            let gw = val.trim();
            if !gw.is_empty() && !gw.starts_with("link#") {
                gateway = Some(gw.to_string());
            }
        }
    }
    iface.map(|i| (i, gateway))
}

#[cfg(target_os = "macos")]
fn run_networksetup(args: &[&str]) -> bool {
    Command::new("/usr/sbin/networksetup")
        .args(args)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_networksetup_and_windows_reg_proxy_outputs() {
        let sample = "Enabled: Yes\nServer: 10.0.0.2\nPort: 8080\nAuthenticated Proxy Enabled: 0\n";
        let snap = parse_networksetup_proxy_output(sample);
        assert!(snap.enabled);
        assert_eq!(snap.server, "10.0.0.2");
        assert_eq!(snap.port, 8080);

        let disabled = "Enabled: No\nServer: \nPort: 0\n";
        let snap2 = parse_networksetup_proxy_output(disabled);
        assert!(!snap2.enabled);
        assert_eq!(snap2.port, 0);

        let win_reg = r#"
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ    corp-proxy.internal:3128
    ProxyOverride  REG_SZ    *.internal;<local>
"#;
        let wsnap = parse_windows_reg_proxy_snapshot("HKCU", win_reg);
        assert!(wsnap.proxy_enable);
        assert_eq!(
            wsnap.proxy_server.as_deref(),
            Some("corp-proxy.internal:3128")
        );
        assert_eq!(wsnap.proxy_override.as_deref(), Some("*.internal;<local>"));
    }
}
