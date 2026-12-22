use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use std::process::Command;

use chrono::{DateTime, Utc};
use coreflow_divert::InstalledRoute;
use coreflow_divert::macos::{
    InterfaceAddressSnapshot, detect_wifi_ssid, enumerate_active_interfaces,
};
#[cfg(target_os = "macos")]
use coreflow_divert::macos::{MacSystemProxyBackend, system_proxy::sanitize_bypass_domains};
use coreflow_ir::NetworkGuardStatus;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

fn default_true() -> bool {
    true
}

/// Returns `true` iff `addr` is a routable or RFC1918 unicast IPv4 address suitable for primary
/// interface attachment tracking (strictly excluding loopback `127.0.0.0/8`, unspecified `0.0.0.0`,
/// link-local `169.254.0.0/16`, multicast, and broadcast).
pub fn is_stable_primary_ipv4(addr: &str) -> bool {
    let Ok(v4) = addr.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    !v4.is_loopback()
        && !v4.is_unspecified()
        && !v4.is_link_local()
        && !v4.is_multicast()
        && !v4.is_broadcast()
}

/// Fingerprint of the host's active physical network attachment.
///
/// Tracks ONLY stable primary routing state (`interface`, `gateway`, non-`169.254.*` primary IPv4
/// addresses on `interface`, and physical global IPv6 availability `has_usable_ipv6`), ignoring
/// link-local `169.254.*` / `fe80::*` churn, rotating SLAAC privacy IPv6 addresses, secondary NICs,
/// and transient `None` Wi-Fi SSID flickers under root LaunchDaemons without Location Services.
#[derive(Debug, Clone, Default)]
pub struct PrimaryRouteKey {
    pub interface: Option<String>,
    pub gateway: Option<String>,
    pub primary_v4_addrs: Vec<String>,
    pub has_usable_ipv6: bool,
    pub ssid: Option<String>,
}

impl PartialEq for PrimaryRouteKey {
    fn eq(&self, other: &Self) -> bool {
        self.interface == other.interface
            && self.gateway == other.gateway
            && self.primary_v4_addrs == other.primary_v4_addrs
            && self.has_usable_ipv6 == other.has_usable_ipv6
            && match (&self.ssid, &other.ssid) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }
}

impl PrimaryRouteKey {
    pub fn from_snapshots(
        interface: Option<String>,
        gateway: Option<String>,
        interfaces: &[InterfaceAddressSnapshot],
        has_usable_ipv6: bool,
        ssid: Option<String>,
    ) -> Self {
        let mut primary_v4_addrs = Vec::new();
        if let Some(iface_name) = interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            for snap in interfaces {
                if snap.name.eq_ignore_ascii_case(iface_name) {
                    for v4 in &snap.ipv4 {
                        let trimmed = v4.trim();
                        if is_stable_primary_ipv4(trimmed) {
                            primary_v4_addrs.push(trimmed.to_string());
                        }
                    }
                }
            }
        }
        primary_v4_addrs.sort();
        primary_v4_addrs.dedup();
        let clean_ssid = ssid.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        Self {
            interface,
            gateway,
            primary_v4_addrs,
            has_usable_ipv6,
            ssid: clean_ssid,
        }
    }

    pub fn detect() -> Self {
        let (interface, gateway) = NetworkGuard::detect_primary_route();
        let interfaces = enumerate_active_interfaces();
        let has_usable_ipv6 = coreflow_divert::host_has_usable_ipv6(interface.as_deref());
        let ssid = detect_wifi_ssid();
        Self::from_snapshots(interface, gateway, &interfaces, has_usable_ipv6, ssid)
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
                && !coreflow_divert::is_virtual_or_tunnel_interface(&iface)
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
                if let Some(args) = build_macos_route_delete_args(r, macos_interface_exists) {
                    let _ = Command::new("/sbin/route").args(&args).output();
                }
            }
            if let Some(utun) = &snapshot.active_utun {
                for args in build_macos_utun_fallback_delete_args(utun, macos_interface_exists) {
                    let _ = Command::new("/sbin/route").args(&args).output();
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

/// Returns `true` when `gw` is a valid IPv4 or IPv6 gateway literal (supporting scoped link-local
/// IPv6 gateways like `fe80::1%en0`), and `false` for bare interface names like `utun88`.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn is_valid_route_gateway_ip(gw: &str) -> bool {
    let trimmed = gw.trim();
    if trimmed.is_empty() {
        return false;
    }
    match trimmed.split_once('%') {
        Some((addr_part, zone)) => {
            !zone.is_empty()
                && !zone.chars().any(|c| c.is_whitespace() || c.is_control())
                && addr_part.parse::<std::net::Ipv6Addr>().is_ok()
        }
        None => trimmed.parse::<IpAddr>().is_ok(),
    }
}

/// Builds `/sbin/route` arguments to delete a snapshotted macOS static route:
/// - Always passes `-interface <iface>` when deleting interface-scoped routes (including when an
///   interface name such as `utun88` was recorded in `via_gateway`), so `/sbin/route` never parses
///   bare `utun88` as a gateway hostname (`route: bad address: utun88`).
/// - Skips invoking `/sbin/route` (`None`) when the referenced interface has already been torn down
///   in the kernel (`!iface_exists(iface)`), preventing Darwin `route(8)` from falling through
///   `getifaddrs()` into `gethostbyname`/`getaddrinfo` DNS lookups on closed `utun*` devices.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn build_macos_route_delete_args<F>(
    route: &RouteSnapshot,
    iface_exists: F,
) -> Option<Vec<String>>
where
    F: Fn(&str) -> bool,
{
    let dest = route.dest_cidr.trim();
    if dest.is_empty() {
        return None;
    }
    let family = if route.is_ipv6 { "-inet6" } else { "-inet" };
    if let Some(iface) = route
        .via_interface
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !iface_exists(iface) {
            return None;
        }
        return Some(vec![
            "-n".to_string(),
            "delete".to_string(),
            family.to_string(),
            "-net".to_string(),
            dest.to_string(),
            "-interface".to_string(),
            iface.to_string(),
        ]);
    }

    let gw = route
        .via_gateway
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if is_valid_route_gateway_ip(gw) {
        if let Some((_, zone)) = gw.split_once('%')
            && !iface_exists(zone)
        {
            return None;
        }
        Some(vec![
            "-n".to_string(),
            "delete".to_string(),
            family.to_string(),
            "-net".to_string(),
            dest.to_string(),
            gw.to_string(),
        ])
    } else {
        if !iface_exists(gw) {
            return None;
        }
        Some(vec![
            "-n".to_string(),
            "delete".to_string(),
            family.to_string(),
            "-net".to_string(),
            dest.to_string(),
            "-interface".to_string(),
            gw.to_string(),
        ])
    }
}

/// Builds fallback `/sbin/route` delete commands for split default routes on `utun` when the
/// virtual interface still exists in the kernel (`iface_exists(utun) == true`).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn build_macos_utun_fallback_delete_args<F>(utun: &str, iface_exists: F) -> Vec<Vec<String>>
where
    F: Fn(&str) -> bool,
{
    let utun = utun.trim();
    if utun.is_empty() || !iface_exists(utun) {
        return Vec::new();
    }
    [
        ("-inet", "0.0.0.0/1"),
        ("-inet", "128.0.0.0/1"),
        ("-inet6", "::/1"),
        ("-inet6", "8000::/1"),
    ]
    .into_iter()
    .map(|(family, cidr)| {
        vec![
            "-n".to_string(),
            "delete".to_string(),
            family.to_string(),
            "-net".to_string(),
            cidr.to_string(),
            "-interface".to_string(),
            utun.to_string(),
        ]
    })
    .collect()
}

#[cfg(target_os = "macos")]
fn macos_interface_exists(iface: &str) -> bool {
    let trimmed = iface.trim();
    if trimmed.is_empty() {
        return false;
    }
    std::ffi::CString::new(trimmed)
        .ok()
        .is_some_and(|c_name| unsafe { libc::if_nametoindex(c_name.as_ptr()) != 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_primary_route_key_stability_ignores_link_local_ipv6_churn_secondary_nics_and_none_ssid()
    {
        let snaps_t0 = vec![
            InterfaceAddressSnapshot {
                name: "en0".to_string(),
                ipv4: vec!["192.168.1.24".to_string(), "169.254.12.34".to_string()],
                ipv6: vec![
                    "fe80::1c2b:3a4f:5e6d:7890".to_string(),
                    "2408:8207:abcd:1::100".to_string(),
                ],
            },
            InterfaceAddressSnapshot {
                name: "en1".to_string(),
                ipv4: vec!["192.168.1.50".to_string(), "169.254.88.99".to_string()],
                ipv6: vec!["fe80::9999".to_string()],
            },
        ];
        let key_t0 = PrimaryRouteKey::from_snapshots(
            Some("en0".to_string()),
            Some("192.168.1.1".to_string()),
            &snaps_t0,
            false,
            Some("Office-WiFi".to_string()),
        );
        assert_eq!(key_t0.primary_v4_addrs, vec!["192.168.1.24".to_string()]);
        assert!(!key_t0.has_usable_ipv6);

        // Rotate link-local 169.254.*, fe80::*, temporary SLAAC IPv6, secondary NIC en1 IP,
        // and drop SSID to None (root LaunchDaemon without Location permission): MUST compare equal!
        let snaps_t1 = vec![
            InterfaceAddressSnapshot {
                name: "en0".to_string(),
                ipv4: vec!["169.254.77.66".to_string(), "192.168.1.24".to_string()],
                ipv6: vec![
                    "fe80::dead:beef".to_string(),
                    "2408:8207:abcd:1:9f8e:7d6c:5b4a:3210".to_string(),
                ],
            },
            InterfaceAddressSnapshot {
                name: "en1".to_string(),
                ipv4: vec!["10.0.99.5".to_string()],
                ipv6: Vec::new(),
            },
        ];
        let key_t1 = PrimaryRouteKey::from_snapshots(
            Some("en0".to_string()),
            Some("192.168.1.1".to_string()),
            &snaps_t1,
            false,
            None,
        );
        assert_eq!(
            key_t0, key_t1,
            "169.254.*, fe80::*, temp IPv6, secondary NICs, and None SSID flicker must NOT trigger route change!"
        );

        // Explicit SSID change (Some("Office-WiFi") -> Some("Phone-Hotspot")) on same 192.168.1.1 MUST differ!
        let key_new_ssid = PrimaryRouteKey::from_snapshots(
            Some("en0".to_string()),
            Some("192.168.1.1".to_string()),
            &snaps_t1,
            false,
            Some("Phone-Hotspot".to_string()),
        );
        assert_ne!(key_t0, key_new_ssid);

        // Usable physical IPv6 availability flip (false -> true) MUST differ so cores recompile disable_ipv6!
        let key_v6_up = PrimaryRouteKey::from_snapshots(
            Some("en0".to_string()),
            Some("192.168.1.1".to_string()),
            &snaps_t1,
            true,
            None,
        );
        assert_ne!(key_t1, key_v6_up);

        // Primary IPv4 lease change on en0 MUST differ!
        let snaps_new_v4 = vec![InterfaceAddressSnapshot {
            name: "en0".to_string(),
            ipv4: vec!["192.168.1.88".to_string()],
            ipv6: Vec::new(),
        }];
        let key_new_v4 = PrimaryRouteKey::from_snapshots(
            Some("en0".to_string()),
            Some("192.168.1.1".to_string()),
            &snaps_new_v4,
            false,
            None,
        );
        assert_ne!(key_t1, key_new_v4);
    }

    #[test]
    fn test_macos_route_delete_args_always_uses_interface_flag_and_skips_closed_utun() {
        // 1. Interface route on live utun88 -> always emits `-interface utun88`
        let utun_route = RouteSnapshot {
            dest_cidr: "0.0.0.0/1".to_string(),
            is_ipv6: false,
            via_interface: Some("utun88".to_string()),
            via_gateway: None,
        };
        assert_eq!(
            build_macos_route_delete_args(&utun_route, |iface| iface == "utun88"),
            Some(vec![
                "-n".to_string(),
                "delete".to_string(),
                "-inet".to_string(),
                "-net".to_string(),
                "0.0.0.0/1".to_string(),
                "-interface".to_string(),
                "utun88".to_string(),
            ])
        );

        // 2. Closed/destroyed utun88 (`if_nametoindex == 0`) -> skipped (`None` / empty) so `/sbin/route`
        //    never falls back to DNS lookup (`route: bad address: utun88` / `nodename nor servname`)!
        assert_eq!(build_macos_route_delete_args(&utun_route, |_| false), None);
        assert!(build_macos_utun_fallback_delete_args("utun88", |_| false).is_empty());

        let live_fallback =
            build_macos_utun_fallback_delete_args("utun88", |iface| iface == "utun88");
        assert_eq!(live_fallback.len(), 4);
        for cmd_args in &live_fallback {
            assert_eq!(cmd_args[5], "-interface");
            assert_eq!(cmd_args[6], "utun88");
        }

        // 3. Misrecorded interface name `utun88` in `via_gateway` MUST rewrite to `-interface utun88`
        //    rather than passing bare `utun88` as a gateway hostname!
        let misrecorded = RouteSnapshot {
            dest_cidr: "::/1".to_string(),
            is_ipv6: true,
            via_interface: None,
            via_gateway: Some("utun88".to_string()),
        };
        assert_eq!(
            build_macos_route_delete_args(&misrecorded, |iface| iface == "utun88"),
            Some(vec![
                "-n".to_string(),
                "delete".to_string(),
                "-inet6".to_string(),
                "-net".to_string(),
                "::/1".to_string(),
                "-interface".to_string(),
                "utun88".to_string(),
            ])
        );

        // 4. Real IPv4 and scoped IPv6 gateway literals pass gateway without `-interface`
        let v4_gw_route = RouteSnapshot {
            dest_cidr: "203.0.113.9/32".to_string(),
            is_ipv6: false,
            via_interface: None,
            via_gateway: Some("192.168.1.1".to_string()),
        };
        assert_eq!(
            build_macos_route_delete_args(&v4_gw_route, |_| false),
            Some(vec![
                "-n".to_string(),
                "delete".to_string(),
                "-inet".to_string(),
                "-net".to_string(),
                "203.0.113.9/32".to_string(),
                "192.168.1.1".to_string(),
            ])
        );

        let v6_gw_route = RouteSnapshot {
            dest_cidr: "2001:db8::9/128".to_string(),
            is_ipv6: true,
            via_interface: None,
            via_gateway: Some("fe80::1%en0".to_string()),
        };
        assert_eq!(
            build_macos_route_delete_args(&v6_gw_route, |iface| iface == "en0"),
            Some(vec![
                "-n".to_string(),
                "delete".to_string(),
                "-inet6".to_string(),
                "-net".to_string(),
                "2001:db8::9/128".to_string(),
                "fe80::1%en0".to_string(),
            ])
        );
    }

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
