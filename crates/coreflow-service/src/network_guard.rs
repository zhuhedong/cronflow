use std::fs;
use std::io::Write;
#[cfg(target_os = "macos")]
use std::net::IpAddr;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::process::Command;

use chrono::{DateTime, Utc};
#[cfg(target_os = "macos")]
use coreflow_divert::macos::{
    MacSystemProxyBackend, enumerate_active_interfaces, system_proxy::sanitize_bypass_domains,
};
use coreflow_ir::NetworkGuardStatus;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub created_at: DateTime<Utc>,
    pub primary_interface: Option<String>,
    pub primary_gateway: Option<String>,
    pub active_utun: Option<String>,
    pub services: Vec<ServiceDnsSnapshot>,
    #[serde(default)]
    pub installed_routes: Vec<RouteSnapshot>,
}

/// Fail-Safe Network Guard ensuring macOS host networking is NEVER left broken after crashes,
/// forced kills, sleep/wake cycles, or Wi-Fi/Ethernet transitions.
pub struct NetworkGuard {
    snapshot_path: PathBuf,
    last_reconciled: Mutex<Option<DateTime<Utc>>>,
    active_utun: Mutex<Option<String>>,
    system_proxy_active: Mutex<bool>,
}

impl NetworkGuard {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            snapshot_path: state_dir.join("network_snapshot.json"),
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

    /// Updates the persisted snapshot with the active utun name and installed static routes
    /// so hard-crash (`kill -9`) recovery can tear down dangling routes as well.
    pub fn update_snapshot_routes(
        &self,
        active_utun: Option<String>,
        installed_routes: Vec<RouteSnapshot>,
    ) -> anyhow::Result<()> {
        if !self.snapshot_path.exists() {
            return Ok(());
        }
        let raw = fs::read_to_string(&self.snapshot_path)?;
        let mut snapshot: NetworkSnapshot = serde_json::from_str(&raw)?;
        snapshot.active_utun = active_utun;
        snapshot.installed_routes = installed_routes;
        write_snapshot_atomically(&self.snapshot_path, &snapshot)
    }

    /// Queries macOS primary physical interface and default gateway (e.g. `en0`, `192.168.1.1`).
    /// Even when `utun` (`sing-box` / `Mihomo` / `coreflow-divert`) owns the global default route,
    /// falls back to `-ifscope <phys_iface>` across active physical NICs so interface changes and
    /// sleep/wake reconciliations ALWAYS resolve the true underlying physical interface & gateway!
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
                    && gw.is_some() {
                        return (Some(scoped_iface), gw);
                    }
            }

            // Fallback to first active non-link-local physical interface if present
            if let Some(first) = active_phys.first() {
                return (Some(first.name.clone()), None);
            }

            (None, None)
        }

        #[cfg(not(target_os = "macos"))]
        {
            (None, None)
        }
    }

    /// Captures current macOS network state atomically (`write tmp -> sync -> rename`)
    /// before enabling `utun` or system proxy modifications.
    pub fn capture_snapshot(&self, active_utun: Option<String>) -> anyhow::Result<NetworkSnapshot> {
        if let Some(parent) = self.snapshot_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let (primary_interface, primary_gateway) = Self::detect_primary_route();
        #[cfg(target_os = "macos")]
        let services = {
            let service_names = MacSystemProxyBackend::list_active_network_services();
            let mut out = Vec::with_capacity(service_names.len());
            for svc in service_names {
                let web_proxy = read_proxy_endpoint(&svc, "-getwebproxy");
                let secure_web_proxy = read_proxy_endpoint(&svc, "-getsecurewebproxy");
                let socks_proxy = read_proxy_endpoint(&svc, "-getsocksfirewallproxy");
                out.push(ServiceDnsSnapshot {
                    dns_servers: read_dns_servers(&svc),
                    had_web_proxy: web_proxy.enabled,
                    had_secure_web_proxy: secure_web_proxy.enabled,
                    had_socks_proxy: socks_proxy.enabled,
                    web_proxy,
                    secure_web_proxy,
                    socks_proxy,
                    bypass_domains: read_bypass_domains(&svc),
                    service_name: svc,
                });
            }
            out
        };
        #[cfg(not(target_os = "macos"))]
        let services = Vec::new();

        let snapshot = NetworkSnapshot {
            created_at: Utc::now(),
            primary_interface,
            primary_gateway,
            active_utun,
            services,
            installed_routes: Vec::new(),
        };

        write_snapshot_atomically(&self.snapshot_path, &snapshot)?;
        Ok(snapshot)
    }

    /// Restores host DNS, full pre-existing system proxy settings (server/port/bypass/state),
    /// deletes any recorded static routes, and removes the dirty snapshot file.
    /// Safe and idempotent to call on startup crash recovery, graceful stop, or `--recover-network`.
    pub fn recover_from_snapshot(&self) -> anyhow::Result<bool> {
        if !self.snapshot_path.exists() {
            // Even without snapshot, ensure host proxy settings are cleaned safely when explicitly requested.
            #[cfg(target_os = "macos")]
            for svc in MacSystemProxyBackend::list_active_network_services() {
                MacSystemProxyBackend::clear_for_service(&svc);
            }
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                let _ = Command::new("reg")
                    .args(coreflow_divert::windows::WinSystemProxyBackend::build_disable_reg_command())
                    .creation_flags(0x0800_0000)
                    .status();
            }
            self.set_active_flags(None, false);
            return Ok(false);
        }

        let raw = fs::read_to_string(&self.snapshot_path)?;
        let snapshot: NetworkSnapshot = serde_json::from_str(&raw)?;
        tracing::info!(
            "Fail-Safe NetworkGuard recovering {} macOS network service(s) and {} route(s) from snapshot created at {}",
            snapshot.services.len(),
            snapshot.installed_routes.len(),
            snapshot.created_at
        );

        // 1. Delete any recorded static routes (reverse order) + fallback utun default splits
        #[cfg(target_os = "macos")]
        {
            for r in snapshot.installed_routes.iter().rev() {
                let family = if r.is_ipv6 { "-inet6" } else { "-inet" };
                if let Some(iface) = &r.via_interface {
                    let _ = Command::new("/sbin/route")
                        .args(["-n", "delete", family, "-net", &r.dest_cidr, "-interface", iface])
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

        // 2. Restore each network service's pre-existing proxy endpoints, bypass list, and DNS
        #[cfg(target_os = "macos")]
        for svc in &snapshot.services {
            restore_proxy_endpoint(
                &svc.service_name,
                "-setwebproxy",
                "-setwebproxystate",
                &svc.web_proxy,
                svc.had_web_proxy,
            );
            restore_proxy_endpoint(
                &svc.service_name,
                "-setsecurewebproxy",
                "-setsecurewebproxystate",
                &svc.secure_web_proxy,
                svc.had_secure_web_proxy,
            );
            restore_proxy_endpoint(
                &svc.service_name,
                "-setsocksfirewallproxy",
                "-setsocksfirewallproxystate",
                &svc.socks_proxy,
                svc.had_socks_proxy,
            );
            restore_bypass_domains(&svc.service_name, &svc.bypass_domains);
            restore_dns_servers(&svc.service_name, &svc.dns_servers);
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            let _ = Command::new("reg")
                .args(coreflow_divert::windows::WinSystemProxyBackend::build_disable_reg_command())
                .creation_flags(0x0800_0000)
                .status();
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
    let parent = dest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("快照路径缺少父目录"))?;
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
    // Only keep lines that parse as valid IPv4/IPv6 addresses (guards against localized error messages)
    text.lines()
        .map(str::trim)
        .filter(|l| l.parse::<IpAddr>().is_ok())
        .map(ToOwned::to_owned)
        .collect()
}

#[cfg(target_os = "macos")]
fn restore_dns_servers(service: &str, servers: &[String]) {
    let valid: Vec<&str> = servers
        .iter()
        .map(|s| s.trim())
        .filter(|s| s.parse::<IpAddr>().is_ok())
        .collect();
    if valid.is_empty() {
        let _ = run_networksetup(&["-setdnsservers", service, "Empty"]);
    } else {
        let mut args: Vec<&str> = vec!["-setdnsservers", service];
        args.extend(valid);
        let _ = run_networksetup(&args);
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
    set_flag: &str,
    state_flag: &str,
    snap: &ProxyEndpointSnapshot,
    legacy_had_proxy: bool,
) {
    if snap.enabled && !snap.server.is_empty() && snap.port > 0 {
        let port_str = snap.port.to_string();
        let _ = run_networksetup(&[set_flag, service, &snap.server, &port_str]);
        let _ = run_networksetup(&[state_flag, service, "on"]);
    } else if !legacy_had_proxy && !snap.enabled {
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
    fn test_parse_networksetup_proxy_output() {
        let sample = "Enabled: Yes\nServer: 10.0.0.2\nPort: 8080\nAuthenticated Proxy Enabled: 0\n";
        let snap = parse_networksetup_proxy_output(sample);
        assert!(snap.enabled);
        assert_eq!(snap.server, "10.0.0.2");
        assert_eq!(snap.port, 8080);

        let disabled = "Enabled: No\nServer: \nPort: 0\n";
        let snap2 = parse_networksetup_proxy_output(disabled);
        assert!(!snap2.enabled);
        assert_eq!(snap2.port, 0);
    }
}
