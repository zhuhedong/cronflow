#[cfg(any(unix, test))]
use std::collections::HashMap;
#[cfg(unix)]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;

use serde::{Deserialize, Serialize};

/// Snapshot of the host's active network environment (Wi-Fi SSID, link medium, and LAN IPs).
/// Used by On-Demand rule evaluation and Dashboard / Audit telemetry widgets without root.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEnvironment {
    pub ssid: Option<String>,
    pub is_wifi: bool,
    pub is_ethernet: bool,
    pub primary_interface: Option<String>,
    pub intranet_ipv4: Option<String>,
    pub intranet_ipv6: Option<String>,
}

impl NetworkEnvironment {
    /// Returns the primary non-loopback intranet addresses (`[ipv4, ipv6]` when available).
    pub fn intranet_ips(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(2);
        if let Some(v4) = &self.intranet_ipv4 {
            out.push(v4.clone());
        }
        if let Some(v6) = &self.intranet_ipv6 {
            out.push(v6.clone());
        }
        out
    }

    /// Whether any active physical network link or intranet IP is present.
    pub fn is_connected(&self) -> bool {
        self.is_wifi
            || self.is_ethernet
            || self.intranet_ipv4.is_some()
            || self.intranet_ipv6.is_some()
    }
}

/// Active IPv4 and IPv6 addresses bound to a non-loopback, non-tunnel interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceAddressSnapshot {
    pub name: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HardwarePortMedium {
    Wifi,
    Ethernet,
    Other,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct IpconfigSummary {
    interface_type: Option<String>,
    link_active: Option<bool>,
    ssid: Option<String>,
}

/// Enumerates active non-loopback, non-tunnel network interfaces and their IPv4/IPv6 addresses:
/// - **Unix (macOS / Linux)**: `libc::getifaddrs` with RAII `libc::freeifaddrs` cleanup
/// - **Windows**: Win32 `GetAdaptersAddresses` (`iphlpapi.dll`)
pub fn enumerate_active_interfaces() -> Vec<InterfaceAddressSnapshot> {
    #[cfg(unix)]
    {
        struct IfAddrsGuard(*mut libc::ifaddrs);
        impl Drop for IfAddrsGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        libc::freeifaddrs(self.0);
                    }
                }
            }
        }

        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
            return Vec::new();
        }
        let _guard = IfAddrsGuard(head);

        let mut order: Vec<String> = Vec::new();
        let mut by_name: HashMap<String, (Vec<Ipv4Addr>, Vec<Ipv6Addr>)> = HashMap::new();

        let mut cur = head;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            cur = ifa.ifa_next;

            if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
                continue;
            }

            let flags = ifa.ifa_flags as i32;
            if (flags & libc::IFF_UP) == 0 || (flags & libc::IFF_LOOPBACK) != 0 {
                continue;
            }

            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned();
            if is_virtual_or_ignored_interface(&name) {
                continue;
            }

            // Read ONLY `sa_family` (and `sa_len` on BSD/Darwin) before reading full `sockaddr_in*`,
            // avoiding over-reading short link-layer `AF_LINK` / `AF_PACKET` sockaddrs.
            let family =
                unsafe { std::ptr::addr_of!((*ifa.ifa_addr).sa_family).read_unaligned() } as i32;
            #[cfg(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            let sa_len =
                unsafe { std::ptr::addr_of!((*ifa.ifa_addr).sa_len).read_unaligned() } as usize;
            #[cfg(not(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            )))]
            let sa_len = usize::MAX;

            if family == libc::AF_INET && sa_len >= std::mem::size_of::<libc::sockaddr_in>() {
                let sin =
                    unsafe { std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if ip.is_loopback() || ip.is_unspecified() {
                    continue;
                }
                if !by_name.contains_key(&name) {
                    order.push(name.clone());
                }
                let entry = by_name.entry(name).or_default();
                if !entry.0.contains(&ip) {
                    entry.0.push(ip);
                }
            } else if family == libc::AF_INET6
                && sa_len >= std::mem::size_of::<libc::sockaddr_in6>()
            {
                let sin6 =
                    unsafe { std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                if ip.is_loopback() || ip.is_unspecified() {
                    continue;
                }
                if !by_name.contains_key(&name) {
                    order.push(name.clone());
                }
                let entry = by_name.entry(name).or_default();
                if !entry.1.contains(&ip) {
                    entry.1.push(ip);
                }
            }
        }

        order
            .into_iter()
            .filter_map(|name| {
                let (mut v4s, mut v6s) = by_name.remove(&name)?;
                // Prefer routable/RFC1918 IPv4 ahead of 169.254.0.0/16 link-local
                v4s.sort_by_key(|ip| ip.is_link_local());
                // Prefer global/ULA IPv6 ahead of fe80::/10 link-local
                v6s.sort_by_key(|ip| is_ipv6_link_local(*ip));
                Some(InterfaceAddressSnapshot {
                    name,
                    ipv4: v4s.into_iter().map(|ip| ip.to_string()).collect(),
                    ipv6: v6s
                        .into_iter()
                        .filter(|ip| !is_ipv6_link_local(*ip))
                        .map(|ip| ip.to_string())
                        .collect(),
                })
            })
            .filter(|snap| !snap.ipv4.is_empty() || !snap.ipv6.is_empty())
            .collect()
    }

    #[cfg(target_os = "windows")]
    {
        crate::windows::win_net::enumerate_windows_active_interfaces()
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        Vec::new()
    }
}

/// Returns all active non-loopback, non-`utun` IPv4 and global/ULA IPv6 addresses on the host.
pub fn list_intranet_ips() -> Vec<String> {
    let mut ips = Vec::new();
    for iface in enumerate_active_interfaces() {
        for v4 in iface.ipv4 {
            if !v4.starts_with("169.254.") && !ips.contains(&v4) {
                ips.push(v4);
            }
        }
        for v6 in iface.ipv6 {
            if !ips.contains(&v6) {
                ips.push(v6);
            }
        }
    }
    ips
}

/// Quickly detects the current Wi-Fi SSID without root privileges across platforms:
/// - **macOS**: `/usr/sbin/ipconfig getsummary <if>` -> `/usr/sbin/networksetup -getairportnetwork <if>`
/// - **Linux**: `iwgetid -r` -> `nmcli -t -f ACTIVE,SSID dev wifi` -> `iw dev`
/// - **Windows**: Dynamic `wlanapi.dll` `WlanQueryInterface` -> `netsh wlan show interfaces`
pub fn detect_wifi_ssid() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let ports = query_hardware_ports();
        let mut wifi_candidates: Vec<String> = ports
            .iter()
            .filter(|(_, m)| **m == HardwarePortMedium::Wifi)
            .map(|(dev, _)| dev.clone())
            .collect();
        for fallback in ["en0", "en1"] {
            if !wifi_candidates.iter().any(|d| d == fallback)
                && ports.get(fallback) != Some(&HardwarePortMedium::Ethernet)
            {
                wifi_candidates.push(fallback.to_string());
            }
        }

        for iface in &wifi_candidates {
            if let Some(summary) = query_ipconfig_summary(iface)
                && let Some(ssid) = summary.ssid
            {
                return Some(ssid);
            }
            if let Some(ssid) = query_networksetup_ssid(iface) {
                return Some(ssid);
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    {
        query_linux_wifi_ssid()
    }

    #[cfg(target_os = "windows")]
    {
        crate::windows::win_net::detect_windows_wifi_ssid()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

/// Detects the current host network environment (`ssid`, `is_wifi`, `is_ethernet`,
/// `primary_interface`, `intranet_ipv4`, `intranet_ipv6`) without root privileges.
pub fn detect_network_environment() -> NetworkEnvironment {
    let interfaces = enumerate_active_interfaces();

    #[cfg(target_os = "macos")]
    {
        let ports = query_hardware_ports();
        let default_route_if = query_default_physical_interface();

        // Pick primary physical interface: non-utun default route first, else first interface with non-link-local IPv4, else first active interface.
        let primary_interface = default_route_if
            .filter(|name| !is_virtual_or_ignored_interface(name))
            .or_else(|| {
                interfaces
                    .iter()
                    .find(|i| i.ipv4.iter().any(|ip| !ip.starts_with("169.254.")))
                    .map(|i| i.name.clone())
            })
            .or_else(|| interfaces.first().map(|i| i.name.clone()));

        let (intranet_ipv4, intranet_ipv6) =
            select_primary_intranet_ips(&interfaces, primary_interface.as_deref());

        let mut is_wifi = false;
        let mut is_ethernet = false;
        let mut ssid: Option<String> = None;

        // Build candidate list of interfaces to inspect via ipconfig / hardware ports.
        let mut check_ifaces: Vec<String> = Vec::new();
        if let Some(p) = &primary_interface {
            check_ifaces.push(p.clone());
        }
        for iface in &interfaces {
            if !check_ifaces.contains(&iface.name) {
                check_ifaces.push(iface.name.clone());
            }
        }
        for (dev, medium) in &ports {
            if *medium == HardwarePortMedium::Wifi && !check_ifaces.contains(dev) {
                check_ifaces.push(dev.clone());
            }
        }
        if check_ifaces.is_empty() {
            check_ifaces.push("en0".to_string());
        }

        for iface in &check_ifaces {
            let has_active_ip = interfaces.iter().any(|i| {
                i.name == *iface
                    && (i.ipv4.iter().any(|ip| !ip.starts_with("169.254.")) || !i.ipv6.is_empty())
            });
            let port_medium = ports.get(iface).copied();
            let summary = query_ipconfig_summary(iface);

            let link_active = summary
                .as_ref()
                .and_then(|s| s.link_active)
                .unwrap_or(has_active_ip);

            let summary_is_wifi = summary
                .as_ref()
                .and_then(|s| s.interface_type.as_deref())
                .is_some_and(|t| {
                    t.eq_ignore_ascii_case("WiFi") || t.eq_ignore_ascii_case("IEEE80211")
                });
            let summary_is_eth = summary
                .as_ref()
                .and_then(|s| s.interface_type.as_deref())
                .is_some_and(|t| t.eq_ignore_ascii_case("Ethernet"));

            if ssid.is_none() {
                if let Some(found) = summary.as_ref().and_then(|s| s.ssid.clone()) {
                    ssid = Some(found);
                } else if (summary_is_wifi || port_medium == Some(HardwarePortMedium::Wifi))
                    && (link_active || has_active_ip)
                {
                    ssid = query_networksetup_ssid(iface);
                }
            }

            if link_active || has_active_ip {
                if (summary_is_wifi && port_medium != Some(HardwarePortMedium::Ethernet))
                    || port_medium == Some(HardwarePortMedium::Wifi)
                {
                    is_wifi = true;
                } else if port_medium == Some(HardwarePortMedium::Ethernet) || summary_is_eth {
                    is_ethernet = true;
                }
            }
        }

        if ssid.is_some() {
            is_wifi = true;
        }

        NetworkEnvironment {
            ssid,
            is_wifi,
            is_ethernet,
            primary_interface,
            intranet_ipv4,
            intranet_ipv6,
        }
    }

    #[cfg(target_os = "linux")]
    {
        let (default_if, _) = crate::linux::detect_linux_primary_route();
        let primary_interface = default_if
            .filter(|name| !is_virtual_or_ignored_interface(name))
            .or_else(|| {
                interfaces
                    .iter()
                    .find(|i| i.ipv4.iter().any(|ip| !ip.starts_with("169.254.")))
                    .map(|i| i.name.clone())
            })
            .or_else(|| interfaces.first().map(|i| i.name.clone()));

        let (intranet_ipv4, intranet_ipv6) =
            select_primary_intranet_ips(&interfaces, primary_interface.as_deref());

        let mut is_wifi = false;
        let mut is_ethernet = false;
        let mut check_ifaces: Vec<String> = Vec::new();
        if let Some(p) = &primary_interface {
            check_ifaces.push(p.clone());
        }
        for snap in &interfaces {
            if !check_ifaces.contains(&snap.name) {
                check_ifaces.push(snap.name.clone());
            }
        }

        for iface in &check_ifaces {
            if is_linux_wifi_interface(iface) {
                is_wifi = true;
            } else if is_linux_ethernet_interface(iface) {
                is_ethernet = true;
            }
        }

        let ssid = if is_wifi || check_ifaces.is_empty() {
            query_linux_wifi_ssid()
        } else {
            None
        };
        if ssid.is_some() {
            is_wifi = true;
        }

        NetworkEnvironment {
            ssid,
            is_wifi,
            is_ethernet,
            primary_interface,
            intranet_ipv4,
            intranet_ipv6,
        }
    }

    #[cfg(target_os = "windows")]
    {
        crate::windows::win_net::detect_windows_network_environment(&interfaces)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let primary_interface = interfaces.first().map(|i| i.name.clone());
        let (intranet_ipv4, intranet_ipv6) =
            select_primary_intranet_ips(&interfaces, primary_interface.as_deref());
        NetworkEnvironment {
            ssid: None,
            is_wifi: false,
            is_ethernet: false,
            primary_interface,
            intranet_ipv4,
            intranet_ipv6,
        }
    }
}

pub(crate) fn select_primary_intranet_ips(
    interfaces: &[InterfaceAddressSnapshot],
    primary_interface: Option<&str>,
) -> (Option<String>, Option<String>) {
    let primary_snap = primary_interface.and_then(|p| interfaces.iter().find(|i| i.name == p));
    let intranet_ipv4 = primary_snap
        .and_then(|s| {
            s.ipv4
                .iter()
                .find(|ip| !ip.starts_with("169.254."))
                .or_else(|| s.ipv4.first())
                .cloned()
        })
        .or_else(|| {
            interfaces
                .iter()
                .flat_map(|s| s.ipv4.iter())
                .find(|ip| !ip.starts_with("169.254."))
                .cloned()
        });

    let intranet_ipv6 = primary_snap
        .and_then(|s| s.ipv6.first().cloned())
        .or_else(|| interfaces.iter().find_map(|s| s.ipv6.first().cloned()));
    (intranet_ipv4, intranet_ipv6)
}

#[cfg(unix)]
fn is_virtual_or_ignored_interface(name: &str) -> bool {
    crate::stack::is_virtual_or_tunnel_interface(name)
}

#[cfg(target_os = "macos")]
pub(crate) fn resolve_macos_primary_physical_interface(
    interfaces: &[InterfaceAddressSnapshot],
) -> Option<String> {
    if let Some(default_if) = query_default_physical_interface()
        && !is_virtual_or_ignored_interface(&default_if)
    {
        return Some(default_if);
    }

    // When `utun*` currently owns the global default route, probe physical interfaces via `-ifscope`.
    for snap in interfaces {
        if is_virtual_or_ignored_interface(&snap.name) {
            continue;
        }
        if let Ok(out) = Command::new("/sbin/route")
            .args(["-n", "get", "-ifscope", &snap.name, "default"])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(scoped_if) = parse_route_default_interface(&text)
                && !is_virtual_or_ignored_interface(&scoped_if)
            {
                return Some(scoped_if);
            }
        }
    }

    interfaces
        .iter()
        .find(|i| {
            !is_virtual_or_ignored_interface(&i.name)
                && i.ipv4.iter().any(|ip| !ip.starts_with("169.254."))
        })
        .or_else(|| {
            interfaces
                .iter()
                .find(|i| !is_virtual_or_ignored_interface(&i.name))
        })
        .map(|i| i.name.clone())
}

#[cfg(unix)]
fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

#[cfg(target_os = "linux")]
fn is_linux_wifi_interface(iface: &str) -> bool {
    let sys_net = std::path::Path::new("/sys/class/net").join(iface);
    if sys_net.join("wireless").exists() || sys_net.join("phy80211").exists() {
        return true;
    }
    if let Ok(uevent) = std::fs::read_to_string(sys_net.join("uevent"))
        && uevent.lines().any(|l| l.trim() == "DEVTYPE=wlan")
    {
        return true;
    }
    iface.starts_with("wl") || iface.starts_with("wifi")
}

#[cfg(target_os = "linux")]
fn is_linux_ethernet_interface(iface: &str) -> bool {
    if is_linux_wifi_interface(iface) || iface.starts_with("wwan") || iface.starts_with("rmnet") {
        return false;
    }
    let sys_net = std::path::Path::new("/sys/class/net").join(iface);
    if sys_net.join("bridge").exists() || sys_net.join("tun_flags").exists() {
        return false;
    }
    if let Ok(uevent) = std::fs::read_to_string(sys_net.join("uevent"))
        && uevent
            .lines()
            .any(|l| matches!(l.trim(), "DEVTYPE=wwan" | "DEVTYPE=bridge" | "DEVTYPE=vlan"))
    {
        return false;
    }
    if let Ok(kind) = std::fs::read_to_string(sys_net.join("type")) {
        // ARPHRD_ETHER == 1
        return kind.trim() == "1";
    }
    iface.starts_with("en") || iface.starts_with("eth")
}

#[cfg(target_os = "linux")]
fn query_linux_wifi_ssid() -> Option<String> {
    if let Ok(out) = Command::new("iwgetid").arg("-r").output()
        && out.status.success()
    {
        let ssid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !ssid.is_empty() {
            return Some(ssid);
        }
    }
    if let Ok(out) = Command::new("nmcli")
        .args(["-t", "-f", "ACTIVE,SSID", "dev", "wifi"])
        .output()
        && out.status.success()
        && let Some(ssid) = parse_nmcli_terse_wifi(&String::from_utf8_lossy(&out.stdout))
    {
        return Some(ssid);
    }
    if let Ok(out) = Command::new("iw").arg("dev").output()
        && out.status.success()
        && let Some(ssid) = parse_iw_dev_ssid(&String::from_utf8_lossy(&out.stdout))
    {
        return Some(ssid);
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_nmcli_terse_wifi(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("yes:")
            .or_else(|| trimmed.strip_prefix("是:"))
        else {
            continue;
        };
        let mut unescaped = String::with_capacity(rest.len());
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    unescaped.push(next);
                }
            } else {
                unescaped.push(c);
            }
        }
        let ssid = unescaped.trim();
        if !ssid.is_empty() && ssid != "--" {
            return Some(ssid.to_string());
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_iw_dev_ssid(text: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("ssid ") {
            let ssid = rest.trim();
            if !ssid.is_empty() {
                return Some(ssid.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn query_ipconfig_summary(iface: &str) -> Option<IpconfigSummary> {
    let out = Command::new("/usr/sbin/ipconfig")
        .args(["getsummary", iface])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Some(parse_ipconfig_summary(&text))
}

#[cfg(target_os = "macos")]
fn query_networksetup_ssid(iface: &str) -> Option<String> {
    let out = Command::new("/usr/sbin/networksetup")
        .args(["-getairportnetwork", iface])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_networksetup_airport(&text)
}

#[cfg(target_os = "macos")]
fn query_hardware_ports() -> HashMap<String, HardwarePortMedium> {
    use parking_lot::Mutex;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    type HwPortsCacheEntry = Option<(Instant, HashMap<String, HardwarePortMedium>)>;
    const HW_PORTS_TTL: Duration = Duration::from_secs(30);
    static HW_PORTS_CACHE: OnceLock<Mutex<HwPortsCacheEntry>> = OnceLock::new();

    let cache = HW_PORTS_CACHE.get_or_init(|| Mutex::new(None));
    {
        let guard = cache.lock();
        if let Some((ts, map)) = guard.as_ref()
            && ts.elapsed() < HW_PORTS_TTL
        {
            return map.clone();
        }
    }

    let fresh = match Command::new("/usr/sbin/networksetup")
        .arg("-listallhardwareports")
        .output()
    {
        Ok(out) if out.status.success() => {
            parse_hardware_ports(&String::from_utf8_lossy(&out.stdout))
        }
        _ => HashMap::new(),
    };
    *cache.lock() = Some((Instant::now(), fresh.clone()));
    fresh
}

#[cfg(target_os = "macos")]
fn query_default_physical_interface() -> Option<String> {
    let out = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_route_default_interface(&text)
}

#[cfg(any(target_os = "macos", test))]
fn parse_ipconfig_summary(text: &str) -> IpconfigSummary {
    let mut summary = IpconfigSummary::default();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("SSID : ") {
            let ssid = val.trim();
            if !ssid.is_empty() && !ssid.eq_ignore_ascii_case("<redacted>") {
                summary.ssid = Some(ssid.to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("InterfaceType : ") {
            let kind = val.trim();
            if !kind.is_empty() {
                summary.interface_type = Some(kind.to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("LinkStatusActive : ") {
            summary.link_active = match val.trim() {
                "TRUE" | "true" | "1" => Some(true),
                "FALSE" | "false" | "0" => Some(false),
                _ => None,
            };
        }
    }
    summary
}

#[cfg(any(target_os = "macos", test))]
fn parse_networksetup_airport(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        for prefix in ["Current Wi-Fi Network:", "Current AirPort Network:"] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let ssid = rest.trim();
                if !ssid.is_empty() && !ssid.eq_ignore_ascii_case("<redacted>") {
                    return Some(ssid.to_string());
                }
            }
        }
    }
    None
}

#[cfg(any(target_os = "macos", test))]
fn parse_hardware_ports(text: &str) -> HashMap<String, HardwarePortMedium> {
    let mut map = HashMap::new();
    let mut current_port: Option<String> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(port) = trimmed.strip_prefix("Hardware Port:") {
            current_port = Some(port.trim().to_string());
        } else if let Some(dev) = trimmed.strip_prefix("Device:") {
            let dev = dev.trim();
            if !dev.is_empty()
                && let Some(port_name) = current_port.take()
            {
                let lower = port_name.to_ascii_lowercase();
                let medium = if lower.contains("wi-fi")
                    || lower.contains("wifi")
                    || lower.contains("airport")
                {
                    HardwarePortMedium::Wifi
                } else if lower.contains("ethernet")
                    || lower.contains("lan")
                    || lower.contains("thunderbolt")
                {
                    HardwarePortMedium::Ethernet
                } else {
                    HardwarePortMedium::Other
                };
                map.insert(dev.to_string(), medium);
            }
        }
    }
    map
}

#[cfg(any(target_os = "macos", test))]
fn parse_route_default_interface(text: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("interface:") {
            let iface = rest.trim();
            if !iface.is_empty() {
                return Some(iface.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipconfig_summary_wifi_and_bssid_disambiguation() {
        let sample = r#"<dictionary> {
  BSSID : aa:bb:cc:dd:ee:ff
  InterfaceType : WiFi
  LinkStatusActive : TRUE
  NetworkID : 12345
  SSID : Studio-5GHz
}
"#;
        let parsed = parse_ipconfig_summary(sample);
        assert_eq!(parsed.ssid.as_deref(), Some("Studio-5GHz"));
        assert_eq!(parsed.interface_type.as_deref(), Some("WiFi"));
        assert_eq!(parsed.link_active, Some(true));
    }

    #[test]
    fn test_parse_ipconfig_summary_redacted_ssid() {
        let sample = r#"<dictionary> {
  BSSID : <redacted>
  InterfaceType : WiFi
  LinkStatusActive : TRUE
  SSID : <redacted>
}
"#;
        let parsed = parse_ipconfig_summary(sample);
        assert_eq!(parsed.ssid, None);
        assert_eq!(parsed.interface_type.as_deref(), Some("WiFi"));
        assert_eq!(parsed.link_active, Some(true));
    }

    #[test]
    fn test_parse_networksetup_airport() {
        assert_eq!(
            parse_networksetup_airport("Current Wi-Fi Network: CoffeeShop Guest\n").as_deref(),
            Some("CoffeeShop Guest")
        );
        assert_eq!(
            parse_networksetup_airport("You are not associated with an AirPort network.\n"),
            None
        );
        assert_eq!(
            parse_networksetup_airport("en0 is not a Wi-Fi interface.\n"),
            None
        );
    }

    #[test]
    fn test_parse_hardware_ports_and_route() {
        let ports_txt = r#"
Hardware Port: Ethernet
Device: en0
Ethernet Address: 04:7c:16:7f:10:ec

Hardware Port: Wi-Fi
Device: en1
Ethernet Address: f0:18:98:11:22:33
"#;
        let ports = parse_hardware_ports(ports_txt);
        assert_eq!(ports.get("en0"), Some(&HardwarePortMedium::Ethernet));
        assert_eq!(ports.get("en1"), Some(&HardwarePortMedium::Wifi));

        let route_txt = "   route to: default\n  interface: en0\n";
        assert_eq!(
            parse_route_default_interface(route_txt).as_deref(),
            Some("en0")
        );
    }

    #[test]
    fn test_parse_linux_nmcli_and_iw_ssid() {
        let nmcli_out = "no:NeighborWiFi\nyes:Office\\:5GHz\\\\Guest\nno:--\n";
        assert_eq!(
            parse_nmcli_terse_wifi(nmcli_out).as_deref(),
            Some("Office:5GHz\\Guest")
        );
        let iw_out = "phy#0\n\tInterface wlan0\n\t\ttype managed\n\t\tssid Homelab-6E\n";
        assert_eq!(parse_iw_dev_ssid(iw_out).as_deref(), Some("Homelab-6E"));
    }

    #[test]
    fn test_live_detect_network_environment_no_leak_or_panic() {
        let ifaces = enumerate_active_interfaces();
        for iface in &ifaces {
            assert!(!iface.name.starts_with("lo"));
            assert!(!iface.name.starts_with("utun"));
            assert!(!iface.name.starts_with("cftun"));
        }
        let env = detect_network_environment();
        if let Some(ip4) = &env.intranet_ipv4 {
            assert!(!ip4.starts_with("127."));
        }
        let ips = env.intranet_ips();
        assert!(ips.len() <= 2);
    }
}
