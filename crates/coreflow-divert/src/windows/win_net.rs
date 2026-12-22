//! Native Win32 (`iphlpapi`, `ws2_32`, `wininet`, `kernel32`, dynamic `wlanapi`) helpers for
//! zero-subprocess socket-to-PID attribution, PID start-time verification, parent-PID lookup,
//! physical NIC socket binding (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`), dual-stack gateway &
//! interface discovery, Wi-Fi SSID detection, and WinINet proxy change broadcasts.

use std::collections::HashMap;
use std::net::Ipv4Addr;
#[cfg(target_os = "windows")]
use std::net::Ipv6Addr;

use coreflow_ir::{InstalledAppInfo, RunningProcessInfo};

#[cfg(target_os = "windows")]
use crate::macos::{InterfaceAddressSnapshot, NetworkEnvironment};

#[cfg(target_os = "windows")]
use std::ffi::c_void;

#[cfg(target_os = "windows")]
const NO_ERROR: u32 = 0;
#[cfg(target_os = "windows")]
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
#[cfg(target_os = "windows")]
const AF_UNSPEC: u16 = 0;
#[cfg(target_os = "windows")]
const AF_INET: u32 = 2;
#[cfg(target_os = "windows")]
const AF_INET6: u32 = 23;
#[cfg(target_os = "windows")]
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
#[cfg(target_os = "windows")]
const UDP_TABLE_OWNER_PID: u32 = 1;
#[cfg(target_os = "windows")]
const NDIS_IF_MAX_STRING_SIZE: usize = 256;
#[cfg(target_os = "windows")]
const IF_TYPE_ETHERNET_CSMACD: u16 = 6;
#[cfg(target_os = "windows")]
const IF_TYPE_SOFTWARE_LOOPBACK: u16 = 24;
#[cfg(target_os = "windows")]
const IF_TYPE_PROP_VIRTUAL: u16 = 53;
#[cfg(target_os = "windows")]
const IF_TYPE_IEEE80211: u16 = 71;
#[cfg(target_os = "windows")]
const IF_TYPE_TUNNEL: u16 = 131;

#[cfg(target_os = "windows")]
#[repr(C)]
struct MibIpForwardRow {
    dw_forward_dest: u32,
    dw_forward_mask: u32,
    dw_forward_policy: u32,
    dw_forward_next_hop: u32,
    dw_forward_if_index: u32,
    dw_forward_type: u32,
    dw_forward_proto: u32,
    dw_forward_age: u32,
    dw_forward_next_hop_as: u32,
    dw_forward_metric1: u32,
    dw_forward_metric2: u32,
    dw_forward_metric3: u32,
    dw_forward_metric4: u32,
    dw_forward_metric5: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct MibTcpRowOwnerPid {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct MibTcp6RowOwnerPid {
    uc_local_addr: [u8; 16],
    dw_local_scope_id: u32,
    dw_local_port: u32,
    uc_remote_addr: [u8; 16],
    dw_remote_scope_id: u32,
    dw_remote_port: u32,
    dw_state: u32,
    dw_owning_pid: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct MibUdpRowOwnerPid {
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_owning_pid: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct MibUdp6RowOwnerPid {
    uc_local_addr: [u8; 16],
    dw_local_scope_id: u32,
    dw_local_port: u32,
    dw_owning_pid: u32,
}

/// Win32 `SOCKADDR_INET` union (28 bytes, 4-byte aligned: `SOCKADDR_IN` or `SOCKADDR_IN6_LH`).
#[cfg(target_os = "windows")]
#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrInetRaw {
    si_family: u16,
    port: u16,
    rest: [u32; 6],
}

/// Win32 `MIB_UNICASTIPADDRESS_ROW` (`netioapi.h`, 80 bytes on 64-bit Windows).
#[cfg(target_os = "windows")]
#[repr(C)]
#[derive(Clone, Copy)]
struct MibUnicastIpAddressRow {
    address: SockaddrInetRaw,
    interface_luid: u64,
    interface_index: u32,
    prefix_origin: i32,
    suffix_origin: i32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    on_link_prefix_length: u8,
    skip_as_source: u8,
    _pad: [u8; 2],
    dad_state: i32,
    scope_id: u32,
    creation_time_stamp: i64,
}

#[cfg(target_os = "windows")]
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct FileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct WlanInterfaceInfo {
    interface_guid: [u8; 16],
    str_interface_description: [u16; 256],
    is_state: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct WlanInterfaceInfoListHeader {
    dw_number_of_items: u32,
    dw_index: u32,
}

#[cfg(target_os = "windows")]
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn ConvertInterfaceAliasToLuid(interface_alias: *const u16, interface_luid: *mut u64) -> u32;
    fn ConvertInterfaceNameToLuidW(interface_name: *const u16, interface_luid: *mut u64) -> u32;
    fn ConvertInterfaceLuidToIndex(interface_luid: *const u64, interface_index: *mut u32) -> u32;
    fn ConvertInterfaceIndexToLuid(interface_index: u32, interface_luid: *mut u64) -> u32;
    fn ConvertInterfaceLuidToAlias(
        interface_luid: *const u64,
        interface_alias: *mut u16,
        length: usize,
    ) -> u32;
    fn GetIpForwardTable(table: *mut u8, size: *mut u32, order: i32) -> u32;
    fn GetUnicastIpAddressTable(family: u16, table: *mut *mut u8) -> u32;
    fn FreeMibTable(memory: *mut c_void);
    fn GetExtendedTcpTable(
        tcp_table: *mut u8,
        size: *mut u32,
        order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
    fn GetExtendedUdpTable(
        udp_table: *mut u8,
        size: *mut u32,
        order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

#[cfg(target_os = "windows")]
#[link(name = "ws2_32")]
unsafe extern "system" {
    fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
}

#[cfg(target_os = "windows")]
#[link(name = "wininet")]
unsafe extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut c_void,
        dw_option: u32,
        lp_buffer: *mut c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn GetProcessTimes(
        process: *mut c_void,
        creation_time: *mut FileTime,
        exit_time: *mut FileTime,
        kernel_time: *mut FileTime,
        user_time: *mut FileTime,
    ) -> i32;
    fn QueryFullProcessImageNameW(
        process: *mut c_void,
        flags: u32,
        name: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
    fn Process32FirstW(snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

/// Resolves a Windows interface alias (e.g. `"Ethernet"`, `"Wi-Fi"`), NDIS name, or numeric index
/// to its Win32 `NET_IFINDEX`.
pub fn interface_index(iface: &str) -> Option<u32> {
    let trimmed = iface.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(idx) = trimmed.parse::<u32>()
        && idx > 0
    {
        return Some(idx);
    }

    #[cfg(target_os = "windows")]
    {
        let wide: Vec<u16> = trimmed.encode_utf16().chain(std::iter::once(0)).collect();
        let mut luid: u64 = 0;
        let ok = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) == NO_ERROR }
            || unsafe { ConvertInterfaceNameToLuidW(wide.as_ptr(), &mut luid) == NO_ERROR };
        if !ok {
            return None;
        }
        let mut idx: u32 = 0;
        if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut idx) } == NO_ERROR && idx > 0 {
            Some(idx)
        } else {
            None
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Binds a socket to a physical Windows NIC via `IP_UNICAST_IF` / `IPV6_UNICAST_IF` to prevent
/// direct bypass flows from looping back into Wintun.
pub fn bind_socket_unicast_if(
    sock: &socket2::Socket,
    if_index: u32,
    is_v4: bool,
) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        const IPPROTO_IP: i32 = 0;
        const IPPROTO_IPV6: i32 = 41;
        const IP_UNICAST_IF: i32 = 31;
        const IPV6_UNICAST_IF: i32 = 31;

        // Per MSDN, IPv4 `IP_UNICAST_IF` requires network byte-order (`htonl`), whereas
        // IPv6 `IPV6_UNICAST_IF` takes host byte-order `IF_INDEX`.
        let (level, opt, val) = if is_v4 {
            (IPPROTO_IP, IP_UNICAST_IF, if_index.to_be())
        } else {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, if_index)
        };
        let rc = unsafe {
            setsockopt(
                sock.as_raw_socket() as usize,
                level,
                opt,
                (&val as *const u32).cast::<u8>(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (sock, if_index, is_v4);
        Ok(())
    }
}

/// Broadcasts `INTERNET_OPTION_SETTINGS_CHANGED` + `INTERNET_OPTION_REFRESH` so browsers and
/// WinINet consumers pick up registry proxy updates immediately without restarting.
pub fn notify_wininet_proxy_changed() {
    #[cfg(target_os = "windows")]
    unsafe {
        const INTERNET_OPTION_REFRESH: u32 = 37;
        const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
        let _ = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        let _ = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

#[cfg(target_os = "windows")]
fn interface_alias_from_luid(luid: u64) -> Option<String> {
    let mut buf = [0u16; NDIS_IF_MAX_STRING_SIZE + 1];
    if unsafe { ConvertInterfaceLuidToAlias(&luid, buf.as_mut_ptr(), buf.len()) } != NO_ERROR {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    if len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len]))
}

#[cfg(target_os = "windows")]
fn interface_alias_from_index(if_index: u32) -> Option<String> {
    let mut luid: u64 = 0;
    if unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid) } != NO_ERROR {
        return None;
    }
    interface_alias_from_luid(luid)
}

#[cfg(target_os = "windows")]
fn interface_if_type_by_alias(alias: &str) -> Option<u16> {
    let wide: Vec<u16> = alias.encode_utf16().chain(std::iter::once(0)).collect();
    let mut luid: u64 = 0;
    let ok = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) == NO_ERROR }
        || unsafe { ConvertInterfaceNameToLuidW(wide.as_ptr(), &mut luid) == NO_ERROR };
    if ok {
        Some(((luid >> 48) & 0xFFFF) as u16)
    } else {
        None
    }
}

pub(crate) fn is_virtual_tun_alias(alias: &str, gw: Ipv4Addr) -> bool {
    crate::stack::is_virtual_or_tunnel_interface(alias) || gw.octets()[0..2] == [198, 18]
}

/// Detects the active physical Windows network interface alias and IPv4 default gateway from the
/// kernel IPv4 forwarding table, ignoring any virtual TUN default routes (`198.18.0.0/15`, Wintun).
pub fn detect_windows_primary_route() -> (Option<String>, Option<String>) {
    #[cfg(target_os = "windows")]
    {
        let mut size: u32 = 0;
        let rc = unsafe { GetIpForwardTable(std::ptr::null_mut(), &mut size, 0) };
        if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return (None, None);
        }
        let mut buf = vec![0u8; size as usize + 256];
        let mut actual = buf.len() as u32;
        if unsafe { GetIpForwardTable(buf.as_mut_ptr(), &mut actual, 0) } != NO_ERROR || actual < 4
        {
            return (None, None);
        }
        let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let row_size = std::mem::size_of::<MibIpForwardRow>();
        let max_rows = (actual as usize).saturating_sub(4) / row_size;
        let rows_ptr = unsafe { buf.as_ptr().add(4).cast::<MibIpForwardRow>() };

        let mut best: Option<(u32, String, Option<String>)> = None;
        for i in 0..count.min(max_rows) {
            let row = unsafe { std::ptr::read_unaligned(rows_ptr.add(i)) };
            if row.dw_forward_dest != 0 || row.dw_forward_mask != 0 {
                continue;
            }
            let gw_bytes = row.dw_forward_next_hop.to_ne_bytes();
            let gw_ip = Ipv4Addr::new(gw_bytes[0], gw_bytes[1], gw_bytes[2], gw_bytes[3]);
            let Some(alias) = interface_alias_from_index(row.dw_forward_if_index) else {
                continue;
            };
            if is_virtual_tun_alias(&alias, gw_ip) {
                continue;
            }
            let gw_opt = (!gw_ip.is_unspecified()).then(|| gw_ip.to_string());
            let metric = row.dw_forward_metric1;
            if best.as_ref().is_none_or(|(best_m, _, _)| metric < *best_m) {
                best = Some((metric, alias, gw_opt));
            }
        }
        if let Some((_, alias, gw)) = best {
            return (Some(alias), gw);
        }
        (None, None)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = is_virtual_tun_alias("", Ipv4Addr::UNSPECIFIED);
        (None, None)
    }
}

/// Detects the active physical Windows IPv6 default gateway (`::/0`), skipping virtual Wintun/TUN
/// routes and requiring at least one Global Unicast IPv6 address (`2000::/3`) on the physical NIC.
pub fn detect_windows_primary_ipv6_gateway() -> Option<String> {
    detect_windows_primary_ipv6_gateway_for_interface(None)
}

/// Detects the active physical Windows IPv6 default gateway (`::/0`) scoped to `primary_iface`
/// (or the active primary physical interface when `None`).
pub fn detect_windows_primary_ipv6_gateway_for_interface(
    primary_iface: Option<&str>,
) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let interfaces = enumerate_windows_active_interfaces();
        detect_windows_primary_ipv6_gateway_with_snapshots(primary_iface, &interfaces)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = primary_iface;
        None
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn detect_windows_primary_ipv6_gateway_with_snapshots(
    primary_iface: Option<&str>,
    interfaces: &[InterfaceAddressSnapshot],
) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let target_iface = match primary_iface.map(str::trim).filter(|s| !s.is_empty()) {
        Some(iface) if !crate::stack::is_virtual_or_tunnel_interface(iface) => {
            Some(iface.to_string())
        }
        Some(_) => return None,
        None => detect_windows_primary_route().0,
    };

    if !crate::stack::interface_has_global_unicast_ipv6(interfaces, target_iface.as_deref()) {
        return None;
    }

    let out = std::process::Command::new("netsh")
        .args(["interface", "ipv6", "show", "route"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for (_metric, if_tok, gw6) in parse_windows_netsh_ipv6_default_routes(&text) {
        let resolved_alias = if let Ok(idx) = if_tok.parse::<u32>() {
            interface_alias_from_index(idx).unwrap_or_else(|| if_tok.clone())
        } else {
            if_tok
        };
        if is_virtual_tun_alias(&resolved_alias, Ipv4Addr::UNSPECIFIED) {
            continue;
        }
        if let Some(ref exp) = target_iface
            && !resolved_alias.eq_ignore_ascii_case(exp)
        {
            continue;
        }
        if !crate::stack::interface_has_global_unicast_ipv6(interfaces, Some(&resolved_alias)) {
            continue;
        }
        return Some(gw6);
    }
    None
}

/// Parses `netsh interface ipv6 show route` output for all valid `::/0` physical gateway candidates,
/// sorted by ascending metric.
pub fn parse_windows_netsh_ipv6_default_routes(text: &str) -> Vec<(u32, String, String)> {
    let mut candidates: Vec<(u32, String, String)> = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Typical row: `No  Manual  256  ::/0  14  fe80::1` or `Yes  Autoconf  256  ::/0  12  fe80::1234`
        let Some(prefix_pos) = cols.iter().position(|&c| c == "::/0") else {
            continue;
        };
        if prefix_pos == 0 || prefix_pos + 2 >= cols.len() {
            continue;
        }
        let metric = cols[prefix_pos - 1].parse::<u32>().unwrap_or(u32::MAX);
        let iface_tok = cols[prefix_pos + 1];
        if iface_tok.parse::<u32>().is_err()
            && crate::stack::is_virtual_or_tunnel_interface(iface_tok)
        {
            continue;
        }
        let gw_tok = cols[prefix_pos + 2];
        let (gw_clean, zone_opt) = match gw_tok.split_once('%') {
            Some((a, z)) => (a, Some(z)),
            None => (gw_tok, None),
        };
        if let Some(zone) = zone_opt
            && zone.parse::<u32>().is_err()
            && crate::stack::is_virtual_or_tunnel_interface(zone)
        {
            continue;
        }
        let Ok(v6) = gw_clean.parse::<std::net::Ipv6Addr>() else {
            continue;
        };
        if !crate::stack::is_valid_ipv6_gateway_addr(v6) {
            continue;
        }
        candidates.push((metric, iface_tok.to_string(), gw_clean.to_string()));
    }
    candidates.sort_by_key(|(metric, _, _)| *metric);
    candidates
}

/// Parses `netsh interface ipv6 show route` output for the lowest-metric `::/0` physical gateway.
pub fn parse_windows_netsh_ipv6_default_route(text: &str) -> Option<(String, String)> {
    parse_windows_netsh_ipv6_default_routes(text)
        .into_iter()
        .next()
        .map(|(_, iface, gw)| (iface, gw))
}

/// Enumerates active non-loopback, non-tunnel Windows interfaces and their preferred IPv4/IPv6
/// unicast addresses via `GetUnicastIpAddressTable` (`iphlpapi.dll`).
#[cfg(target_os = "windows")]
pub fn enumerate_windows_active_interfaces() -> Vec<InterfaceAddressSnapshot> {
    const IP_DAD_STATE_PREFERRED: i32 = 4;

    struct MibTableGuard(*mut u8);
    impl Drop for MibTableGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    FreeMibTable(self.0.cast::<c_void>());
                }
            }
        }
    }

    let mut table_ptr: *mut u8 = std::ptr::null_mut();
    if unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table_ptr) } != NO_ERROR
        || table_ptr.is_null()
    {
        return Vec::new();
    }
    let _guard = MibTableGuard(table_ptr);

    let count = unsafe { std::ptr::read_unaligned(table_ptr.cast::<u32>()) } as usize;
    let rows_ptr = unsafe { table_ptr.add(8).cast::<MibUnicastIpAddressRow>() };

    let mut order: Vec<String> = Vec::new();
    let mut by_name: HashMap<String, (Vec<Ipv4Addr>, Vec<Ipv6Addr>)> = HashMap::new();

    for i in 0..count.min(4096) {
        let row = unsafe { std::ptr::read_unaligned(rows_ptr.add(i)) };
        if row.dad_state != IP_DAD_STATE_PREFERRED || row.skip_as_source != 0 {
            continue;
        }
        let if_type = ((row.interface_luid >> 48) & 0xFFFF) as u16;
        if matches!(
            if_type,
            IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL
        ) {
            continue;
        }
        let Some(alias) = interface_alias_from_luid(row.interface_luid) else {
            continue;
        };
        if is_virtual_tun_alias(&alias, Ipv4Addr::UNSPECIFIED) {
            continue;
        }

        let family = row.address.si_family as u32;
        if family == AF_INET {
            let addr_bytes = row.address.rest[0].to_ne_bytes();
            let ip = Ipv4Addr::new(addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3]);
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            if !by_name.contains_key(&alias) {
                order.push(alias.clone());
            }
            let entry = by_name.entry(alias).or_default();
            if !entry.0.contains(&ip) {
                entry.0.push(ip);
            }
        } else if family == AF_INET6 {
            // In `SOCKADDR_IN6_LH`: `rest[0]` is `sin6_flowinfo`, `rest[1..5]` is `sin6_addr` (16 bytes).
            let mut octets = [0u8; 16];
            for (chunk_idx, word) in row.address.rest[1..5].iter().enumerate() {
                octets[chunk_idx * 4..chunk_idx * 4 + 4].copy_from_slice(&word.to_ne_bytes());
            }
            let ip = Ipv6Addr::from(octets);
            if ip.is_loopback() || ip.is_unspecified() || (ip.segments()[0] & 0xffc0) == 0xfe80 {
                continue;
            }
            if !by_name.contains_key(&alias) {
                order.push(alias.clone());
            }
            let entry = by_name.entry(alias).or_default();
            if !entry.1.contains(&ip) {
                entry.1.push(ip);
            }
        }
    }

    order
        .into_iter()
        .filter_map(|name| {
            let (mut v4s, v6s) = by_name.remove(&name)?;
            v4s.sort_by_key(|ip| ip.is_link_local());
            Some(InterfaceAddressSnapshot {
                name,
                ipv4: v4s.into_iter().map(|ip| ip.to_string()).collect(),
                ipv6: v6s.into_iter().map(|ip| ip.to_string()).collect(),
            })
        })
        .filter(|snap| !snap.ipv4.is_empty() || !snap.ipv6.is_empty())
        .collect()
}

/// Detects the connected Wi-Fi SSID on Windows by dynamically loading `wlanapi.dll`
/// (avoiding startup crashes on Windows Server SKUs without Wireless LAN Service) with
/// `netsh wlan show interfaces` fallback.
pub fn detect_windows_wifi_ssid() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        if let Some(ssid) = query_wlanapi_ssid() {
            return Some(ssid);
        }
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let out = std::process::Command::new("netsh")
            .args(["wlan", "show", "interfaces"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_windows_netsh_wlan_ssid(&String::from_utf8_lossy(&out.stdout))
    }

    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Parses `netsh wlan show interfaces` output for the connected `SSID : <name>` field
/// (strictly ignoring `BSSID : aa:bb:...`).
pub fn parse_windows_netsh_wlan_ssid(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("BSSID") {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("SSID")
            && let Some((_, val)) = rest.split_once(':')
        {
            let ssid = val.trim();
            if !ssid.is_empty() {
                return Some(ssid.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn query_wlanapi_ssid() -> Option<String> {
    use std::sync::OnceLock;

    type WlanOpenHandleFn =
        unsafe extern "system" fn(u32, *mut c_void, *mut u32, *mut *mut c_void) -> u32;
    type WlanCloseHandleFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> u32;
    type WlanEnumInterfacesFn = unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *mut *mut WlanInterfaceInfoListHeader,
    ) -> u32;
    type WlanQueryInterfaceFn = unsafe extern "system" fn(
        *mut c_void,
        *const [u8; 16],
        u32,
        *mut c_void,
        *mut u32,
        *mut *mut u8,
        *mut u32,
    ) -> u32;
    type WlanFreeMemoryFn = unsafe extern "system" fn(*mut c_void);

    #[derive(Clone, Copy)]
    struct WlanProcs {
        open_handle: WlanOpenHandleFn,
        close_handle: WlanCloseHandleFn,
        enum_interfaces: WlanEnumInterfacesFn,
        query_interface: WlanQueryInterfaceFn,
        free_memory: WlanFreeMemoryFn,
    }

    static WLAN_PROCS: OnceLock<Option<WlanProcs>> = OnceLock::new();
    let procs = (*WLAN_PROCS.get_or_init(|| unsafe {
        let dll_name: Vec<u16> = "wlanapi.dll\0".encode_utf16().collect();
        let module = LoadLibraryW(dll_name.as_ptr());
        if module.is_null() {
            return None;
        }
        let open_ptr = GetProcAddress(module, c"WlanOpenHandle".as_ptr().cast::<u8>());
        let close_ptr = GetProcAddress(module, c"WlanCloseHandle".as_ptr().cast::<u8>());
        let enum_ptr = GetProcAddress(module, c"WlanEnumInterfaces".as_ptr().cast::<u8>());
        let query_ptr = GetProcAddress(module, c"WlanQueryInterface".as_ptr().cast::<u8>());
        let free_ptr = GetProcAddress(module, c"WlanFreeMemory".as_ptr().cast::<u8>());
        if open_ptr.is_null()
            || close_ptr.is_null()
            || enum_ptr.is_null()
            || query_ptr.is_null()
            || free_ptr.is_null()
        {
            return None;
        }
        Some(WlanProcs {
            open_handle: std::mem::transmute::<*mut c_void, WlanOpenHandleFn>(open_ptr),
            close_handle: std::mem::transmute::<*mut c_void, WlanCloseHandleFn>(close_ptr),
            enum_interfaces: std::mem::transmute::<*mut c_void, WlanEnumInterfacesFn>(enum_ptr),
            query_interface: std::mem::transmute::<*mut c_void, WlanQueryInterfaceFn>(query_ptr),
            free_memory: std::mem::transmute::<*mut c_void, WlanFreeMemoryFn>(free_ptr),
        })
    }))?;

    const WLAN_INTERFACE_STATE_CONNECTED: u32 = 1;
    const WLAN_INTF_OPCODE_CURRENT_CONNECTION: u32 = 7;
    // Offset of `wlanAssociationAttributes.dot11Ssid` inside `WLAN_CONNECTION_ATTRIBUTES`:
    // `isState (4) + wlanConnectionMode (4) + strProfileName ([u16; 256] = 512)` = 520.
    const DOT11_SSID_OFFSET: usize = 520;

    unsafe {
        let mut negotiated: u32 = 0;
        let mut client: *mut c_void = std::ptr::null_mut();
        if (procs.open_handle)(2, std::ptr::null_mut(), &mut negotiated, &mut client) != NO_ERROR
            || client.is_null()
        {
            return None;
        }
        struct HandleGuard(*mut c_void, WlanCloseHandleFn);
        impl Drop for HandleGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = (self.1)(self.0, std::ptr::null_mut());
                }
            }
        }
        let _client_guard = HandleGuard(client, procs.close_handle);

        let mut list_ptr: *mut WlanInterfaceInfoListHeader = std::ptr::null_mut();
        if (procs.enum_interfaces)(client, std::ptr::null_mut(), &mut list_ptr) != NO_ERROR
            || list_ptr.is_null()
        {
            return None;
        }
        struct MemGuard(*mut c_void, WlanFreeMemoryFn);
        impl Drop for MemGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        (self.1)(self.0);
                    }
                }
            }
        }
        let _list_guard = MemGuard(list_ptr.cast::<c_void>(), procs.free_memory);

        let count = (*list_ptr).dw_number_of_items as usize;
        let items_ptr = (list_ptr as *const u8)
            .add(std::mem::size_of::<WlanInterfaceInfoListHeader>())
            .cast::<WlanInterfaceInfo>();

        for i in 0..count.min(32) {
            let item = std::ptr::read_unaligned(items_ptr.add(i));
            if item.is_state != WLAN_INTERFACE_STATE_CONNECTED {
                continue;
            }
            let mut data_size: u32 = 0;
            let mut data_ptr: *mut u8 = std::ptr::null_mut();
            let mut opcode_type: u32 = 0;
            if (procs.query_interface)(
                client,
                &item.interface_guid,
                WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                std::ptr::null_mut(),
                &mut data_size,
                &mut data_ptr,
                &mut opcode_type,
            ) != NO_ERROR
                || data_ptr.is_null()
            {
                continue;
            }
            let _data_guard = MemGuard(data_ptr.cast::<c_void>(), procs.free_memory);
            if (data_size as usize) < DOT11_SSID_OFFSET + 36 {
                continue;
            }
            let buf = std::slice::from_raw_parts(data_ptr, data_size as usize);
            let ssid_len = u32::from_ne_bytes([
                buf[DOT11_SSID_OFFSET],
                buf[DOT11_SSID_OFFSET + 1],
                buf[DOT11_SSID_OFFSET + 2],
                buf[DOT11_SSID_OFFSET + 3],
            ]) as usize;
            if ssid_len > 0 && ssid_len <= 32 {
                let raw_ssid = &buf[DOT11_SSID_OFFSET + 4..DOT11_SSID_OFFSET + 4 + ssid_len];
                let ssid = String::from_utf8_lossy(raw_ssid).trim().to_string();
                if !ssid.is_empty() {
                    return Some(ssid);
                }
            }
        }
        None
    }
}

/// Builds a complete `NetworkEnvironment` snapshot on Windows using `detect_windows_primary_route`,
/// NDIS `NET_LUID` `IfType` (`IF_TYPE_IEEE80211 = 71`, `IF_TYPE_ETHERNET_CSMACD = 6`), and `wlanapi`.
#[cfg(target_os = "windows")]
pub fn detect_windows_network_environment(
    interfaces: &[InterfaceAddressSnapshot],
) -> NetworkEnvironment {
    let (default_if, _) = detect_windows_primary_route();
    let primary_interface = default_if
        .filter(|alias| !is_virtual_tun_alias(alias, Ipv4Addr::UNSPECIFIED))
        .or_else(|| {
            interfaces
                .iter()
                .find(|i| i.ipv4.iter().any(|ip| !ip.starts_with("169.254.")))
                .map(|i| i.name.clone())
        })
        .or_else(|| interfaces.first().map(|i| i.name.clone()));

    let (intranet_ipv4, intranet_ipv6) =
        crate::macos::select_primary_intranet_ips(interfaces, primary_interface.as_deref());

    let mut is_wifi = false;
    let mut is_ethernet = false;
    let mut check_aliases: Vec<String> = Vec::new();
    if let Some(p) = &primary_interface {
        check_aliases.push(p.clone());
    }
    for snap in interfaces {
        if !check_aliases.contains(&snap.name) {
            check_aliases.push(snap.name.clone());
        }
    }

    for alias in &check_aliases {
        match interface_if_type_by_alias(alias) {
            Some(IF_TYPE_IEEE80211) => is_wifi = true,
            Some(IF_TYPE_ETHERNET_CSMACD) => is_ethernet = true,
            _ => {
                let lower = alias.to_ascii_lowercase();
                if lower.contains("wi-fi") || lower.contains("wlan") || lower.contains("wireless") {
                    is_wifi = true;
                } else if lower.contains("ethernet") {
                    is_ethernet = true;
                }
            }
        }
    }

    let ssid = if is_wifi || check_aliases.is_empty() {
        detect_windows_wifi_ssid()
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

/// Dumps Windows TCP or UDP `local_port -> owning PID` map via `GetExtendedTcpTable` /
/// `GetExtendedUdpTable` (both IPv4 and IPv6) with zero child-process spawning.
pub fn snapshot_windows_port_owners(is_tcp: bool) -> Option<HashMap<u16, u32>> {
    #[cfg(target_os = "windows")]
    {
        let mut owners = HashMap::with_capacity(256);
        if is_tcp {
            collect_tcp4_owners(&mut owners);
            collect_tcp6_owners(&mut owners);
        } else {
            collect_udp4_owners(&mut owners);
            collect_udp6_owners(&mut owners);
        }
        Some(owners)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = is_tcp;
        None
    }
}

#[cfg(target_os = "windows")]
fn fetch_iphlp_table(is_tcp: bool, af: u32, table_class: u32) -> Option<Vec<u8>> {
    let mut size: u32 = 0;
    let first = unsafe {
        if is_tcp {
            GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, af, table_class, 0)
        } else {
            GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, af, table_class, 0)
        }
    };
    if first != ERROR_INSUFFICIENT_BUFFER || size < 4 {
        return None;
    }
    let mut buf = vec![0u8; size as usize + 512];
    let mut actual = buf.len() as u32;
    let second = unsafe {
        if is_tcp {
            GetExtendedTcpTable(buf.as_mut_ptr(), &mut actual, 0, af, table_class, 0)
        } else {
            GetExtendedUdpTable(buf.as_mut_ptr(), &mut actual, 0, af, table_class, 0)
        }
    };
    if second == NO_ERROR && actual >= 4 {
        buf.truncate(actual as usize);
        Some(buf)
    } else {
        None
    }
}

#[cfg(target_os = "windows")]
fn decode_win_port(raw_dword: u32) -> u16 {
    u16::from_be((raw_dword & 0xFFFF) as u16)
}

#[cfg(target_os = "windows")]
fn collect_tcp4_owners(owners: &mut HashMap<u16, u32>) {
    let Some(buf) = fetch_iphlp_table(true, AF_INET, TCP_TABLE_OWNER_PID_ALL) else {
        return;
    };
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
    let max_rows = buf.len().saturating_sub(4) / row_size;
    let ptr = unsafe { buf.as_ptr().add(4).cast::<MibTcpRowOwnerPid>() };
    for i in 0..count.min(max_rows) {
        let row = unsafe { std::ptr::read_unaligned(ptr.add(i)) };
        let lport = decode_win_port(row.dw_local_port);
        if lport > 0 && row.dw_owning_pid > 0 {
            if row.dw_remote_port != 0 {
                owners.insert(lport, row.dw_owning_pid);
            } else {
                owners.entry(lport).or_insert(row.dw_owning_pid);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn collect_tcp6_owners(owners: &mut HashMap<u16, u32>) {
    let Some(buf) = fetch_iphlp_table(true, AF_INET6, TCP_TABLE_OWNER_PID_ALL) else {
        return;
    };
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibTcp6RowOwnerPid>();
    let max_rows = buf.len().saturating_sub(4) / row_size;
    let ptr = unsafe { buf.as_ptr().add(4).cast::<MibTcp6RowOwnerPid>() };
    for i in 0..count.min(max_rows) {
        let row = unsafe { std::ptr::read_unaligned(ptr.add(i)) };
        let lport = decode_win_port(row.dw_local_port);
        if lport > 0 && row.dw_owning_pid > 0 {
            if row.dw_remote_port != 0 {
                owners.insert(lport, row.dw_owning_pid);
            } else {
                owners.entry(lport).or_insert(row.dw_owning_pid);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn collect_udp4_owners(owners: &mut HashMap<u16, u32>) {
    let Some(buf) = fetch_iphlp_table(false, AF_INET, UDP_TABLE_OWNER_PID) else {
        return;
    };
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibUdpRowOwnerPid>();
    let max_rows = buf.len().saturating_sub(4) / row_size;
    let ptr = unsafe { buf.as_ptr().add(4).cast::<MibUdpRowOwnerPid>() };
    for i in 0..count.min(max_rows) {
        let row = unsafe { std::ptr::read_unaligned(ptr.add(i)) };
        let lport = decode_win_port(row.dw_local_port);
        if lport > 0 && row.dw_owning_pid > 0 {
            owners.insert(lport, row.dw_owning_pid);
        }
    }
}

#[cfg(target_os = "windows")]
fn collect_udp6_owners(owners: &mut HashMap<u16, u32>) {
    let Some(buf) = fetch_iphlp_table(false, AF_INET6, UDP_TABLE_OWNER_PID) else {
        return;
    };
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibUdp6RowOwnerPid>();
    let max_rows = buf.len().saturating_sub(4) / row_size;
    let ptr = unsafe { buf.as_ptr().add(4).cast::<MibUdp6RowOwnerPid>() };
    for i in 0..count.min(max_rows) {
        let row = unsafe { std::ptr::read_unaligned(ptr.add(i)) };
        let lport = decode_win_port(row.dw_local_port);
        if lport > 0 && row.dw_owning_pid > 0 {
            owners.entry(lport).or_insert(row.dw_owning_pid);
        }
    }
}

/// Resolves a Windows PID to `RunningProcessInfo` using `QueryFullProcessImageNameW` +
/// `GetProcessTimes` creation-time verification so recycled Win32 PIDs are never misattributed.
pub fn resolve_windows_process_info(pid: u32) -> Option<RunningProcessInfo> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "windows")]
    {
        use parking_lot::Mutex;
        use std::sync::LazyLock;
        use std::time::{Duration, Instant};

        #[derive(Clone)]
        struct CachedWinPid {
            info: RunningProcessInfo,
            creation_time: Option<FileTime>,
            verified_at: Instant,
        }

        static PID_CACHE: LazyLock<Mutex<HashMap<u32, CachedWinPid>>> =
            LazyLock::new(|| Mutex::new(HashMap::with_capacity(256)));

        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        let now = Instant::now();

        if let Some(cached) = PID_CACHE.lock().get(&pid).cloned() {
            if now.saturating_duration_since(cached.verified_at) < Duration::from_millis(500) {
                return Some(cached.info);
            }
            let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !handle.is_null() {
                let mut ctime = FileTime::default();
                let mut etime = FileTime::default();
                let mut ktime = FileTime::default();
                let mut utime = FileTime::default();
                let times_ok = unsafe {
                    GetProcessTimes(handle, &mut ctime, &mut etime, &mut ktime, &mut utime) != 0
                };
                unsafe {
                    CloseHandle(handle);
                }
                if times_ok && cached.creation_time == Some(ctime) {
                    if let Some(entry) = PID_CACHE.lock().get_mut(&pid) {
                        entry.verified_at = now;
                    }
                    return Some(cached.info);
                }
            }
        }

        let (full_path, creation_time) = unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                PID_CACHE.lock().remove(&pid);
                return None;
            }
            let mut ctime = FileTime::default();
            let mut etime = FileTime::default();
            let mut ktime = FileTime::default();
            let mut utime = FileTime::default();
            let ctime_opt =
                (GetProcessTimes(handle, &mut ctime, &mut etime, &mut ktime, &mut utime) != 0)
                    .then_some(ctime);

            let mut buf = vec![0u16; 4096];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            if ok == 0 || len == 0 {
                return None;
            }
            (String::from_utf16_lossy(&buf[..len as usize]), ctime_opt)
        };

        let name = full_path
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown.exe")
            .to_string();
        let info = RunningProcessInfo {
            pid,
            name,
            executable_path: full_path,
            bundle_id: None,
        };

        let mut guard = PID_CACHE.lock();
        if guard.len() >= 1024 {
            guard.retain(|_, v| {
                now.saturating_duration_since(v.verified_at) < Duration::from_secs(30)
            });
        }
        guard.insert(
            pid,
            CachedWinPid {
                info: info.clone(),
                creation_time,
                verified_at: now,
            },
        );
        Some(info)
    }

    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Resolves the immediate parent process (`th32ParentProcessID`) of `pid` on Windows via
/// `CreateToolhelp32Snapshot` (with bounded 250ms snapshot reuse for multi-hop chains).
pub fn lookup_windows_parent_process(pid: u32) -> Option<RunningProcessInfo> {
    if pid <= 4 {
        return None;
    }

    #[cfg(target_os = "windows")]
    {
        use parking_lot::Mutex;
        use std::sync::LazyLock;
        use std::time::{Duration, Instant};

        type PpidSnapshot = (Option<Instant>, HashMap<u32, u32>);
        static PPID_CACHE: LazyLock<Mutex<PpidSnapshot>> =
            LazyLock::new(|| Mutex::new((None, HashMap::new())));

        let now = Instant::now();
        let ppid = {
            let mut guard = PPID_CACHE.lock();
            let fresh_enough = guard
                .0
                .is_some_and(|ts| now.saturating_duration_since(ts) < Duration::from_millis(250));
            if fresh_enough && let Some(&found) = guard.1.get(&pid) {
                Some(found)
            } else {
                let can_refresh = guard.0.is_none_or(|ts| {
                    now.saturating_duration_since(ts) >= Duration::from_millis(25)
                });
                if can_refresh {
                    let mut map = HashMap::with_capacity(256);
                    for (child_pid, parent_pid, _) in snapshot_toolhelp_processes() {
                        map.insert(child_pid, parent_pid);
                    }
                    let found = map.get(&pid).copied();
                    *guard = (Some(now), map);
                    found
                } else {
                    guard.1.get(&pid).copied()
                }
            }
        }?;

        if ppid <= 4 || ppid == pid {
            return None;
        }
        resolve_windows_process_info(ppid)
    }

    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Lists active running Windows processes via `CreateToolhelp32Snapshot` + `QueryFullProcessImageNameW`.
pub fn list_windows_running_processes() -> Vec<RunningProcessInfo> {
    #[cfg(target_os = "windows")]
    {
        let mut out = Vec::new();
        for (pid, _ppid, exe_name) in snapshot_toolhelp_processes() {
            if pid <= 4 {
                continue;
            }
            if let Some(info) = resolve_windows_process_info(pid) {
                out.push(info);
            } else if !exe_name.is_empty() {
                out.push(RunningProcessInfo {
                    pid,
                    name: exe_name.clone(),
                    executable_path: exe_name,
                    bundle_id: None,
                });
            }
        }
        out.sort_by_key(|p| p.pid);
        out
    }

    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "windows")]
fn snapshot_toolhelp_processes() -> Vec<(u32, u32, String)> {
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    let invalid_handle = (-1isize) as *mut c_void;

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == invalid_handle {
        return Vec::new();
    }
    struct SnapGuard(*mut c_void);
    impl Drop for SnapGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let _guard = SnapGuard(snap);

    let mut entry = unsafe { std::mem::zeroed::<ProcessEntry32W>() };
    entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;

    let mut out = Vec::with_capacity(256);
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let len = entry
            .sz_exe_file
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.sz_exe_file.len());
        let name = String::from_utf16_lossy(&entry.sz_exe_file[..len]);
        out.push((entry.th32_process_id, entry.th32_parent_process_id, name));
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    out
}

/// Scans standard Windows application installation directories (`%ProgramFiles%`,
/// `%ProgramFiles(x86)%`, `%LOCALAPPDATA%\Programs`) for desktop `.exe` applications.
pub fn scan_windows_installed_apps() -> Vec<InstalledAppInfo> {
    #[cfg(target_os = "windows")]
    {
        use std::path::{Path, PathBuf};

        let mut roots: Vec<PathBuf> = Vec::new();
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Ok(val) = std::env::var(var) {
                let p = PathBuf::from(val);
                if p.exists() {
                    roots.push(p);
                }
            }
        }
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let progs = PathBuf::from(local_app_data).join("Programs");
            if progs.exists() {
                roots.push(progs);
            }
        }

        let mut apps = Vec::new();
        let mut seen = std::collections::HashSet::new();

        fn visit_dir(
            dir: &Path,
            depth: usize,
            seen: &mut std::collections::HashSet<String>,
            out: &mut Vec<InstalledAppInfo>,
        ) {
            if depth > 2 {
                return;
            }
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let folder_lower = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if matches!(
                        folder_lower.as_str(),
                        "common files"
                            | "windows defender"
                            | "windows nt"
                            | "msbuild"
                            | "reference assemblies"
                    ) {
                        continue;
                    }
                    visit_dir(&path, depth + 1, seen, out);
                } else if depth >= 1
                    && path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                {
                    let stem = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .trim();
                    let lower = stem.to_ascii_lowercase();
                    if stem.is_empty()
                        || lower.starts_with("unins")
                        || lower.contains("uninstall")
                        || lower.contains("crashpad")
                        || lower.contains("updater")
                        || lower.starts_with("vc_redist")
                        || lower == "setup"
                    {
                        continue;
                    }
                    let exe_str = path.to_string_lossy().into_owned();
                    if seen.insert(exe_str.to_ascii_lowercase()) {
                        out.push(InstalledAppInfo {
                            display_name: stem.to_string(),
                            bundle_id: None,
                            app_path: dir.to_string_lossy().into_owned(),
                            executable_path: exe_str,
                            icon_path: None,
                        });
                    }
                }
            }
        }

        for root in roots {
            visit_dir(&root, 0, &mut seen, &mut apps);
        }
        apps.sort_by(|a, b| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
        });
        apps
    }

    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_windows_netsh_ipv6_default_route_and_wlan_ssid() {
        let route_sample = "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    2    ::/0                       19  fc00::1
No       Autoconf  256  ::/0                       12  fe80::1a2b:3c4d%12
";
        let (if_tok, gw6) =
            parse_windows_netsh_ipv6_default_route(route_sample).expect("physical ipv6 default");
        assert_eq!(if_tok, "12");
        assert_eq!(gw6, "fe80::1a2b:3c4d");

        let wlan_sample = "\
    Name                   : Wi-Fi
    State                  : connected
    SSID                   : Corp-5GHz-Lab
    BSSID                  : 11:22:33:44:55:66
";
        assert_eq!(
            parse_windows_netsh_wlan_ssid(wlan_sample).as_deref(),
            Some("Corp-5GHz-Lab")
        );
    }
}
