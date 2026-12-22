pub mod netstack;

pub use netstack::*;

use std::collections::HashMap;
#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpControl, TcpPacket,
    TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::{DivertError, Result};

const BURST_REFRESH_WINDOW: Duration = Duration::from_millis(50);
const MAX_BURST_REFRESHES_PER_WINDOW: u32 = 32;

/// Returns `true` when `ip` belongs to CoreFlow's virtual TUN or Fake-IP address ranges
/// (`198.18.0.0/15` RFC 2544 benchmark subnet, `fc00::/18` Fake-IPv6, `fdfe:dcba:9876::/126` TUN IPv6,
/// or an IPv4-mapped IPv6 wrapper around `198.18.0.0/15`).
///
/// Packets destined to these synthetic addresses must NEVER be transmitted directly onto a physical NIC.
pub fn is_tun_or_fake_ip_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 198 && (octets[1] & 0xfe) == 18
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_tun_or_fake_ip_addr(IpAddr::V4(mapped_v4));
            }
            let segs = v6.segments();
            // `fc00::/18` (top 18 bits == 1111_1100_0000_0000_00)
            let in_fc00_18 = segs[0] == 0xfc00 && (segs[1] & 0xc000) == 0;
            // `fdfe:dcba:9876::/48` virtual TUN range
            let in_fdfe_tun = segs[0] == 0xfdfe && segs[1] == 0xdcba && segs[2] == 0x9876;
            in_fc00_18 || in_fdfe_tun
        }
    }
}

/// Validates that `ip` is a routable public unicast VPS endpoint suitable for kernel `/32` or `/128`
/// physical-gateway bypass routes.
///
/// Strictly rejects:
/// - Unspecified (`0.0.0.0/8`, `::`)
/// - Loopback (`127.0.0.0/8`, `::1`)
/// - Multicast & broadcast (`224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255`, `ff00::/8`)
/// - Link-local (`169.254.0.0/16`, `fe80::/10`)
/// - RFC1918 private & IPv6 ULA (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`)
/// - CoreFlow TUN & Fake-IP ranges (`198.18.0.0/15`, `fc00::/18`)
/// - IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) wrapping any of the above
pub fn is_routable_public_vps_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if v4.is_unspecified()
                || octets[0] == 0
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || octets[0] >= 240
            {
                return false;
            }
            // Reject CoreFlow TUN / Fake-IP IPv4 range (`198.18.0.0/15`)
            if octets[0] == 198 && (octets[1] & 0xfe) == 18 {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_routable_public_vps_ip(IpAddr::V4(mapped_v4));
            }
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return false;
            }
            let seg0 = v6.segments()[0];
            // Link-local `fe80::/10`
            if (seg0 & 0xffc0) == 0xfe80 {
                return false;
            }
            // Unique Local `fc00::/7` (covers `fc00::/18` Fake-IP and `fdfe::/16` TUN)
            if (seg0 & 0xfe00) == 0xfc00 {
                return false;
            }
            true
        }
    }
}

/// Returns `true` iff `ip` is a routable IPv6 Global Unicast Address (`2000::/3`, i.e.,
/// `(ip.segments()[0] & 0xe000) == 0x2000`), strictly excluding link-local (`fe80::/10`),
/// Unique Local (`fc00::/7`), loopback (`::1`), unspecified (`::`), and multicast (`ff00::/8`).
pub fn is_global_unicast_ipv6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xe000) == 0x2000
}

/// Validates whether `ip` is a legitimate next-hop router IPv6 gateway address on a physical link:
/// accepts either a Global Unicast Address (`2000::/3`) or a link-local unicast router address
/// (`fe80::/10` with a non-zero 64-bit interface identifier, rejecting macOS Continuity's dummy
/// all-zero-IID `fe80::` route as well as ULA `fc00::/7`, loopback, unspecified, and multicast).
pub fn is_valid_ipv6_gateway_addr(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.to_ipv4_mapped().is_some()
    {
        return false;
    }
    let segs = ip.segments();
    let seg0 = segs[0];
    // Reject Unique Local `fc00::/7` (including CoreFlow `fc00::1` and `fdfe:dcba:9876::1`)
    if (seg0 & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local `fe80::/10`: require non-zero 64-bit interface ID (rejects bare `fe80::` / subnet-router anycast)
    if (seg0 & 0xffc0) == 0xfe80 {
        return segs[4..8] != [0, 0, 0, 0];
    }
    is_global_unicast_ipv6(ip)
}

/// Returns `true` when `name` identifies a virtual, tunnel, loopback, bridge, or link-only
/// interface (`utun*`, `tun*`, `tap*`, `ipsec*`, `gif*`, `stf*`, `awdl*`, `llw*`, `bridge*`,
/// `lo*`, `veth*`, `CoreFlowTun`, `MihomoTun`, `wintun*`, etc.) that must never be treated as
/// an upstream physical internet gateway.
pub fn is_virtual_or_tunnel_interface(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "lo"
        || lower.starts_with("loopback")
        || (lower.starts_with("lo") && lower[2..].chars().all(|c| c.is_ascii_digit()))
    {
        return true;
    }
    const VIRTUAL_PREFIXES: &[&str] = &[
        "utun",
        "tun",
        "tap",
        "ipsec",
        "gif",
        "stf",
        "awdl",
        "llw",
        "bridge",
        "veth",
        "cftun",
        "coreflow",
        "mihomo",
        "wintun",
        "wg",
        "tailscale",
        "sing",
        "anpi",
        "pktap",
        "ppp",
        "vmnet",
        "vboxnet",
        "vmenet",
        "docker",
        "br-",
        "virbr",
        "cni",
        "flannel",
        "teredo",
        "isatap",
        "6to4",
    ];
    if VIRTUAL_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    lower.contains("wintun")
        || lower.contains("mihomo")
        || lower.contains("sing-box")
        || lower.contains("coreflow")
        || lower.contains("tailscale")
        || lower.contains("wireguard")
}

/// Checks whether the specified physical interface (or any active physical interface when
/// `primary_iface` is `None`) holds at least one Global Unicast IPv6 address (`2000::/3`).
pub fn interface_has_global_unicast_ipv6(
    interfaces: &[crate::macos::InterfaceAddressSnapshot],
    primary_iface: Option<&str>,
) -> bool {
    let has_gua = |snap: &crate::macos::InterfaceAddressSnapshot| -> bool {
        !is_virtual_or_tunnel_interface(&snap.name)
            && snap.ipv6.iter().any(|raw| {
                let clean = raw.trim().split('%').next().unwrap_or("");
                clean.parse::<Ipv6Addr>().is_ok_and(is_global_unicast_ipv6)
            })
    };

    if let Some(target) = primary_iface.map(str::trim).filter(|s| !s.is_empty()) {
        if is_virtual_or_tunnel_interface(target) {
            return false;
        }
        interfaces
            .iter()
            .any(|snap| snap.name.eq_ignore_ascii_case(target) && has_gua(snap))
    } else {
        interfaces.iter().any(has_gua)
    }
}

/// Bounded-staleness cache of the kernel's `local port -> owning PID` socket tables.
///
/// Process attribution runs inline on the `smoltcp` packet loop for new flows:
/// - Known ports hit in O(1) within `hit_ttl`.
/// - Newly opened ephemeral ports opened in rapid bursts (e.g. Happy Eyeballs, parallel HTTP/2,
///   or batch TCPing) trigger an immediate refresh on cache miss up to a bounded anti-DoS cap
///   (`MAX_BURST_REFRESHES_PER_WINDOW` per 50ms) instead of falsely returning `None`.
pub struct PortOwnerCache {
    hit_ttl: Duration,
    min_refresh_interval: Duration,
    tables: parking_lot::Mutex<[PortOwnerTable; 2]>,
}

#[derive(Default)]
struct PortOwnerTable {
    refreshed_at: Option<Instant>,
    burst_window_start: Option<Instant>,
    burst_refreshes: u32,
    owners: HashMap<u16, u32>,
}

impl PortOwnerCache {
    pub fn new(hit_ttl: Duration, min_refresh_interval: Duration) -> Self {
        Self {
            hit_ttl,
            min_refresh_interval,
            tables: parking_lot::Mutex::new(Default::default()),
        }
    }

    /// Returns the PID owning `local_port`, refreshing the snapshot through `fetch` on a miss
    /// (with bounded burst-miss allowances inside `min_refresh_interval`).
    pub fn lookup(
        &self,
        local_port: u16,
        is_tcp: bool,
        fetch: impl FnOnce() -> Option<HashMap<u16, u32>>,
    ) -> Option<u32> {
        if local_port == 0 {
            return None;
        }
        let mut tables = self.tables.lock();
        let table = &mut tables[usize::from(is_tcp)];
        let now = Instant::now();
        let age = table.refreshed_at.map(|t| now.saturating_duration_since(t));
        if let Some(age) = age
            && age < self.hit_ttl
            && let Some(&pid) = table.owners.get(&local_port)
        {
            return Some(pid);
        }

        let window_expired = table
            .burst_window_start
            .is_none_or(|ws| now.saturating_duration_since(ws) >= BURST_REFRESH_WINDOW);
        if window_expired {
            table.burst_window_start = Some(now);
            table.burst_refreshes = 0;
        }

        let inside_min_interval = age.is_some_and(|a| a < self.min_refresh_interval);
        if inside_min_interval {
            if table.burst_refreshes >= MAX_BURST_REFRESHES_PER_WINDOW {
                return None;
            }
            table.burst_refreshes += 1;
        }

        table.refreshed_at = Some(now);
        if let Some(fresh) = fetch() {
            table.owners = fresh;
        }
        table.owners.get(&local_port).copied()
    }

    /// Resolves `local_port` using a fast O(1) targeted kernel query first (e.g. Linux `NETLINK_SOCK_DIAG`)
    /// on cache miss before falling back to a rate-limited full table snapshot.
    pub fn lookup_with_targeted(
        &self,
        local_port: u16,
        is_tcp: bool,
        targeted: impl FnOnce(u16) -> Option<u32>,
        full_fetch: impl FnOnce() -> Option<HashMap<u16, u32>>,
    ) -> Option<u32> {
        if local_port == 0 {
            return None;
        }
        {
            let tables = self.tables.lock();
            let table = &tables[usize::from(is_tcp)];
            let now = Instant::now();
            if let Some(t) = table.refreshed_at
                && now.saturating_duration_since(t) < self.hit_ttl
                && let Some(&pid) = table.owners.get(&local_port)
            {
                return Some(pid);
            }
        }

        if let Some(pid) = targeted(local_port) {
            let mut tables = self.tables.lock();
            let table = &mut tables[usize::from(is_tcp)];
            let now = Instant::now();
            if table
                .refreshed_at
                .is_none_or(|t| now.saturating_duration_since(t) >= self.hit_ttl)
            {
                table.owners.clear();
                table.refreshed_at = Some(now);
            }
            table.owners.insert(local_port, pid);
            return Some(pid);
        }

        self.lookup(local_port, is_tcp, full_fetch)
    }
}

/// Lightweight Layer 3/4 packet header view parsed from raw `utun` IP packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketFiveTuple {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8, // 6 = TCP, 17 = UDP
}

/// Parses an IPv4/IPv6 raw IP packet (without macOS 4-byte PI header) into its 5-tuple if TCP or UDP.
pub fn parse_ip_five_tuple(packet: &[u8]) -> Option<PacketFiveTuple> {
    let (tuple, _l4_offset) = parse_ip_five_tuple_with_offset(packet)?;
    Some(tuple)
}

pub fn parse_ip_five_tuple_with_offset(packet: &[u8]) -> Option<(PacketFiveTuple, usize)> {
    if packet.is_empty() {
        return None;
    }
    let version = packet[0] >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if ihl < 20 || packet.len() < ihl + 4 || (total_len != 0 && total_len < ihl + 4) {
                return None;
            }
            // Drop IPv4 fragments (MF bit 0x2000 or non-zero fragment offset 0x1fff) — L4 ports are absent/incomplete.
            let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
            if (flags_frag & 0x3fff) != 0 {
                return None;
            }
            let protocol = packet[9];
            if protocol != 6 && protocol != 17 {
                return None;
            }
            let src_ip = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
            let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
            Some((
                PacketFiveTuple {
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol,
                },
                ihl,
            ))
        }
        6 => {
            if packet.len() < 44 {
                return None;
            }
            let mut src_bytes = [0u8; 16];
            let mut dst_bytes = [0u8; 16];
            src_bytes.copy_from_slice(&packet[8..24]);
            dst_bytes.copy_from_slice(&packet[24..40]);

            // Walk standard IPv6 extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, DestOpts=60)
            let mut next_hdr = packet[6];
            let mut off = 40usize;
            for _ in 0..8 {
                if next_hdr == 6 || next_hdr == 17 {
                    break;
                }
                match next_hdr {
                    0 | 43 | 60 => {
                        if off + 2 > packet.len() {
                            return None;
                        }
                        let hdr_len = (packet[off + 1] as usize + 1) * 8;
                        next_hdr = packet[off];
                        off = off.checked_add(hdr_len)?;
                    }
                    44 => {
                        // Fragment header (8 bytes): reject any fragmented datagram
                        if off + 8 > packet.len() {
                            return None;
                        }
                        let frag_off_and_m = u16::from_be_bytes([packet[off + 2], packet[off + 3]]);
                        if (frag_off_and_m & 0xfff9) != 0 {
                            return None;
                        }
                        next_hdr = packet[off];
                        off = off.checked_add(8)?;
                    }
                    _ => return None,
                }
            }

            if (next_hdr != 6 && next_hdr != 17) || packet.len() < off + 4 {
                return None;
            }
            let src_port = u16::from_be_bytes([packet[off], packet[off + 1]]);
            let dst_port = u16::from_be_bytes([packet[off + 2], packet[off + 3]]);
            Some((
                PacketFiveTuple {
                    src_ip: IpAddr::V6(Ipv6Addr::from(src_bytes)),
                    dst_ip: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
                    src_port,
                    dst_port,
                    protocol: next_hdr,
                },
                off,
            ))
        }
        _ => None,
    }
}

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// Parsed Layer-4 TCP segment metadata used for SYN detection and immediate RFC 793 `RST` generation
/// on stale pre-TUN mid-stream packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedTcpHeader {
    pub tuple: PacketFiveTuple,
    pub seq_num: u32,
    pub ack_num: u32,
    pub flags: u8,
    pub payload_len: usize,
}

/// Parses an unfragmented IPv4 or IPv6 TCP packet into its 5-tuple, sequence/ack numbers, flags,
/// and exact TCP payload byte length.
pub fn parse_tcp_header(packet: &[u8]) -> Option<ParsedTcpHeader> {
    let (tuple, l4_off) = parse_ip_five_tuple_with_offset(packet)?;
    if tuple.protocol != 6 {
        return None;
    }
    let ip_end = match packet[0] >> 4 {
        4 => {
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total_len == 0 {
                packet.len()
            } else if total_len <= packet.len() {
                total_len
            } else {
                return None;
            }
        }
        6 => {
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            if payload_len == 0 {
                packet.len()
            } else {
                let end = 40usize.checked_add(payload_len)?;
                if end <= packet.len() {
                    end
                } else {
                    return None;
                }
            }
        }
        _ => return None,
    };
    if ip_end < l4_off + 20 {
        return None;
    }
    let data_offset = ((packet[l4_off + 12] >> 4) as usize) * 4;
    if data_offset < 20 || l4_off + data_offset > ip_end {
        return None;
    }
    let seq_num = u32::from_be_bytes([
        packet[l4_off + 4],
        packet[l4_off + 5],
        packet[l4_off + 6],
        packet[l4_off + 7],
    ]);
    let ack_num = u32::from_be_bytes([
        packet[l4_off + 8],
        packet[l4_off + 9],
        packet[l4_off + 10],
        packet[l4_off + 11],
    ]);
    let flags = packet[l4_off + 13];
    let payload_len = ip_end - (l4_off + data_offset);
    Some(ParsedTcpHeader {
        tuple,
        seq_num,
        ack_num,
        flags,
        payload_len,
    })
}

/// Returns `Some((five_tuple, syn_seq_number))` iff `packet` is a TCP pure SYN packet (SYN=1, ACK=0).
pub fn parse_tcp_syn_with_seq(packet: &[u8]) -> Option<(PacketFiveTuple, u32)> {
    let hdr = parse_tcp_header(packet)?;
    if (hdr.flags & TCP_FLAG_SYN) != 0
        && (hdr.flags & TCP_FLAG_ACK) == 0
        && (hdr.flags & TCP_FLAG_RST) == 0
    {
        Some((hdr.tuple, hdr.seq_num))
    } else {
        None
    }
}

/// Returns `Some(five_tuple)` iff `packet` is a TCP pure SYN packet (SYN=1, ACK=0).
pub fn parse_tcp_syn_only(packet: &[u8]) -> Option<PacketFiveTuple> {
    parse_tcp_syn_with_seq(packet).map(|(t, _)| t)
}

/// Parses an IPv4/IPv6 UDP packet into `(five_tuple, payload_bytes)`.
pub fn parse_udp_datagram(packet: &[u8]) -> Option<(PacketFiveTuple, Vec<u8>)> {
    let (tuple, l4_off) = parse_ip_five_tuple_with_offset(packet)?;
    if tuple.protocol != 17 || packet.len() < l4_off + 8 {
        return None;
    }
    let udp_len = u16::from_be_bytes([packet[l4_off + 4], packet[l4_off + 5]]) as usize;
    if udp_len < 8 || l4_off + udp_len > packet.len() {
        return None;
    }
    let payload = packet[l4_off + 8..l4_off + udp_len].to_vec();
    Some((tuple, payload))
}

/// Synthesizes a valid IPv4 or IPv6 TCP `RST` (when `ack_num` is `None`) or `RST+ACK` (when
/// `ack_num` is `Some(...)`) packet with RFC 793 sequence/acknowledgment numbers and L3/L4 checksums.
pub fn build_tcp_rst_ip_packet_with_seq_ack(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    seq_num: u32,
    ack_num: Option<u32>,
) -> Option<Vec<u8>> {
    let checksum_caps = ChecksumCapabilities::default();
    let tcp_repr = TcpRepr {
        src_port,
        dst_port,
        control: TcpControl::Rst,
        seq_number: TcpSeqNumber(seq_num as i32),
        ack_number: ack_num.map(|ack| TcpSeqNumber(ack as i32)),
        window_len: 0,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    let tcp_len = tcp_repr.buffer_len();

    match (src_ip, dst_ip) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            let ip_repr = Ipv4Repr {
                src_addr: src_v4,
                dst_addr: dst_v4,
                next_header: IpProtocol::Tcp,
                payload_len: tcp_len,
                hop_limit: 64,
            };
            let total_len = ip_repr.buffer_len() + tcp_len;
            let mut buf = vec![0u8; total_len];
            let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt, &checksum_caps);
            let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
            tcp_repr.emit(
                &mut tcp_pkt,
                &IpAddress::Ipv4(src_v4),
                &IpAddress::Ipv4(dst_v4),
                &checksum_caps,
            );
            Some(buf)
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            let ip_repr = Ipv6Repr {
                src_addr: src_v6,
                dst_addr: dst_v6,
                next_header: IpProtocol::Tcp,
                payload_len: tcp_len,
                hop_limit: 64,
            };
            let total_len = ip_repr.buffer_len() + tcp_len;
            let mut buf = vec![0u8; total_len];
            let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt);
            let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
            tcp_repr.emit(
                &mut tcp_pkt,
                &IpAddress::Ipv6(src_v6),
                &IpAddress::Ipv6(dst_v6),
                &checksum_caps,
            );
            Some(buf)
        }
        _ => None,
    }
}

/// Synthesizes a valid IPv4 or IPv6 TCP `RST+ACK` packet using `smoltcp::wire` so blocked SYNs
/// immediately return `ECONNREFUSED` to local callers instead of hanging for 60–75s.
pub fn build_tcp_rst_ip_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    ack_num: u32,
) -> Option<Vec<u8>> {
    build_tcp_rst_ip_packet_with_seq_ack(src_ip, src_port, dst_ip, dst_port, 0, Some(ack_num))
}

/// Synthesizes a valid IPv4 or IPv6 + UDP packet with properly computed IP & UDP checksums
/// using `smoltcp::wire` for injection back into `utun`.
pub fn build_udp_ip_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let checksum_caps = ChecksumCapabilities::default();
    let udp_repr = UdpRepr { src_port, dst_port };
    let udp_len = udp_repr.header_len().checked_add(payload.len())?;
    if udp_len > u16::MAX as usize {
        return None;
    }

    match (src_ip, dst_ip) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            if 20 + udp_len > u16::MAX as usize {
                return None;
            }
            let ip_repr = Ipv4Repr {
                src_addr: src_v4,
                dst_addr: dst_v4,
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: 64,
            };
            let total_len = ip_repr.buffer_len() + udp_len;
            let mut buf = vec![0u8; total_len];
            let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt, &checksum_caps);
            let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::Ipv4(ip_repr.src_addr),
                &IpAddress::Ipv4(ip_repr.dst_addr),
                payload.len(),
                |buf_payload| buf_payload.copy_from_slice(payload),
                &checksum_caps,
            );
            Some(buf)
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            let ip_repr = Ipv6Repr {
                src_addr: src_v6,
                dst_addr: dst_v6,
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: 64,
            };
            let total_len = ip_repr.buffer_len() + udp_len;
            let mut buf = vec![0u8; total_len];
            let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt);
            let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::Ipv6(ip_repr.src_addr),
                &IpAddress::Ipv6(ip_repr.dst_addr),
                payload.len(),
                |buf_payload| buf_payload.copy_from_slice(payload),
                &checksum_caps,
            );
            Some(buf)
        }
        _ => None,
    }
}

/// Extracts the target domain name from the initial client payload chunk of a TCP stream by
/// inspecting either a TLS 1.2/1.3 `ClientHello` SNI extension (`0x0000`) or an HTTP/1.x `Host:` header.
pub fn extract_stream_hostname(payload: &[u8]) -> Option<String> {
    extract_tls_client_hello_sni(payload).or_else(|| extract_http_host_header(payload))
}

fn extract_tls_client_hello_sni(payload: &[u8]) -> Option<String> {
    // TLS record header: ContentType=0x16 (Handshake), Version=0x03 0x00..=0x04, Length (2B)
    if payload.len() < 44 || payload[0] != 0x16 || payload[1] != 0x03 || payload[2] > 0x04 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let rec_end = 5usize.saturating_add(record_len).min(payload.len());
    let hs = payload.get(5..rec_end)?;
    // HandshakeType=0x01 (ClientHello) + 3B length + 2B version + 32B random + 1B session_id_len
    if hs.len() < 39 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let hs_end = 4usize.saturating_add(hs_len).min(hs.len());
    let mut pos = 38usize;

    let session_id_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(session_id_len)?;

    let cs_hi = *hs.get(pos)?;
    let cs_lo = *hs.get(pos + 1)?;
    let cipher_suites_len = u16::from_be_bytes([cs_hi, cs_lo]) as usize;
    pos = pos.checked_add(2)?.checked_add(cipher_suites_len)?;

    let comp_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;

    let ext_hi = *hs.get(pos)?;
    let ext_lo = *hs.get(pos + 1)?;
    let ext_total_len = u16::from_be_bytes([ext_hi, ext_lo]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.saturating_add(ext_total_len).min(hs_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if ext_type == 0x0000 {
            let ext_slice_end = pos.saturating_add(ext_len).min(ext_end);
            let sni_data = hs.get(pos..ext_slice_end)?;
            if sni_data.len() < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([sni_data[0], sni_data[1]]) as usize;
            let list_end = 2usize.saturating_add(list_len).min(sni_data.len());
            let mut cur = 2usize;
            while cur + 3 <= list_end {
                let name_type = sni_data[cur];
                let name_len = u16::from_be_bytes([sni_data[cur + 1], sni_data[cur + 2]]) as usize;
                cur += 3;
                let name_bytes = sni_data.get(cur..cur.checked_add(name_len)?)?;
                if name_type == 0x00
                    && let Some(host) = sanitize_extracted_hostname(name_bytes)
                {
                    return Some(host);
                }
                cur += name_len;
            }
            return None;
        }
        pos = pos.checked_add(ext_len)?;
    }
    None
}

fn extract_http_host_header(payload: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| payload.starts_with(m)) {
        return None;
    }
    let window = &payload[..payload.len().min(4096)];
    let mut lines = window.split(|&b| b == b'\n');
    let _request_line = lines.next()?;
    for raw_line in lines {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let val = std::str::from_utf8(&line[5..]).ok()?.trim();
            if val.is_empty() || val.starts_with('[') {
                return None;
            }
            let host_only = match val.rsplit_once(':') {
                Some((h, port_str)) if port_str.bytes().all(|b| b.is_ascii_digit()) => h,
                _ => val,
            };
            return sanitize_extracted_hostname(host_only.as_bytes());
        }
    }
    None
}

fn sanitize_extracted_hostname(raw: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(raw).ok()?.trim().trim_end_matches('.');
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    if s.starts_with('.') || s.starts_with('-') || s.ends_with('-') || s.contains("..") {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    // Ignore bare IPv4 literals so `target_host` only upgrades on real domain names.
    if s.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

/// Opens a direct outbound TCP stream bound to a specific physical network interface
/// (`IP_BOUND_IF` on macOS, `SO_BINDTODEVICE` on Linux, `IP_UNICAST_IF` / `IPV6_UNICAST_IF` on Windows)
/// to prevent routing loops back into `utun` / Wintun / TUN.
pub async fn dial_direct_bound_tcp(
    dst: SocketAddr,
    outbound_interface: Option<&str>,
) -> Result<TcpStream> {
    if is_tun_or_fake_ip_addr(dst.ip()) {
        return Err(DivertError::NetworkConfig(coreflow_ir::trf!(
            "拒绝将虚拟 TUN/Fake-IP 地址直连发送至物理网卡: {dst}",
            "Refusing to dial virtual TUN/Fake-IP address directly over the physical interface: {dst}"
        )));
    }
    let domain = if dst.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    bind_socket_to_interface(&sock, dst.is_ipv4(), outbound_interface)?;

    match sock.connect(&dst.into()) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::EINPROGRESS) => {}
        #[cfg(windows)]
        Err(err) if matches!(err.raw_os_error(), Some(10035 | 10036)) => {}
        Err(err) => return Err(DivertError::Io(err)),
    }

    let std_stream: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_stream)?;
    tokio::time::timeout(Duration::from_secs(10), stream.writable())
        .await
        .map_err(|_| {
            DivertError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                coreflow_ir::i18n::tr("直连 TCP 握手超时", "Direct TCP handshake timed out"),
            ))
        })??;
    if let Some(err) = stream.take_error()? {
        return Err(DivertError::Io(err));
    }
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Opens a direct outbound UDP socket bound to a specific physical network interface.
pub fn dial_direct_bound_udp(is_v4: bool, outbound_interface: Option<&str>) -> Result<UdpSocket> {
    let domain = if is_v4 { Domain::IPV4 } else { Domain::IPV6 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    bind_socket_to_interface(&sock, is_v4, outbound_interface)?;
    let bind_addr: SocketAddr = if is_v4 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

fn bind_socket_to_interface(
    sock: &Socket,
    is_v4: bool,
    outbound_interface: Option<&str>,
) -> Result<()> {
    let Some(iface) = outbound_interface.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };

    #[cfg(target_os = "macos")]
    {
        let c_iface = CString::new(iface).map_err(|_| {
            DivertError::NetworkConfig(coreflow_ir::trf!(
                "非法网卡名（包含空字节）: {iface}",
                "Invalid interface name (contains a NUL byte): {iface}"
            ))
        })?;
        let idx = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        let Some(idx_nz) = std::num::NonZeroU32::new(idx) else {
            return Err(DivertError::NetworkConfig(coreflow_ir::trf!(
                "物理出站网卡不存在，拒绝未绑定直连以防路由环路: {iface}",
                "The physical outbound interface does not exist; refusing an unbound direct connection to avoid a routing loop: {iface}"
            )));
        };
        let res = if is_v4 {
            sock.bind_device_by_index_v4(Some(idx_nz))
        } else {
            sock.bind_device_by_index_v6(Some(idx_nz))
        };
        res.map_err(|e| {
            DivertError::NetworkConfig(coreflow_ir::trf!(
                "绑定出站网卡 {iface} 失败（防环路中断）: {e}",
                "Binding to outbound interface {iface} failed (loop protection): {e}"
            ))
        })?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let _ = is_v4;
        sock.bind_device(Some(iface.as_bytes())).map_err(|e| {
            DivertError::NetworkConfig(coreflow_ir::trf!(
                "Linux SO_BINDTODEVICE 绑定 {iface} 失败: {e}",
                "Linux SO_BINDTODEVICE to {iface} failed: {e}"
            ))
        })?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let idx = crate::windows::win_net::interface_index(iface).ok_or_else(|| {
            DivertError::NetworkConfig(coreflow_ir::trf!(
                "物理出站网卡不存在，拒绝未绑定直连以防路由环路: {iface}",
"The physical outbound interface does not exist; refusing an unbound direct connection to avoid a routing loop: {iface}"
            ))
        })?;
        crate::windows::win_net::bind_socket_unicast_if(sock, idx, is_v4).map_err(|e| {
            DivertError::NetworkConfig(coreflow_ir::trf!(
                "绑定出站网卡 {iface} 失败（防环路中断）: {e}",
                "Binding to outbound interface {iface} failed (loop protection): {e}"
            ))
        })
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (sock, is_v4, iface);
        Ok(())
    }
}

/// Performs RFC 1928 / RFC 1929 SOCKS5 CONNECT handshake to forward an intercepted TCP stream
/// into one of CoreFlow's dynamic `127.0.0.1` loopback SOCKS5 inbounds.
pub async fn dial_socks5_tcp(
    proxy_addr: &str,
    proxy_port: u16,
    auth: Option<(&str, &str)>,
    dst_host: &str,
    dst_port: u16,
) -> Result<TcpStream> {
    tokio::time::timeout(Duration::from_secs(12), async {
        let mut stream = TcpStream::connect((proxy_addr, proxy_port)).await?;
        let _ = stream.set_nodelay(true);
        socks5_negotiate_auth(&mut stream, auth).await?;

        // CONNECT request (CMD = 0x01)
        let mut req = Vec::with_capacity(7 + dst_host.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        encode_socks5_target(&mut req, dst_host, dst_port)?;
        stream.write_all(&req).await?;
        let _bound = read_socks5_reply(&mut stream).await?;
        Ok(stream)
    })
    .await
    .map_err(|_| {
        DivertError::Socks5(
            coreflow_ir::i18n::tr(
                "SOCKS5 上游拨号握手超时",
                "SOCKS5 upstream handshake timed out",
            )
            .to_string(),
        )
    })?
}

/// Active RFC 1928 SOCKS5 UDP ASSOCIATE session.
/// Keeps the TCP control stream alive for the duration of the UDP NAT mapping per RFC 1928 §7.
pub struct Socks5UdpAssociation {
    control_stream: TcpStream,
    relay_addr: SocketAddr,
    udp: UdpSocket,
}

impl Socks5UdpAssociation {
    pub async fn establish(
        proxy_addr: &str,
        proxy_port: u16,
        auth: Option<(&str, &str)>,
    ) -> Result<Self> {
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut control_stream = TcpStream::connect((proxy_addr, proxy_port)).await?;
            let _ = control_stream.set_nodelay(true);
            socks5_negotiate_auth(&mut control_stream, auth).await?;

            // UDP ASSOCIATE request (CMD = 0x03, DST = 0.0.0.0:0)
            control_stream
                .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let mut relay_addr = read_socks5_reply(&mut control_stream).await?;

            // If server returned 0.0.0.0 / :: as BND.ADDR, use the proxy control host IP.
            if relay_addr.ip().is_unspecified()
                && let Ok(peer) = control_stream.peer_addr()
            {
                relay_addr = SocketAddr::new(peer.ip(), relay_addr.port());
            }

            let bind_addr: SocketAddr = if relay_addr.is_ipv4() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            };
            let udp = UdpSocket::bind(bind_addr).await?;
            udp.connect(relay_addr).await?;

            Ok(Self {
                control_stream,
                relay_addr,
                udp,
            })
        })
        .await
        .map_err(|_| {
            DivertError::Socks5(
                coreflow_ir::i18n::tr(
                    "SOCKS5 UDP ASSOCIATE 握手超时",
                    "SOCKS5 UDP ASSOCIATE handshake timed out",
                )
                .to_string(),
            )
        })?
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    /// Resolves as soon as the SOCKS5 TCP control stream closes or errors (per RFC 1928 §7,
    /// a UDP association terminates when its TCP control connection terminates).
    pub async fn wait_control_closed(&self) {
        let mut probe = [0u8; 8];
        loop {
            if self.control_stream.readable().await.is_err() {
                break;
            }
            match self.control_stream.try_read(&mut probe) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => break,
            }
        }
    }

    pub async fn send_datagram(
        &self,
        dst_ip: IpAddr,
        dst_port: u16,
        payload: &[u8],
    ) -> Result<usize> {
        let mut frame = Vec::with_capacity(24 + payload.len());
        // RSV (2) + FRAG (1)
        frame.extend_from_slice(&[0x00, 0x00, 0x00]);
        match dst_ip {
            IpAddr::V4(v4) => {
                frame.push(0x01);
                frame.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                frame.push(0x04);
                frame.extend_from_slice(&v6.octets());
            }
        }
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(payload);
        Ok(self.udp.send(&frame).await?)
    }

    pub async fn recv_datagram(&self, buf: &mut [u8]) -> Result<(SocketAddr, Vec<u8>)> {
        let n = self.udp.recv(buf).await?;
        parse_socks5_udp_datagram(&buf[..n])
    }
}

pub fn parse_socks5_udp_datagram(frame: &[u8]) -> Result<(SocketAddr, Vec<u8>)> {
    if frame.len() < 4 || frame[2] != 0x00 {
        return Err(DivertError::Socks5(
            coreflow_ir::i18n::tr(
                "无效或分片的 SOCKS5 UDP 数据报",
                "Invalid or fragmented SOCKS5 UDP datagram",
            )
            .to_string(),
        ));
    }
    match frame[3] {
        0x01 => {
            if frame.len() < 10 {
                return Err(DivertError::Socks5(
                    coreflow_ir::i18n::tr(
                        "SOCKS5 UDP IPv4 头截断",
                        "Truncated SOCKS5 UDP IPv4 header",
                    )
                    .to_string(),
                ));
            }
            let ip = IpAddr::V4(Ipv4Addr::new(frame[4], frame[5], frame[6], frame[7]));
            let port = u16::from_be_bytes([frame[8], frame[9]]);
            Ok((SocketAddr::new(ip, port), frame[10..].to_vec()))
        }
        0x04 => {
            if frame.len() < 22 {
                return Err(DivertError::Socks5(
                    coreflow_ir::i18n::tr(
                        "SOCKS5 UDP IPv6 头截断",
                        "Truncated SOCKS5 UDP IPv6 header",
                    )
                    .to_string(),
                ));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&frame[4..20]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([frame[20], frame[21]]);
            Ok((SocketAddr::new(ip, port), frame[22..].to_vec()))
        }
        0x03 => {
            if frame.len() < 5 {
                return Err(DivertError::Socks5(
                    coreflow_ir::i18n::tr(
                        "SOCKS5 UDP 域名头截断",
                        "Truncated SOCKS5 UDP domain header",
                    )
                    .to_string(),
                ));
            }
            let len = frame[4] as usize;
            if frame.len() < 5 + len + 2 {
                return Err(DivertError::Socks5(
                    coreflow_ir::i18n::tr(
                        "SOCKS5 UDP 域名负载截断",
                        "Truncated SOCKS5 UDP domain payload",
                    )
                    .to_string(),
                ));
            }
            let port = u16::from_be_bytes([frame[5 + len], frame[6 + len]]);
            Ok((
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                frame[7 + len..].to_vec(),
            ))
        }
        other => Err(DivertError::Socks5(coreflow_ir::trf!(
            "未知 SOCKS5 UDP ATYP: {other:#x}",
            "Unknown SOCKS5 UDP ATYP: {other:#x}"
        ))),
    }
}

async fn socks5_negotiate_auth(stream: &mut TcpStream, auth: Option<(&str, &str)>) -> Result<()> {
    if auth.is_some() {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 {
        return Err(DivertError::Socks5(
            coreflow_ir::i18n::tr("非 SOCKS5 协议响应", "Not a SOCKS5 response").to_string(),
        ));
    }

    match method_resp[1] {
        0x00 => Ok(()),
        0x02 => {
            let (user, pass) =
                auth.ok_or_else(|| DivertError::Socks5(coreflow_ir::i18n::tr("服务端要求账密鉴权但未提供", "The server requires username/password authentication but none was provided").to_string()))?;
            let u = user.as_bytes();
            let p = pass.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(DivertError::Socks5(
                    coreflow_ir::i18n::tr("SOCKS5 鉴权凭据超长", "SOCKS5 credentials are too long")
                        .to_string(),
                ));
            }
            let mut buf = Vec::with_capacity(3 + u.len() + p.len());
            buf.push(0x01);
            buf.push(u.len() as u8);
            buf.extend_from_slice(u);
            buf.push(p.len() as u8);
            buf.extend_from_slice(p);
            stream.write_all(&buf).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                return Err(DivertError::Socks5(
                    coreflow_ir::i18n::tr(
                        "SOCKS5 鉴权被拒绝",
                        "SOCKS5 authentication was rejected",
                    )
                    .to_string(),
                ));
            }
            Ok(())
        }
        other => Err(DivertError::Socks5(coreflow_ir::trf!(
            "不支持的 SOCKS5 认证方式: {other:#x}",
            "Unsupported SOCKS5 authentication method: {other:#x}"
        ))),
    }
}

fn encode_socks5_target(out: &mut Vec<u8>, dst_host: &str, dst_port: u16) -> Result<()> {
    if let Ok(ip) = dst_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = dst_host.as_bytes();
        if host_bytes.len() > 255 {
            return Err(DivertError::Socks5(
                coreflow_ir::i18n::tr(
                    "目标域名超过 255 字节",
                    "The target domain exceeds 255 bytes",
                )
                .to_string(),
            ));
        }
        out.push(0x03);
        out.push(host_bytes.len() as u8);
        out.extend_from_slice(host_bytes);
    }
    out.extend_from_slice(&dst_port.to_be_bytes());
    Ok(())
}

async fn read_socks5_reply(stream: &mut TcpStream) -> Result<SocketAddr> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 || header[1] != 0x00 {
        return Err(DivertError::Socks5(coreflow_ir::trf!(
            "SOCKS5 请求失败，状态码={:#x}",
            "SOCKS5 request failed, status={:#x}",
            header[1]
        )));
    }
    match header[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
            let ip = IpAddr::V4(Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]));
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok(SocketAddr::new(ip, port))
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok(SocketAddr::new(ip, port))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
            let port = u16::from_be_bytes([rest[rest.len() - 2], rest[rest.len() - 1]]);
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
        }
        _ => Err(DivertError::Socks5(
            coreflow_ir::i18n::tr("无效的 SOCKS5 ATYP", "Invalid SOCKS5 ATYP").to_string(),
        )),
    }
}
