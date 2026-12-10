pub mod netstack;

pub use netstack::*;

#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr,
    UdpPacket, UdpRepr,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::{DivertError, Result};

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
            let src_ip = IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]));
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

/// Returns `Some(five_tuple)` iff `packet` is a TCP pure SYN packet (SYN=1, ACK=0).
pub fn parse_tcp_syn_only(packet: &[u8]) -> Option<PacketFiveTuple> {
    let (tuple, l4_off) = parse_ip_five_tuple_with_offset(packet)?;
    if tuple.protocol != 6 || packet.len() < l4_off + 14 {
        return None;
    }
    let flags = packet[l4_off + 13];
    const TCP_SYN: u8 = 0x02;
    const TCP_ACK: u8 = 0x10;
    if (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0 {
        Some(tuple)
    } else {
        None
    }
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
    let udp_repr = UdpRepr {
        src_port,
        dst_port,
    };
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

/// Opens a direct outbound TCP stream bound to a specific physical macOS network interface (`IP_BOUND_IF`)
/// to prevent routing loops back into `utun`.
pub async fn dial_direct_bound_tcp(
    dst: SocketAddr,
    outbound_interface: Option<&str>,
) -> Result<TcpStream> {
    #[cfg(not(unix))]
    {
        let _ = outbound_interface;
        let stream = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            TcpStream::connect(dst),
        )
        .await
        .map_err(|_| {
            DivertError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "直连 TCP 握手超时",
            ))
        })??;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }

    #[cfg(unix)]
    {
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
            Err(err) if err.raw_os_error() == Some(libc::EINPROGRESS) => {}
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(DivertError::Io(err)),
        }

        let std_stream: std::net::TcpStream = sock.into();
        let stream = TcpStream::from_std(std_stream)?;
        tokio::time::timeout(std::time::Duration::from_secs(10), stream.writable())
            .await
            .map_err(|_| {
                DivertError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "直连 TCP 握手超时",
                ))
            })??;
        if let Some(err) = stream.take_error()? {
            return Err(DivertError::Io(err));
        }
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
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
            DivertError::NetworkConfig(format!("非法网卡名（包含空字节）: {iface}"))
        })?;
        let idx = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        let Some(idx_nz) = std::num::NonZeroU32::new(idx) else {
            return Err(DivertError::NetworkConfig(format!(
                "物理出站网卡不存在，拒绝未绑定直连以防路由环路: {iface}"
            )));
        };
        let res = if is_v4 {
            sock.bind_device_by_index_v4(Some(idx_nz))
        } else {
            sock.bind_device_by_index_v6(Some(idx_nz))
        };
        res.map_err(|e| {
            DivertError::NetworkConfig(format!("绑定出站网卡 {iface} 失败（防环路中断）: {e}"))
        })?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let _ = is_v4;
        sock.bind_device(Some(iface.as_bytes())).map_err(|e| {
            DivertError::NetworkConfig(format!("Linux SO_BINDTODEVICE 绑定 {iface} 失败: {e}"))
        })?;
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
    tokio::time::timeout(std::time::Duration::from_secs(12), async {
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
    .map_err(|_| DivertError::Socks5("SOCKS5 上游拨号握手超时".to_string()))?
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
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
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
                && let Ok(peer) = control_stream.peer_addr() {
                    relay_addr.set_ip(peer.ip());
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
        .map_err(|_| DivertError::Socks5("SOCKS5 UDP ASSOCIATE 握手超时".to_string()))?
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

    pub async fn send_datagram(&self, dst_ip: IpAddr, dst_port: u16, payload: &[u8]) -> Result<usize> {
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
            "无效或分片的 SOCKS5 UDP 数据报".to_string(),
        ));
    }
    match frame[3] {
        0x01 => {
            if frame.len() < 10 {
                return Err(DivertError::Socks5("SOCKS5 UDP IPv4 头截断".to_string()));
            }
            let ip = IpAddr::V4(Ipv4Addr::new(frame[4], frame[5], frame[6], frame[7]));
            let port = u16::from_be_bytes([frame[8], frame[9]]);
            Ok((SocketAddr::new(ip, port), frame[10..].to_vec()))
        }
        0x04 => {
            if frame.len() < 22 {
                return Err(DivertError::Socks5("SOCKS5 UDP IPv6 头截断".to_string()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&frame[4..20]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([frame[20], frame[21]]);
            Ok((SocketAddr::new(ip, port), frame[22..].to_vec()))
        }
        0x03 => {
            if frame.len() < 5 {
                return Err(DivertError::Socks5("SOCKS5 UDP 域名头截断".to_string()));
            }
            let len = frame[4] as usize;
            if frame.len() < 5 + len + 2 {
                return Err(DivertError::Socks5("SOCKS5 UDP 域名负载截断".to_string()));
            }
            let port = u16::from_be_bytes([frame[5 + len], frame[6 + len]]);
            Ok((
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                frame[7 + len..].to_vec(),
            ))
        }
        other => Err(DivertError::Socks5(format!(
            "未知 SOCKS5 UDP ATYP: {other:#x}"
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
        return Err(DivertError::Socks5("非 SOCKS5 协议响应".to_string()));
    }

    match method_resp[1] {
        0x00 => Ok(()),
        0x02 => {
            let (user, pass) = auth
                .ok_or_else(|| DivertError::Socks5("服务端要求账密鉴权但未提供".to_string()))?;
            let u = user.as_bytes();
            let p = pass.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(DivertError::Socks5("SOCKS5 鉴权凭据超长".to_string()));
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
                return Err(DivertError::Socks5("SOCKS5 鉴权被拒绝".to_string()));
            }
            Ok(())
        }
        other => Err(DivertError::Socks5(format!(
            "不支持的 SOCKS5 认证方式: {other:#x}"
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
            return Err(DivertError::Socks5("目标域名超过 255 字节".to_string()));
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
        return Err(DivertError::Socks5(format!(
            "SOCKS5 请求失败，状态码={:#x}",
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
        _ => Err(DivertError::Socks5("无效的 SOCKS5 ATYP".to_string())),
    }
}
