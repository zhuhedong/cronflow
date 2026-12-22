use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant as StdInstant};

use chrono::Utc;
use coreflow_ir::{ConnectionSnapshot, RunningProcessInfo, TrafficTick};
use parking_lot::RwLock;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};

use crate::stack::{
    PacketFiveTuple, Socks5UdpAssociation, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN,
    build_tcp_rst_ip_packet, build_tcp_rst_ip_packet_with_seq_ack, build_udp_ip_packet,
    dial_direct_bound_tcp, dial_direct_bound_udp, dial_socks5_tcp, extract_stream_hostname,
    is_routable_public_vps_ip, is_tun_or_fake_ip_addr, parse_tcp_header, parse_tcp_syn_with_seq,
    parse_udp_datagram,
};
use crate::{DivertError, FlowAction, ProcessFlowRouter};

const TCP_RING_BYTES: usize = 256 * 1024;
const TCP_FLOW_CHANNEL_CAP: usize = 16;
const MAX_TCP_SESSIONS: usize = 2048;
const MAX_UDP_ENDPOINTS: usize = 1024;
const MAX_TX_QUEUE_PACKETS: usize = 4096;
const UDP_SESSION_IDLE_TTL: Duration = Duration::from_secs(60);
const DNS_UDP_IDLE_TTL: Duration = Duration::from_secs(8);
const UDP_GC_INTERVAL: Duration = Duration::from_secs(4);
const UDP_RECV_BUF_BYTES: usize = 16 * 1024;

/// Pluggable process owner resolver (`(local_port, is_tcp) -> Option<RunningProcessInfo>`).
/// In production macOS runs, delegates to Darwin `sysctl pcblist_n`/`libproc`; in tests, accepts deterministic mocks.
pub type ProcessResolverFn = Arc<dyn Fn(u16, bool) -> Option<RunningProcessInfo> + Send + Sync>;

/// Pluggable parent-process resolver (`child_pid -> Option<RunningProcessInfo>`) used when
/// `AppRule.include_child_processes` is enabled.
pub type ParentResolverFn = Arc<dyn Fn(u32) -> Option<RunningProcessInfo> + Send + Sync>;

enum ControlCmd {
    CloseOne {
        conn_id: String,
        reply: oneshot::Sender<bool>,
    },
    CloseAll {
        reply: oneshot::Sender<usize>,
    },
    Reload {
        reply: oneshot::Sender<()>,
    },
}

/// Asynchronous control handle for aborting individual or all active `SmoltcpNetstack` TCP/UDP flows
/// (backing `IpcRequest::ConnClose`, `IpcRequest::ConnCloseAll`, and post-sleep/network-switch flushes).
#[derive(Clone, Debug)]
pub struct NetstackControl {
    tx: mpsc::Sender<ControlCmd>,
}

impl NetstackControl {
    /// Aborts a single active TCP or UDP flow matching `conn_id`. Returns `true` if found and closed.
    pub async fn close_connection(&self, conn_id: &str) -> bool {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(ControlCmd::CloseOne {
                conn_id: conn_id.to_string(),
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return false;
        }
        reply_rx.await.unwrap_or(false)
    }

    /// Aborts all active TCP and UDP flows managed by this netstack. Returns count of closed sessions.
    pub async fn close_all_connections(&self) -> usize {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(ControlCmd::CloseAll { reply: reply_tx })
            .await
            .is_err()
        {
            return 0;
        }
        reply_rx.await.unwrap_or(0)
    }

    /// Immediately reconciles cached UDP NAT bindings, DNS hijack sessions, and stale TCP flows
    /// after an in-place rule, outbound, or `bypass_pids` update.
    pub async fn notify_reload(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(ControlCmd::Reload { reply: reply_tx })
            .await
            .is_ok()
        {
            let _ = reply_rx.await;
        }
    }
}

struct TrackedConnection {
    snapshot: ConnectionSnapshot,
    up_bytes: Arc<AtomicU64>,
    down_bytes: Arc<AtomicU64>,
}

/// Live telemetry collected directly by the `smoltcp` userspace data plane (giving Xray-core full
/// per-app connection visibility and real-time throughput metrics on `utun` / Wintun / TUN).
/// Uses per-connection lock-free atomics so hot-path packet forwarding never takes a write lock.
#[derive(Default)]
pub struct DivertTelemetry {
    total_up: AtomicU64,
    total_down: AtomicU64,
    last_tick_up: AtomicU64,
    last_tick_down: AtomicU64,
    active_connections: RwLock<HashMap<String, TrackedConnection>>,
}

impl DivertTelemetry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn register_connection(&self, snap: ConnectionSnapshot) {
        let up = Arc::new(AtomicU64::new(snap.up_bytes));
        let down = Arc::new(AtomicU64::new(snap.down_bytes));
        self.active_connections.write().insert(
            snap.id.clone(),
            TrackedConnection {
                snapshot: snap,
                up_bytes: up,
                down_bytes: down,
            },
        );
    }

    /// Upgrades `target_host` from a raw IP literal to the extracted TLS SNI or HTTP `Host` domain.
    pub fn update_target_host(&self, conn_id: &str, domain: &str) {
        if domain.is_empty() {
            return;
        }
        if let Some(c) = self.active_connections.write().get_mut(conn_id) {
            c.snapshot.target_host = domain.to_string();
        }
    }

    pub fn add_up_bytes(&self, conn_id: &str, bytes: u64) {
        self.total_up.fetch_add(bytes, Ordering::Relaxed);
        if let Some(c) = self.active_connections.read().get(conn_id) {
            c.up_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn add_down_bytes(&self, conn_id: &str, bytes: u64) {
        self.total_down.fetch_add(bytes, Ordering::Relaxed);
        if let Some(c) = self.active_connections.read().get(conn_id) {
            c.down_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn remove_connection(&self, conn_id: &str) {
        self.active_connections.write().remove(conn_id);
    }

    pub fn clear(&self) {
        self.active_connections.write().clear();
    }

    pub fn snapshot_connections(&self) -> Vec<ConnectionSnapshot> {
        self.active_connections
            .read()
            .values()
            .map(|tracked| {
                let mut snap = tracked.snapshot.clone();
                snap.up_bytes = tracked.up_bytes.load(Ordering::Relaxed);
                snap.down_bytes = tracked.down_bytes.load(Ordering::Relaxed);
                snap
            })
            .collect()
    }

    /// Computes a 1Hz traffic tick using delta bytes since the previous tick.
    pub fn sample_traffic_tick(&self) -> TrafficTick {
        let cur_up = self.total_up.load(Ordering::Relaxed);
        let cur_down = self.total_down.load(Ordering::Relaxed);
        let prev_up = self.last_tick_up.swap(cur_up, Ordering::Relaxed);
        let prev_down = self.last_tick_down.swap(cur_down, Ordering::Relaxed);
        let active_connections = self.active_connections.read().len() as u32;

        TrafficTick {
            up_bytes_per_sec: cur_up.saturating_sub(prev_up),
            down_bytes_per_sec: cur_down.saturating_sub(prev_down),
            total_up_bytes: cur_up,
            total_down_bytes: cur_down,
            active_connections,
            timestamp: Utc::now(),
        }
    }
}

#[derive(Clone)]
pub struct NetstackConfig {
    pub mtu: usize,
    pub outbound_interface: Option<String>,
    pub shared_outbound_interface: Option<Arc<RwLock<Option<String>>>>,
    pub dns_hijack_addr: Option<SocketAddr>,
    pub shared_dns_hijack_addr: Option<Arc<RwLock<Option<SocketAddr>>>>,
    pub bypass_pids: Option<Arc<RwLock<HashSet<u32>>>>,
    pub parent_resolver: Option<ParentResolverFn>,
}

impl fmt::Debug for NetstackConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetstackConfig")
            .field("mtu", &self.mtu)
            .field("outbound_interface", &self.outbound_interface)
            .field("dns_hijack_addr", &self.dns_hijack_addr)
            .field(
                "has_shared_dns_hijack_addr",
                &self.shared_dns_hijack_addr.is_some(),
            )
            .field("has_parent_resolver", &self.parent_resolver.is_some())
            .finish()
    }
}

impl Default for NetstackConfig {
    fn default() -> Self {
        Self {
            mtu: 1500,
            outbound_interface: None,
            shared_outbound_interface: None,
            dns_hijack_addr: None,
            shared_dns_hijack_addr: None,
            bypass_pids: None,
            parent_resolver: None,
        }
    }
}

/// In-memory `smoltcp::phy::Device` operating at `Medium::Ip` (Layer 3) to bridge raw `utun` packets.
pub struct VirtualIpDevice {
    mtu: usize,
    pub rx_queue: VecDeque<Vec<u8>>,
    pub tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
        }
    }
}

pub struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        if self.0.len() < MAX_TX_QUEUE_PACKETS {
            self.0.push_back(buf);
        }
        res
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a>
        = VecRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VecTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= MAX_TX_QUEUE_PACKETS {
            return None;
        }
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Socks5Upstream {
    addr: String,
    port: u16,
    user: String,
    pass: String,
    remote_dns_addr: SocketAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DnsHijackPlan {
    /// Dial a local loopback DNS listener (`127.0.0.1:<port>` / `[::1]:<port>`), falling back to
    /// `socks_fallback` if the loopback listener refuses the connection.
    LocalLoopback {
        loopback_addr: SocketAddr,
        socks_fallback: Option<Socks5Upstream>,
    },
    /// Tunnel the DNS query through a local SOCKS5 upstream (used when `dns_hijack_addr` is a
    /// virtual TUN sentinel such as `198.18.0.1:53` so queries never leak out the physical NIC).
    TunnelSocks5(Socks5Upstream),
}

#[derive(Clone)]
enum TcpUpstreamTarget {
    Flow {
        dst: SocketAddr,
        action: FlowAction,
        outbound_interface: Option<String>,
    },
    DnsHijack(DnsHijackPlan),
}

struct TcpSessionBridge {
    tuple: PacketFiveTuple,
    conn_id: String,
    pid: Option<u32>,
    app_name: String,
    bundle_id: Option<String>,
    exe_path: String,
    active_action: FlowAction,
    was_bypassed: bool,
    to_upstream: Option<mpsc::Sender<Vec<u8>>>,
    from_upstream: mpsc::Receiver<Vec<u8>>,
    pending_tx: VecDeque<(Vec<u8>, usize)>,
    pending_tx_bytes: usize,
    upstream_eof: bool,
    upstream_aborted: Arc<AtomicBool>,
    cancel_tx: watch::Sender<bool>,
    local_eof_notified: bool,
    sniffed_host: bool,
    telemetry_removed: bool,
    created_at: StdInstant,
}

/// Full-Cone UDP NAT key: multiplexes all remote destinations dialed from a single local UDP
/// socket `(src_ip, src_port)` routed to `proxy_port` (`0` for Direct, SOCKS5 port for proxied)
/// over a single OS socket / `Socks5UdpAssociation` (RFC 1928 Full-Cone / Endpoint-Independent Mapping).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpEndpointKey {
    src_ip: IpAddr,
    src_port: u16,
    proxy_port: u16,
}

struct UdpEndpointEntry {
    conn_id: String,
    pid: Option<u32>,
    was_bypassed: bool,
    outbound_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    cancel_tx: watch::Sender<bool>,
    last_active_ms: Arc<AtomicU64>,
    is_dns_only: Arc<AtomicBool>,
}

struct DnsHijackUdpEntry {
    conn_id: String,
    pid: Option<u32>,
    was_bypassed: bool,
    dns_plan: DnsHijackPlan,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    cancel_tx: watch::Sender<bool>,
    last_active_ms: Arc<AtomicU64>,
}

struct ShutdownOnDrop(watch::Sender<bool>);
impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// Complete `smoltcp` TCP + Full-Cone UDP transparent proxy data plane for `utun` / Wintun / TUN.
pub struct SmoltcpNetstack {
    outbound_iface: Arc<RwLock<Option<String>>>,
    dns_hijack_addr: Arc<RwLock<Option<SocketAddr>>>,
    bypass_pids: Arc<RwLock<HashSet<u32>>>,
    router: Arc<ProcessFlowRouter>,
    observed_plan_epoch: u64,
    process_resolver: ProcessResolverFn,
    parent_resolver: ParentResolverFn,
    telemetry: Arc<DivertTelemetry>,
    device: VirtualIpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    epoch: StdInstant,
    tcp_sessions: HashMap<SocketHandle, TcpSessionBridge>,
    active_tcp_tuples: HashMap<PacketFiveTuple, SocketHandle>,
    dirty_handles: HashSet<SocketHandle>,
    backpressured_handles: HashSet<SocketHandle>,
    /// Fast `(src_ip, src_port) -> proxy_port` index so subsequent UDP datagrams from an established
    /// local socket hit its Full-Cone `UdpEndpointEntry` in O(1) without calling `process_resolver`.
    udp_port_binding: HashMap<(IpAddr, u16), u16>,
    udp_endpoints: HashMap<UdpEndpointKey, UdpEndpointEntry>,
    dns_udp_sessions: HashMap<PacketFiveTuple, DnsHijackUdpEntry>,
    control_tx: NetstackControl,
    control_rx: Option<mpsc::Receiver<ControlCmd>>,
    next_conn_seq: u64,
}

impl SmoltcpNetstack {
    pub fn new(
        config: NetstackConfig,
        router: Arc<ProcessFlowRouter>,
        process_resolver: ProcessResolverFn,
        telemetry: Arc<DivertTelemetry>,
    ) -> Self {
        let outbound_iface = config
            .shared_outbound_interface
            .clone()
            .unwrap_or_else(|| Arc::new(RwLock::new(config.outbound_interface.clone())));
        let dns_hijack_addr = config
            .shared_dns_hijack_addr
            .clone()
            .unwrap_or_else(|| Arc::new(RwLock::new(config.dns_hijack_addr)));
        let bypass_pids = config.bypass_pids.clone().unwrap_or_else(|| {
            let mut set = HashSet::new();
            set.insert(std::process::id());
            Arc::new(RwLock::new(set))
        });
        let parent_resolver = config
            .parent_resolver
            .clone()
            .unwrap_or_else(|| Arc::new(crate::macos::lookup_parent_process));
        let observed_plan_epoch = router.plan_epoch();

        let mut device = VirtualIpDevice::new(config.mtu);
        let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        iface_cfg.random_seed = rand::random::<u64>();
        let epoch = StdInstant::now();
        let now = SmolInstant::from_millis(0);

        let mut iface = Interface::new(iface_cfg, &mut device, now);
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 15));
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv6(Ipv6Address::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
                18,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1));
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0xfc00, 0, 0, 0, 0, 0, 0, 1));

        let (ctrl_tx, ctrl_rx) = mpsc::channel(64);

        Self {
            outbound_iface,
            dns_hijack_addr,
            bypass_pids,
            router,
            observed_plan_epoch,
            process_resolver,
            parent_resolver,
            telemetry,
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            epoch,
            tcp_sessions: HashMap::new(),
            active_tcp_tuples: HashMap::new(),
            dirty_handles: HashSet::new(),
            backpressured_handles: HashSet::new(),
            udp_port_binding: HashMap::new(),
            udp_endpoints: HashMap::new(),
            dns_udp_sessions: HashMap::new(),
            control_tx: NetstackControl { tx: ctrl_tx },
            control_rx: Some(ctrl_rx),
            next_conn_seq: 1,
        }
    }

    /// Returns a cloneable control handle capable of aborting individual or all active sessions.
    pub fn control(&self) -> NetstackControl {
        self.control_tx.clone()
    }

    fn current_outbound_interface(&self) -> Option<String> {
        self.outbound_iface.read().clone()
    }

    fn current_dns_hijack_addr(&self) -> Option<SocketAddr> {
        *self.dns_hijack_addr.read()
    }

    fn is_bypassed_pid(&self, pid: Option<u32>) -> bool {
        let Some(p) = pid else {
            return false;
        };
        p == std::process::id() || self.bypass_pids.read().contains(&p)
    }

    fn resolve_flow_action(
        &self,
        pid: Option<u32>,
        bundle_id: Option<&str>,
        app_name: &str,
        exe_path: &str,
    ) -> (FlowAction, bool) {
        if self.is_bypassed_pid(pid) {
            return (FlowAction::Direct, true);
        }
        let parent_fn = &self.parent_resolver;
        let action =
            self.router
                .decide_with_ancestors(pid, bundle_id, app_name, exe_path, |child_pid| {
                    parent_fn(child_pid)
                });
        (action, false)
    }

    /// Resolves how a port-53 DNS query should be handled:
    /// - Loopback `dns_hijack_addr` (`127.0.0.1:<port>` / `[::1]:<port>`) dials loopback directly
    ///   (`iface = None`), with automatic fallback to SOCKS5 if the local DNS port refuses connections.
    /// - Virtual TUN sentinel `dns_hijack_addr` (`198.18.0.1:53` / `198.18.0.0/15`) or non-loopback
    ///   addresses NEVER bind/send out the physical NIC; instead they tunnel safely over the active
    ///   SOCKS5 upstream (`action`, `router.primary_proxy_upstream()`, or `127.0.0.1:mixed_port`).
    fn resolve_dns_hijack(
        &self,
        tuple: &PacketFiveTuple,
        bypassed: bool,
        action: &FlowAction,
    ) -> Option<DnsHijackPlan> {
        if tuple.dst_port != 53 || bypassed {
            return None;
        }
        let dns_addr = self.current_dns_hijack_addr()?;
        let eligible = match action {
            FlowAction::ForwardSocks5 {
                force_dns_hijack: true,
                ..
            } => true,
            FlowAction::Direct if self.router.has_active_proxy_targets() => true,
            _ => false,
        };
        if !eligible {
            return None;
        }

        let remote_dns_addr = if !is_tun_or_fake_ip_addr(tuple.dst_ip)
            && (tuple.dst_ip.is_loopback() || is_routable_public_vps_ip(tuple.dst_ip))
        {
            SocketAddr::new(tuple.dst_ip, 53)
        } else if !is_tun_or_fake_ip_addr(dns_addr.ip()) && is_routable_public_vps_ip(dns_addr.ip())
        {
            dns_addr
        } else if tuple.dst_ip.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)
        } else {
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                53,
            )
        };

        let socks_fallback = match action {
            FlowAction::ForwardSocks5 {
                addr,
                port,
                user,
                pass,
                ..
            } if *port > 0 && !addr.trim().is_empty() => Some(Socks5Upstream {
                addr: addr.clone(),
                port: *port,
                user: user.clone(),
                pass: pass.clone(),
                remote_dns_addr,
            }),
            _ => match self.router.primary_proxy_upstream() {
                Some(FlowAction::ForwardSocks5 {
                    addr,
                    port,
                    user,
                    pass,
                    ..
                }) if port > 0 && !addr.trim().is_empty() => Some(Socks5Upstream {
                    addr,
                    port,
                    user,
                    pass,
                    remote_dns_addr,
                }),
                _ if self.router.mixed_port() > 0 => Some(Socks5Upstream {
                    addr: "127.0.0.1".to_string(),
                    port: self.router.mixed_port(),
                    user: String::new(),
                    pass: String::new(),
                    remote_dns_addr,
                }),
                _ => None,
            },
        };

        if dns_addr.ip().is_loopback() && dns_addr.port() > 0 {
            Some(DnsHijackPlan::LocalLoopback {
                loopback_addr: dns_addr,
                socks_fallback,
            })
        } else {
            socks_fallback.map(DnsHijackPlan::TunnelSocks5)
        }
    }

    fn elapsed_ms_u64(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn smol_now(&self) -> SmolInstant {
        SmolInstant::from_millis(self.elapsed_ms_u64() as i64)
    }

    fn alloc_conn_id(&mut self, prefix: &str) -> String {
        let seq = self.next_conn_seq;
        self.next_conn_seq += 1;
        format!("divert-{prefix}-{seq}")
    }

    fn remove_tcp_session(&mut self, handle: SocketHandle, abort_socket: bool) {
        if abort_socket {
            self.sockets.get_mut::<tcp::Socket>(handle).abort();
        }
        self.dirty_handles.remove(&handle);
        self.backpressured_handles.remove(&handle);
        if let Some(session) = self.tcp_sessions.remove(&handle) {
            let _ = session.cancel_tx.send(true);
            self.active_tcp_tuples.remove(&session.tuple);
            if !session.telemetry_removed {
                self.telemetry.remove_connection(&session.conn_id);
            }
        }
        self.sockets.remove(handle);
    }

    /// Aborts a batch of `smoltcp` TCP sockets, polls the interface once so TCP `RST` packets are
    /// emitted into `self.device.tx_queue` before the socket handles are dropped, and removes session state.
    fn abort_and_remove_tcp_handles(&mut self, handles: &[SocketHandle]) {
        if handles.is_empty() {
            return;
        }
        for &h in handles {
            if self.tcp_sessions.contains_key(&h) {
                self.sockets.get_mut::<tcp::Socket>(h).abort();
            }
        }
        let now = self.smol_now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        for &h in handles {
            self.remove_tcp_session(h, false);
        }
    }

    fn clear_all_udp_bindings(&mut self) -> usize {
        let count = self.udp_endpoints.len() + self.dns_udp_sessions.len();
        for (_, entry) in self.udp_endpoints.drain() {
            let _ = entry.cancel_tx.send(true);
            self.telemetry.remove_connection(&entry.conn_id);
        }
        self.udp_port_binding.clear();
        for (_, entry) in self.dns_udp_sessions.drain() {
            let _ = entry.cancel_tx.send(true);
            self.telemetry.remove_connection(&entry.conn_id);
        }
        count
    }

    /// Reconciles active UDP NAT bindings and TCP sessions when `ProcessFlowRouter` or `bypass_pids`
    /// is reloaded in-place:
    /// 1. Clears `udp_port_binding`, `udp_endpoints`, and `dns_udp_sessions` so QUIC/HTTP3 and UDP
    ///    sockets immediately re-evaluate rules/outbounds on the very next datagram.
    /// 2. Aborts any active TCP session whose resolved route or bypass status changed under the new plan.
    fn reconcile_on_plan_reload(&mut self) {
        self.observed_plan_epoch = self.router.plan_epoch();
        self.clear_all_udp_bindings();

        let mut stale_tcp = Vec::new();
        for (&handle, session) in &self.tcp_sessions {
            let (next_action, next_bypassed) = self.resolve_flow_action(
                session.pid,
                session.bundle_id.as_deref(),
                &session.app_name,
                &session.exe_path,
            );
            if next_bypassed != session.was_bypassed
                || !same_route_target(&session.active_action, &next_action)
            {
                stale_tcp.push(handle);
            }
        }
        self.abort_and_remove_tcp_handles(&stale_tcp);
    }

    fn sync_plan_epoch(&mut self) {
        if self.router.plan_epoch() != self.observed_plan_epoch {
            self.reconcile_on_plan_reload();
        }
    }

    fn evict_oldest_timewait_tcp(&mut self) -> bool {
        let candidate = self
            .tcp_sessions
            .iter()
            .filter(|(h, _)| {
                matches!(
                    self.sockets.get::<tcp::Socket>(**h).state(),
                    tcp::State::TimeWait | tcp::State::Closed
                )
            })
            .min_by_key(|(_, s)| s.created_at)
            .map(|(&h, _)| h);

        if let Some(handle) = candidate {
            self.remove_tcp_session(handle, true);
            true
        } else {
            false
        }
    }

    fn handle_control_cmd(&mut self, cmd: ControlCmd, outbound_tx: &mpsc::Sender<Vec<u8>>) {
        match cmd {
            ControlCmd::CloseOne { conn_id, reply } => {
                let mut closed = false;
                if let Some((&handle, _)) =
                    self.tcp_sessions.iter().find(|(_, s)| s.conn_id == conn_id)
                {
                    self.abort_and_remove_tcp_handles(&[handle]);
                    closed = true;
                }
                if !closed
                    && let Some((&key, _)) = self
                        .udp_endpoints
                        .iter()
                        .find(|(_, e)| e.conn_id == conn_id)
                {
                    if let Some(entry) = self.udp_endpoints.remove(&key) {
                        let _ = entry.cancel_tx.send(true);
                        self.udp_port_binding.remove(&(key.src_ip, key.src_port));
                        self.telemetry.remove_connection(&entry.conn_id);
                    }
                    closed = true;
                }
                if !closed
                    && let Some((&tuple, _)) = self
                        .dns_udp_sessions
                        .iter()
                        .find(|(_, e)| e.conn_id == conn_id)
                {
                    if let Some(entry) = self.dns_udp_sessions.remove(&tuple) {
                        let _ = entry.cancel_tx.send(true);
                        self.telemetry.remove_connection(&entry.conn_id);
                    }
                    closed = true;
                }
                if closed {
                    self.flush_tx_queue(outbound_tx);
                }
                let _ = reply.send(closed);
            }
            ControlCmd::CloseAll { reply } => {
                let handles: Vec<SocketHandle> = self.tcp_sessions.keys().copied().collect();
                let mut count = handles.len();
                self.abort_and_remove_tcp_handles(&handles);
                count += self.clear_all_udp_bindings();
                self.flush_tx_queue(outbound_tx);
                let _ = reply.send(count);
            }
            ControlCmd::Reload { reply } => {
                self.reconcile_on_plan_reload();
                self.flush_tx_queue(outbound_tx);
                let _ = reply.send(());
            }
        }
    }

    fn next_poll_sleep(&mut self) -> Duration {
        if !self.device.tx_queue.is_empty() {
            return Duration::from_millis(5);
        }
        if self.tcp_sessions.is_empty() {
            return if self.udp_endpoints.is_empty() && self.dns_udp_sessions.is_empty() {
                Duration::from_secs(3600)
            } else {
                UDP_GC_INTERVAL
            };
        }
        let backpressured = !self.backpressured_handles.is_empty();
        let cap_ms: u64 = if backpressured { 50 } else { 1000 };
        let now = self.smol_now();
        let ms = self
            .iface
            .poll_delay(now, &self.sockets)
            .map(|d| d.total_millis())
            .unwrap_or(cap_ms)
            .clamp(1, cap_ms);
        Duration::from_millis(ms)
    }

    /// Runs the full asynchronous `utun` packet loop until `inbound_rx` closes or the task is aborted.
    pub async fn run_loop(
        mut self,
        mut inbound_rx: mpsc::Receiver<Vec<u8>>,
        outbound_tx: mpsc::Sender<Vec<u8>>,
    ) {
        let (wake_tx, mut wake_rx) = mpsc::channel::<SocketHandle>(1024);
        let wake_overflow = Arc::new(AtomicBool::new(false));
        let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<Vec<u8>>(512);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let _shutdown_guard = ShutdownOnDrop(shutdown_tx);
        let mut control_rx = self.control_rx.take().unwrap_or_else(|| mpsc::channel(1).1);

        let mut last_gc = StdInstant::now();

        loop {
            let poll_wait = self.next_poll_sleep();
            tokio::select! {
                maybe_pkt = inbound_rx.recv() => {
                    let Some(pkt) = maybe_pkt else {
                        break;
                    };
                    self.ingest_ip_packet(pkt, &wake_tx, &wake_overflow, &udp_reply_tx, &shutdown_rx);
                    // Drain up to 64 queued packets before a single consolidated `iface.poll`!
                    for _ in 0..64 {
                        match inbound_rx.try_recv() {
                            Ok(next_pkt) => self.ingest_ip_packet(
                                next_pkt,
                                &wake_tx,
                                &wake_overflow,
                                &udp_reply_tx,
                                &shutdown_rx,
                            ),
                            Err(_) => break,
                        }
                    }
                    self.poll_and_pump(&outbound_tx, false);
                }
                Some(reply_pkt) = udp_reply_rx.recv() => {
                    match outbound_tx.try_send(reply_pkt) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(pkt)) => {
                            if self.device.tx_queue.len() < MAX_TX_QUEUE_PACKETS {
                                self.device.tx_queue.push_back(pkt);
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                Some(first_handle) = wake_rx.recv() => {
                    self.dirty_handles.insert(first_handle);
                    while let Ok(h) = wake_rx.try_recv() {
                        self.dirty_handles.insert(h);
                    }
                    let poll_all = wake_overflow.swap(false, Ordering::AcqRel);
                    self.poll_and_pump(&outbound_tx, poll_all);
                }
                Some(cmd) = control_rx.recv() => {
                    self.handle_control_cmd(cmd, &outbound_tx);
                }
                _ = tokio::time::sleep(poll_wait) => {
                    self.poll_and_pump(&outbound_tx, true);
                }
            }
            if last_gc.elapsed() >= UDP_GC_INTERVAL {
                self.gc_idle_udp_sessions();
                last_gc = StdInstant::now();
            }
        }
        self.telemetry.clear();
    }

    /// Classifies an inbound raw IP packet from `utun` (TCP -> `smoltcp`, UDP -> Full-Cone NAT / SOCKS5 UDP relay).
    fn ingest_ip_packet(
        &mut self,
        packet: Vec<u8>,
        wake_tx: &mpsc::Sender<SocketHandle>,
        wake_overflow: &Arc<AtomicBool>,
        udp_reply_tx: &mpsc::Sender<Vec<u8>>,
        shutdown_rx: &watch::Receiver<bool>,
    ) {
        self.sync_plan_epoch();

        // 1. Handle UDP datagrams directly (Full-Cone SOCKS5 UDP ASSOCIATE + IP_BOUND_IF Direct + 8s DNS hijack)
        if let Some((tuple, payload)) = parse_udp_datagram(&packet) {
            self.handle_udp_packet(tuple, payload, udp_reply_tx, shutdown_rx);
            return;
        }

        // 2. Handle new TCP SYN -> allocate per-flow `smoltcp` listening socket bound to original dst_ip:dst_port
        let mut newly_added_handle: Option<SocketHandle> = None;
        if let Some((tuple, syn_seq)) = parse_tcp_syn_with_seq(&packet) {
            // Allow replacing an existing TimeWait/Closed socket on fast ephemeral port reuse.
            if let Some(&existing_handle) = self.active_tcp_tuples.get(&tuple) {
                let stale = matches!(
                    self.sockets.get::<tcp::Socket>(existing_handle).state(),
                    tcp::State::TimeWait | tcp::State::Closed
                );
                if stale {
                    self.remove_tcp_session(existing_handle, true);
                } else {
                    self.dirty_handles.insert(existing_handle);
                }
            }

            if !self.active_tcp_tuples.contains_key(&tuple) {
                if self.tcp_sessions.len() >= MAX_TCP_SESSIONS && !self.evict_oldest_timewait_tcp()
                {
                    tracing::warn!(
                        "smoltcp TCP session limit ({MAX_TCP_SESSIONS}) reached; dropping SYN"
                    );
                    return;
                }

                let proc_info = (self.process_resolver)(tuple.src_port, true);
                let (pid, app_name, bundle_id, exe_path) = match proc_info {
                    Some(p) => (Some(p.pid), p.name, p.bundle_id, p.executable_path),
                    None => (None, "unknown".to_string(), None, String::new()),
                };

                let (action, bypassed) =
                    self.resolve_flow_action(pid, bundle_id.as_deref(), &app_name, &exe_path);

                // Emit immediate TCP RST+ACK when blocked by AppRule so local apps fail fast (<1ms) instead of hanging!
                if matches!(action, FlowAction::Block) {
                    tracing::debug!(
                        app = %app_name,
                        dst = %tuple.dst_ip,
                        port = tuple.dst_port,
                        "Rejected TCP SYN with RST by AppRule"
                    );
                    if self.device.tx_queue.len() < MAX_TX_QUEUE_PACKETS
                        && let Some(rst_pkt) = build_tcp_rst_ip_packet(
                            tuple.dst_ip,
                            tuple.dst_port,
                            tuple.src_ip,
                            tuple.src_port,
                            syn_seq.wrapping_add(1),
                        )
                    {
                        self.device.tx_queue.push_back(rst_pkt);
                    }
                    return;
                }

                let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RING_BYTES]);
                let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RING_BYTES]);
                let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
                sock.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
                sock.set_nagle_enabled(false);

                let listen_ep = IpListenEndpoint {
                    addr: Some(to_smol_ip(tuple.dst_ip)),
                    port: tuple.dst_port,
                };
                if let Err(err) = sock.listen(listen_ep) {
                    tracing::warn!("smoltcp socket listen failed for {tuple:?}: {err}");
                    return;
                }

                let handle = self.sockets.add(sock);
                let conn_id = self.alloc_conn_id("tcp");
                let (to_up_tx, to_up_rx) = mpsc::channel::<Vec<u8>>(TCP_FLOW_CHANNEL_CAP);
                let (from_up_tx, from_up_rx) = mpsc::channel::<Vec<u8>>(TCP_FLOW_CHANNEL_CAP);
                let upstream_aborted = Arc::new(AtomicBool::new(false));
                let (cancel_tx, cancel_rx) = watch::channel(false);

                // Honor force_dns_hijack + OS resolver DNS hijack for TCP port 53 without leaking
                // virtual TUN/Fake-IP sentinel addresses onto the physical NIC.
                let upstream_target =
                    if let Some(dns_plan) = self.resolve_dns_hijack(&tuple, bypassed, &action) {
                        TcpUpstreamTarget::DnsHijack(dns_plan)
                    } else {
                        TcpUpstreamTarget::Flow {
                            dst: SocketAddr::new(tuple.dst_ip, tuple.dst_port),
                            action: action.clone(),
                            outbound_interface: self.current_outbound_interface(),
                        }
                    };

                let (matched_rule, outbound_label) = match &action {
                    FlowAction::Direct => ("DIRECT".to_string(), "direct".to_string()),
                    FlowAction::Block => ("BLOCK".to_string(), "block".to_string()),
                    FlowAction::ForwardSocks5 {
                        matched_rule,
                        outbound_label,
                        ..
                    } => (matched_rule.clone(), outbound_label.clone()),
                };

                self.telemetry.register_connection(ConnectionSnapshot {
                    id: conn_id.clone(),
                    pid,
                    app_name: app_name.clone(),
                    bundle_id: bundle_id.clone(),
                    network: "tcp".to_string(),
                    target_host: tuple.dst_ip.to_string(),
                    target_port: tuple.dst_port,
                    matched_rule,
                    outbound_label,
                    capture_mode: "utun+smoltcp".to_string(),
                    up_bytes: 0,
                    down_bytes: 0,
                    started_at: Utc::now(),
                });

                self.tcp_sessions.insert(
                    handle,
                    TcpSessionBridge {
                        tuple,
                        conn_id: conn_id.clone(),
                        pid,
                        app_name,
                        bundle_id,
                        exe_path,
                        active_action: action,
                        was_bypassed: bypassed,
                        to_upstream: Some(to_up_tx),
                        from_upstream: from_up_rx,
                        pending_tx: VecDeque::new(),
                        pending_tx_bytes: 0,
                        upstream_eof: false,
                        upstream_aborted: Arc::clone(&upstream_aborted),
                        cancel_tx,
                        local_eof_notified: false,
                        sniffed_host: false,
                        telemetry_removed: false,
                        created_at: StdInstant::now(),
                    },
                );
                self.active_tcp_tuples.insert(tuple, handle);
                self.dirty_handles.insert(handle);
                newly_added_handle = Some(handle);

                spawn_tcp_upstream_relay(
                    handle,
                    conn_id,
                    upstream_target,
                    to_up_rx,
                    from_up_tx,
                    wake_tx.clone(),
                    Arc::clone(wake_overflow),
                    upstream_aborted,
                    Arc::clone(&self.telemetry),
                    cancel_rx,
                    shutdown_rx.clone(),
                );
            }
        } else if let Some(tcp_hdr) = parse_tcp_header(&packet) {
            if let Some(&handle) = self.active_tcp_tuples.get(&tcp_hdr.tuple) {
                self.dirty_handles.insert(handle);
            } else {
                // Unknown TCP flow with no active entry in `tcp_sessions` (e.g. a pre-TUN socket
                // such as WeChat's keepalive/request `ACK` or `PSH+ACK` opened before TUN started).
                // Never reply `RST` to an incoming `RST`; for non-`SYN` / non-`RST` segments,
                // emit an immediate RFC 793 TCP `RST` back to TUN so the app reconnects in <1ms!
                if (tcp_hdr.flags & TCP_FLAG_RST) != 0 {
                    return;
                }
                if (tcp_hdr.flags & TCP_FLAG_SYN) == 0 {
                    let src_ip = tcp_hdr.tuple.src_ip;
                    let dst_ip = tcp_hdr.tuple.dst_ip;
                    if !src_ip.is_unspecified()
                        && !src_ip.is_multicast()
                        && !dst_ip.is_unspecified()
                        && !dst_ip.is_multicast()
                        && self.device.tx_queue.len() < MAX_TX_QUEUE_PACKETS
                    {
                        let (rst_seq, rst_ack) = if (tcp_hdr.flags & TCP_FLAG_ACK) != 0 {
                            (tcp_hdr.ack_num, None)
                        } else {
                            let seg_len = (tcp_hdr.payload_len as u32)
                                .wrapping_add(u32::from((tcp_hdr.flags & TCP_FLAG_FIN) != 0));
                            (0, Some(tcp_hdr.seq_num.wrapping_add(seg_len)))
                        };
                        if let Some(rst_pkt) = build_tcp_rst_ip_packet_with_seq_ack(
                            dst_ip,
                            tcp_hdr.tuple.dst_port,
                            src_ip,
                            tcp_hdr.tuple.src_port,
                            rst_seq,
                            rst_ack,
                        ) {
                            self.device.tx_queue.push_back(rst_pkt);
                        }
                    }
                    return;
                }
            }
        }

        self.device.rx_queue.push_back(packet);

        // Poll immediately ONLY when a brand-new listening socket was just added so its SYN
        // transitions out of `Listen` before another SYN to the same dst_ip:dst_port arrives;
        // all regular TCP segments are batch-polled once in `poll_and_pump`!
        if let Some(handle) = newly_added_handle {
            let now = self.smol_now();
            self.iface.poll(now, &mut self.device, &mut self.sockets);
            if self.sockets.get::<tcp::Socket>(handle).state() == tcp::State::Listen {
                self.remove_tcp_session(handle, true);
            }
        }
    }

    fn poll_and_pump(&mut self, outbound_tx: &mpsc::Sender<Vec<u8>>, poll_all: bool) {
        self.sync_plan_epoch();
        let now = self.smol_now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);

        let handles: Vec<SocketHandle> = if poll_all {
            self.dirty_handles.clear();
            self.tcp_sessions.keys().copied().collect()
        } else {
            let mut set = std::mem::take(&mut self.dirty_handles);
            for &bp in &self.backpressured_handles {
                set.insert(bp);
            }
            set.into_iter().collect()
        };

        let mut to_remove = Vec::new();

        for handle in handles {
            let Some(session) = self.tcp_sessions.get_mut(&handle) else {
                self.backpressured_handles.remove(&handle);
                continue;
            };
            let sock = self.sockets.get_mut::<tcp::Socket>(handle);

            // 1. Read reassembled TCP bytes directly from smoltcp ring -> send to upstream relay
            while sock.can_recv() {
                let Some(tx) = &session.to_upstream else {
                    break;
                };
                if tx.capacity() == 0 {
                    break;
                }
                let recv_res = sock.recv(|data| {
                    let take = data.len().min(32 * 1024);
                    (take, data[..take].to_vec())
                });
                match recv_res {
                    Ok(chunk) if !chunk.is_empty() => {
                        if !session.sniffed_host {
                            session.sniffed_host = true;
                            if let Some(host) = extract_stream_hostname(&chunk) {
                                self.telemetry.update_target_host(&session.conn_id, &host);
                            }
                        }
                        self.telemetry
                            .add_up_bytes(&session.conn_id, chunk.len() as u64);
                        if tx.try_send(chunk).is_err() {
                            session.to_upstream = None;
                            break;
                        }
                    }
                    _ => break,
                }
            }

            // Detect peer FIN only after handshake and once recv_queue is drained
            let peer_closed = matches!(
                sock.state(),
                tcp::State::CloseWait
                    | tcp::State::LastAck
                    | tcp::State::Closing
                    | tcp::State::TimeWait
                    | tcp::State::Closed
            );
            if peer_closed && sock.recv_queue() == 0 && !session.local_eof_notified {
                session.local_eof_notified = true;
                session.to_upstream = None;
            }

            // Remove TimeWait flows from live telemetry immediately so UI doesn't display ghost connections
            if sock.state() == tcp::State::TimeWait && !session.telemetry_removed {
                session.telemetry_removed = true;
                self.telemetry.remove_connection(&session.conn_id);
            }

            // 2. Drain upstream response chunks -> send directly into smoltcp TX buffer without intermediate copy
            while session.pending_tx_bytes < TCP_RING_BYTES {
                match session.from_upstream.try_recv() {
                    Ok(chunk) if !chunk.is_empty() => {
                        session.pending_tx_bytes += chunk.len();
                        session.pending_tx.push_back((chunk, 0));
                    }
                    Ok(_) => {}
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        session.upstream_eof = true;
                        break;
                    }
                }
            }

            while sock.can_send() {
                let Some((chunk, offset)) = session.pending_tx.front_mut() else {
                    break;
                };
                let slice = &chunk[*offset..];
                if slice.is_empty() {
                    session.pending_tx.pop_front();
                    continue;
                }
                match sock.send_slice(slice) {
                    Ok(sent) if sent > 0 => {
                        *offset += sent;
                        session.pending_tx_bytes = session.pending_tx_bytes.saturating_sub(sent);
                        self.telemetry.add_down_bytes(&session.conn_id, sent as u64);
                        if *offset >= chunk.len() {
                            session.pending_tx.pop_front();
                        }
                    }
                    _ => break,
                }
            }

            // Reap sockets stuck in Listen or aborted upstream
            if sock.state() == tcp::State::Listen
                && session.created_at.elapsed() > Duration::from_secs(3)
            {
                sock.abort();
                to_remove.push(handle);
                continue;
            }

            if session.upstream_aborted.load(Ordering::Relaxed) && session.pending_tx.is_empty() {
                sock.abort();
                to_remove.push(handle);
                continue;
            }

            // Close smoltcp TX half once upstream finished and all buffered bytes flushed
            if session.upstream_eof && session.pending_tx.is_empty() {
                if sock.may_send() {
                    sock.close();
                } else if sock.state() == tcp::State::SynReceived {
                    sock.abort();
                }
            }

            if sock.state() == tcp::State::Closed {
                to_remove.push(handle);
                continue;
            }

            let is_bp = !session.pending_tx.is_empty()
                || (sock.can_recv()
                    && session
                        .to_upstream
                        .as_ref()
                        .is_some_and(|tx| tx.capacity() == 0));
            if is_bp {
                self.backpressured_handles.insert(handle);
            } else {
                self.backpressured_handles.remove(&handle);
            }
        }

        // Poll egress once more after pumping socket buffers
        let now2 = self.smol_now();
        self.iface.poll(now2, &mut self.device, &mut self.sockets);

        for handle in to_remove {
            self.remove_tcp_session(handle, false);
        }

        self.flush_tx_queue(outbound_tx);
    }

    fn flush_tx_queue(&mut self, outbound_tx: &mpsc::Sender<Vec<u8>>) {
        while let Some(pkt) = self.device.tx_queue.pop_front() {
            match outbound_tx.try_send(pkt) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(returned_pkt)) => {
                    self.device.tx_queue.push_front(returned_pkt);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            }
        }
    }

    fn handle_udp_packet(
        &mut self,
        tuple: PacketFiveTuple,
        payload: Vec<u8>,
        udp_reply_tx: &mpsc::Sender<Vec<u8>>,
        shutdown_rx: &watch::Receiver<bool>,
    ) {
        let now_ms = self.elapsed_ms_u64();
        let payload_len = payload.len() as u64;

        // 1. Fast-path check for active port-53 DNS hijack flow (8s short idle TTL)
        let payload = if tuple.dst_port == 53
            && let Some(dns_entry) = self.dns_udp_sessions.get(&tuple)
        {
            if self.is_bypassed_pid(dns_entry.pid) != dns_entry.was_bypassed {
                if let Some(stale) = self.dns_udp_sessions.remove(&tuple) {
                    let _ = stale.cancel_tx.send(true);
                    self.telemetry.remove_connection(&stale.conn_id);
                }
                payload
            } else {
                dns_entry.last_active_ms.store(now_ms, Ordering::Relaxed);
                let _ = &dns_entry.dns_plan;
                match dns_entry.outbound_tx.try_send(payload) {
                    Ok(()) => {
                        self.telemetry.add_up_bytes(&dns_entry.conn_id, payload_len);
                        return;
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => return,
                    Err(mpsc::error::TrySendError::Closed(recovered)) => {
                        let conn_id = dns_entry.conn_id.clone();
                        self.dns_udp_sessions.remove(&tuple);
                        self.telemetry.remove_connection(&conn_id);
                        recovered
                    }
                }
            }
        } else {
            payload
        };

        // 2. Fast-path Full-Cone check for already-bound `(src_ip, src_port)` (for non-DNS or non-hijacked flows)
        let payload = if tuple.dst_port != 53
            && let Some(&proxy_port) = self.udp_port_binding.get(&(tuple.src_ip, tuple.src_port))
        {
            let key = UdpEndpointKey {
                src_ip: tuple.src_ip,
                src_port: tuple.src_port,
                proxy_port,
            };
            if let Some(ep) = self.udp_endpoints.get(&key) {
                if self.is_bypassed_pid(ep.pid) != ep.was_bypassed {
                    if let Some(stale) = self.udp_endpoints.remove(&key) {
                        let _ = stale.cancel_tx.send(true);
                        self.telemetry.remove_connection(&stale.conn_id);
                    }
                    self.udp_port_binding
                        .remove(&(tuple.src_ip, tuple.src_port));
                    payload
                } else {
                    ep.last_active_ms.store(now_ms, Ordering::Relaxed);
                    ep.is_dns_only.store(false, Ordering::Relaxed);
                    let dst = SocketAddr::new(tuple.dst_ip, tuple.dst_port);
                    match ep.outbound_tx.try_send((dst, payload)) {
                        Ok(()) => {
                            self.telemetry.add_up_bytes(&ep.conn_id, payload_len);
                            return;
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => return,
                        Err(mpsc::error::TrySendError::Closed((_, recovered))) => {
                            let conn_id = ep.conn_id.clone();
                            self.udp_endpoints.remove(&key);
                            self.udp_port_binding
                                .remove(&(tuple.src_ip, tuple.src_port));
                            self.telemetry.remove_connection(&conn_id);
                            recovered
                        }
                    }
                }
            } else {
                self.udp_port_binding
                    .remove(&(tuple.src_ip, tuple.src_port));
                payload
            }
        } else {
            payload
        };

        // 3. Attribute local socket to owning process & evaluate router
        let proc_info = (self.process_resolver)(tuple.src_port, false);
        let (pid, app_name, bundle_id, exe_path) = match proc_info {
            Some(p) => (Some(p.pid), p.name, p.bundle_id, p.executable_path),
            None => (None, "unknown".to_string(), None, String::new()),
        };

        let (action, bypassed) =
            self.resolve_flow_action(pid, bundle_id.as_deref(), &app_name, &exe_path);
        if matches!(action, FlowAction::Block) {
            return;
        }

        // 4. Dedicated 8s-TTL local DNS hijack path when port 53 should be intercepted
        if let Some(dns_plan) = self.resolve_dns_hijack(&tuple, bypassed, &action) {
            if self.dns_udp_sessions.len() + self.udp_endpoints.len() >= MAX_UDP_ENDPOINTS {
                self.gc_idle_udp_sessions();
                if self.dns_udp_sessions.len() + self.udp_endpoints.len() >= MAX_UDP_ENDPOINTS {
                    tracing::warn!(
                        "smoltcp UDP endpoint limit ({MAX_UDP_ENDPOINTS}) reached; dropping DNS datagram"
                    );
                    return;
                }
            }
            let conn_id = self.alloc_conn_id("dns");
            let (matched_rule, outbound_label) = match &action {
                FlowAction::ForwardSocks5 {
                    matched_rule,
                    outbound_label,
                    ..
                } => (matched_rule.clone(), outbound_label.clone()),
                _ => ("DNS-HIJACK".to_string(), "dns".to_string()),
            };
            self.telemetry.register_connection(ConnectionSnapshot {
                id: conn_id.clone(),
                pid,
                app_name,
                bundle_id,
                network: "udp".to_string(),
                target_host: tuple.dst_ip.to_string(),
                target_port: 53,
                matched_rule,
                outbound_label,
                capture_mode: "utun+smoltcp".to_string(),
                up_bytes: payload_len,
                down_bytes: 0,
                started_at: Utc::now(),
            });

            let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
            let _ = tx.try_send(payload);
            let last_active_ms = Arc::new(AtomicU64::new(now_ms));
            let (cancel_tx, cancel_rx) = watch::channel(false);

            self.dns_udp_sessions.insert(
                tuple,
                DnsHijackUdpEntry {
                    conn_id: conn_id.clone(),
                    pid,
                    was_bypassed: bypassed,
                    dns_plan: dns_plan.clone(),
                    outbound_tx: tx,
                    cancel_tx,
                    last_active_ms: Arc::clone(&last_active_ms),
                },
            );

            spawn_dns_hijack_udp_relay(
                conn_id,
                tuple,
                dns_plan,
                rx,
                udp_reply_tx.clone(),
                Arc::clone(&self.telemetry),
                self.epoch,
                last_active_ms,
                cancel_rx,
                shutdown_rx.clone(),
            );
            return;
        }

        // 5. Full-Cone `(src_ip, src_port, proxy_port)` multiplexed UDP endpoint
        if matches!(action, FlowAction::Direct) && is_tun_or_fake_ip_addr(tuple.dst_ip) {
            tracing::debug!(
                dst = %tuple.dst_ip,
                port = tuple.dst_port,
                "Dropping Direct UDP datagram addressed to virtual TUN/Fake-IP range"
            );
            return;
        }
        let proxy_port = match &action {
            FlowAction::ForwardSocks5 { port, .. } => *port,
            _ => 0,
        };
        let key = UdpEndpointKey {
            src_ip: tuple.src_ip,
            src_port: tuple.src_port,
            proxy_port,
        };
        let dst = SocketAddr::new(tuple.dst_ip, tuple.dst_port);

        if let Some(existing) = self.udp_endpoints.get(&key) {
            existing.last_active_ms.store(now_ms, Ordering::Relaxed);
            if tuple.dst_port != 53 {
                existing.is_dns_only.store(false, Ordering::Relaxed);
            }
            if existing.outbound_tx.try_send((dst, payload)).is_ok() {
                self.telemetry.add_up_bytes(&existing.conn_id, payload_len);
            }
            return;
        }

        if self.dns_udp_sessions.len() + self.udp_endpoints.len() >= MAX_UDP_ENDPOINTS {
            self.gc_idle_udp_sessions();
            if self.dns_udp_sessions.len() + self.udp_endpoints.len() >= MAX_UDP_ENDPOINTS {
                tracing::warn!(
                    "smoltcp UDP endpoint limit ({MAX_UDP_ENDPOINTS}) reached; dropping datagram"
                );
                return;
            }
        }

        let conn_id = self.alloc_conn_id("udp");
        let (matched_rule, outbound_label) = match &action {
            FlowAction::Direct => ("DIRECT".to_string(), "direct".to_string()),
            FlowAction::Block => ("BLOCK".to_string(), "block".to_string()),
            FlowAction::ForwardSocks5 {
                matched_rule,
                outbound_label,
                ..
            } => (matched_rule.clone(), outbound_label.clone()),
        };

        self.telemetry.register_connection(ConnectionSnapshot {
            id: conn_id.clone(),
            pid,
            app_name,
            bundle_id,
            network: "udp".to_string(),
            target_host: tuple.dst_ip.to_string(),
            target_port: tuple.dst_port,
            matched_rule,
            outbound_label,
            capture_mode: "utun+smoltcp".to_string(),
            up_bytes: payload_len,
            down_bytes: 0,
            started_at: Utc::now(),
        });

        let (tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(64);
        let _ = tx.try_send((dst, payload));
        let last_active_ms = Arc::new(AtomicU64::new(now_ms));
        let is_dns_only = Arc::new(AtomicBool::new(tuple.dst_port == 53));
        let (cancel_tx, cancel_rx) = watch::channel(false);

        self.udp_port_binding
            .insert((tuple.src_ip, tuple.src_port), proxy_port);
        self.udp_endpoints.insert(
            key,
            UdpEndpointEntry {
                conn_id: conn_id.clone(),
                pid,
                was_bypassed: bypassed,
                outbound_tx: tx,
                cancel_tx,
                last_active_ms: Arc::clone(&last_active_ms),
                is_dns_only: Arc::clone(&is_dns_only),
            },
        );

        let relay_iface = self.current_outbound_interface();
        spawn_full_cone_udp_relay(
            conn_id,
            key,
            action,
            relay_iface,
            rx,
            udp_reply_tx.clone(),
            Arc::clone(&self.telemetry),
            self.epoch,
            last_active_ms,
            is_dns_only,
            cancel_rx,
            shutdown_rx.clone(),
        );
    }

    fn gc_idle_udp_sessions(&mut self) {
        let now_ms = self.elapsed_ms_u64();
        let udp_ttl_ms = UDP_SESSION_IDLE_TTL.as_millis() as u64;
        let dns_ttl_ms = DNS_UDP_IDLE_TTL.as_millis() as u64;

        let expired_dns: Vec<PacketFiveTuple> = self
            .dns_udp_sessions
            .iter()
            .filter(|(_, e)| {
                e.outbound_tx.is_closed()
                    || now_ms.saturating_sub(e.last_active_ms.load(Ordering::Relaxed)) > dns_ttl_ms
            })
            .map(|(k, _)| *k)
            .collect();
        for k in expired_dns {
            if let Some(entry) = self.dns_udp_sessions.remove(&k) {
                let _ = entry.cancel_tx.send(true);
                self.telemetry.remove_connection(&entry.conn_id);
            }
        }

        let expired_eps: Vec<UdpEndpointKey> = self
            .udp_endpoints
            .iter()
            .filter(|(_, e)| {
                let ttl = if e.is_dns_only.load(Ordering::Relaxed) {
                    dns_ttl_ms
                } else {
                    udp_ttl_ms
                };
                e.outbound_tx.is_closed()
                    || now_ms.saturating_sub(e.last_active_ms.load(Ordering::Relaxed)) > ttl
            })
            .map(|(k, _)| *k)
            .collect();
        for key in expired_eps {
            if let Some(entry) = self.udp_endpoints.remove(&key) {
                let _ = entry.cancel_tx.send(true);
                self.udp_port_binding.remove(&(key.src_ip, key.src_port));
                self.telemetry.remove_connection(&entry.conn_id);
            }
        }
    }
}

fn notify_handle(
    wake_tx: &mpsc::Sender<SocketHandle>,
    wake_overflow: &AtomicBool,
    handle: SocketHandle,
) {
    if wake_tx.try_send(handle).is_err() {
        wake_overflow.store(true, Ordering::Release);
    }
}

fn same_route_target(a: &FlowAction, b: &FlowAction) -> bool {
    match (a, b) {
        (FlowAction::Direct, FlowAction::Direct) | (FlowAction::Block, FlowAction::Block) => true,
        (
            FlowAction::ForwardSocks5 {
                addr: a_addr,
                port: a_port,
                user: a_user,
                pass: a_pass,
                force_dns_hijack: a_dns,
                ..
            },
            FlowAction::ForwardSocks5 {
                addr: b_addr,
                port: b_port,
                user: b_user,
                pass: b_pass,
                force_dns_hijack: b_dns,
                ..
            },
        ) => {
            a_addr == b_addr
                && a_port == b_port
                && a_user == b_user
                && a_pass == b_pass
                && a_dns == b_dns
        }
        _ => false,
    }
}

async fn dial_socks5_upstream_tcp(socks: &Socks5Upstream) -> crate::Result<tokio::net::TcpStream> {
    let auth = if socks.user.is_empty() {
        None
    } else {
        Some((socks.user.as_str(), socks.pass.as_str()))
    };
    dial_socks5_tcp(
        &socks.addr,
        socks.port,
        auth,
        &socks.remote_dns_addr.ip().to_string(),
        socks.remote_dns_addr.port(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
fn spawn_tcp_upstream_relay(
    handle: SocketHandle,
    conn_id: String,
    target: TcpUpstreamTarget,
    mut to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    from_upstream_tx: mpsc::Sender<Vec<u8>>,
    wake_tx: mpsc::Sender<SocketHandle>,
    wake_overflow: Arc<AtomicBool>,
    upstream_aborted: Arc<AtomicBool>,
    telemetry: Arc<DivertTelemetry>,
    mut cancel_rx: watch::Receiver<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let dial_fut = async {
            match target {
                TcpUpstreamTarget::Flow {
                    dst,
                    action,
                    outbound_interface,
                } => match action {
                    FlowAction::Direct => {
                        dial_direct_bound_tcp(dst, outbound_interface.as_deref()).await
                    }
                    FlowAction::ForwardSocks5 {
                        addr,
                        port,
                        user,
                        pass,
                        ..
                    } => {
                        let auth = if user.is_empty() {
                            None
                        } else {
                            Some((user.as_str(), pass.as_str()))
                        };
                        dial_socks5_tcp(&addr, port, auth, &dst.ip().to_string(), dst.port()).await
                    }
                    FlowAction::Block => Err(DivertError::Socks5("blocked".to_string())),
                },
                TcpUpstreamTarget::DnsHijack(DnsHijackPlan::LocalLoopback {
                    loopback_addr,
                    socks_fallback,
                }) => match dial_direct_bound_tcp(loopback_addr, None).await {
                    Ok(s) => Ok(s),
                    Err(e) => {
                        if let Some(socks) = socks_fallback {
                            dial_socks5_upstream_tcp(&socks).await
                        } else {
                            Err(e)
                        }
                    }
                },
                TcpUpstreamTarget::DnsHijack(DnsHijackPlan::TunnelSocks5(socks)) => {
                    dial_socks5_upstream_tcp(&socks).await
                }
            }
        };

        let upstream = tokio::select! {
            res = dial_fut => res,
            _ = cancel_rx.changed() => {
                telemetry.remove_connection(&conn_id);
                return;
            }
            _ = shutdown_rx.changed() => {
                telemetry.remove_connection(&conn_id);
                return;
            }
        };

        let Ok(stream) = upstream else {
            upstream_aborted.store(true, Ordering::Relaxed);
            notify_handle(&wake_tx, &wake_overflow, handle);
            telemetry.remove_connection(&conn_id);
            return;
        };

        let (mut reader, mut writer) = stream.into_split();

        let wake_writer = wake_tx.clone();
        let overflow_writer = Arc::clone(&wake_overflow);
        let abort_writer = Arc::clone(&upstream_aborted);
        let mut cancel_w = cancel_rx.clone();
        let mut shutdown_w = shutdown_rx.clone();
        let write_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_chunk = to_upstream_rx.recv() => {
                        let Some(chunk) = maybe_chunk else { break; };
                        if writer.write_all(&chunk).await.is_err() {
                            abort_writer.store(true, Ordering::Relaxed);
                            notify_handle(&wake_writer, &overflow_writer, handle);
                            return;
                        }
                        notify_handle(&wake_writer, &overflow_writer, handle);
                    }
                    _ = cancel_w.changed() => {
                        return;
                    }
                    _ = shutdown_w.changed() => {
                        return;
                    }
                }
            }
            let _ = writer.shutdown().await;
        });

        let mut buf = vec![0u8; 32 * 1024];
        loop {
            tokio::select! {
                res = reader.read(&mut buf) => {
                    match res {
                        Ok(0) => break,
                        Err(_) => {
                            upstream_aborted.store(true, Ordering::Relaxed);
                            break;
                        }
                        Ok(n) => {
                            if from_upstream_tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                            notify_handle(&wake_tx, &wake_overflow, handle);
                        }
                    }
                }
                _ = cancel_rx.changed() => {
                    break;
                }
                _ = shutdown_rx.changed() => {
                    break;
                }
            }
        }

        drop(from_upstream_tx);
        notify_handle(&wake_tx, &wake_overflow, handle);
        let _ = write_task.await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_socks5_dns_udp_loop(
    conn_id: &str,
    tuple: PacketFiveTuple,
    socks: Socks5Upstream,
    initial_payload: Option<Vec<u8>>,
    outbound_rx: &mut mpsc::Receiver<Vec<u8>>,
    udp_reply_tx: &mpsc::Sender<Vec<u8>>,
    telemetry: &Arc<DivertTelemetry>,
    epoch: StdInstant,
    last_active_ms: &Arc<AtomicU64>,
    cancel_rx: &mut watch::Receiver<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let auth = if socks.user.is_empty() {
        None
    } else {
        Some((socks.user.as_str(), socks.pass.as_str()))
    };
    let assoc_res = tokio::select! {
        r = Socks5UdpAssociation::establish(&socks.addr, socks.port, auth) => r,
        _ = cancel_rx.changed() => return,
        _ = shutdown_rx.changed() => return,
    };
    let Ok(assoc) = assoc_res else {
        return;
    };
    if let Some(first) = initial_payload {
        if assoc
            .send_datagram(
                socks.remote_dns_addr.ip(),
                socks.remote_dns_addr.port(),
                &first,
            )
            .await
            .is_err()
        {
            return;
        }
        last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
    let mut recv_buf = vec![0u8; UDP_RECV_BUF_BYTES];
    loop {
        tokio::select! {
            maybe_payload = outbound_rx.recv() => {
                let Some(payload) = maybe_payload else { break; };
                if assoc
                    .send_datagram(
                        socks.remote_dns_addr.ip(),
                        socks.remote_dns_addr.port(),
                        &payload,
                    )
                    .await
                    .is_err()
                {
                    break;
                }
                last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
            res = assoc.recv_datagram(&mut recv_buf) => {
                let (_, payload) = match res {
                    Ok(pair) => pair,
                    Err(DivertError::Socks5(_)) => continue,
                    Err(_) => break,
                };
                last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                telemetry.add_down_bytes(conn_id, payload.len() as u64);
                // Always spoof source address back to the original DNS server `(tuple.dst_ip, tuple.dst_port)`
                // that the local client / OS resolver queried!
                if let Some(ip_pkt) = build_udp_ip_packet(
                    tuple.dst_ip,
                    tuple.dst_port,
                    tuple.src_ip,
                    tuple.src_port,
                    &payload,
                ) && udp_reply_tx.send(ip_pkt).await.is_err()
                {
                    break;
                }
            }
            _ = assoc.wait_control_closed() => break,
            _ = cancel_rx.changed() => break,
            _ = shutdown_rx.changed() => break,
            _ = tokio::time::sleep(DNS_UDP_IDLE_TTL) => break,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_dns_hijack_udp_relay(
    conn_id: String,
    tuple: PacketFiveTuple,
    dns_plan: DnsHijackPlan,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    udp_reply_tx: mpsc::Sender<Vec<u8>>,
    telemetry: Arc<DivertTelemetry>,
    epoch: StdInstant,
    last_active_ms: Arc<AtomicU64>,
    mut cancel_rx: watch::Receiver<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        match dns_plan {
            DnsHijackPlan::TunnelSocks5(socks) => {
                run_socks5_dns_udp_loop(
                    &conn_id,
                    tuple,
                    socks,
                    None,
                    &mut outbound_rx,
                    &udp_reply_tx,
                    &telemetry,
                    epoch,
                    &last_active_ms,
                    &mut cancel_rx,
                    &mut shutdown_rx,
                )
                .await;
            }
            DnsHijackPlan::LocalLoopback {
                loopback_addr,
                socks_fallback,
            } => {
                // Loopback DNS listeners MUST NEVER bind to a physical interface (`None`).
                let sock_opt = match dial_direct_bound_udp(loopback_addr.is_ipv4(), None) {
                    Ok(s) if s.connect(loopback_addr).await.is_ok() => Some(s),
                    _ => None,
                };
                if let Some(sock) = sock_opt {
                    let mut recv_buf = vec![0u8; UDP_RECV_BUF_BYTES];
                    let mut last_query: Option<Vec<u8>> = None;
                    let mut got_loopback_reply = false;
                    let mut fallback_payload: Option<Vec<u8>> = None;
                    loop {
                        tokio::select! {
                            maybe_payload = outbound_rx.recv() => {
                                let Some(payload) = maybe_payload else { break; };
                                if sock.send(&payload).await.is_err() {
                                    if !got_loopback_reply {
                                        fallback_payload = Some(payload);
                                    }
                                    break;
                                }
                                if !got_loopback_reply {
                                    last_query = Some(payload);
                                }
                                last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                            }
                            res = sock.recv(&mut recv_buf) => {
                                match res {
                                    Ok(n) => {
                                        got_loopback_reply = true;
                                        last_query = None;
                                        last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                                        telemetry.add_down_bytes(&conn_id, n as u64);
                                        if let Some(ip_pkt) = build_udp_ip_packet(
                                            tuple.dst_ip,
                                            tuple.dst_port,
                                            tuple.src_ip,
                                            tuple.src_port,
                                            &recv_buf[..n],
                                        ) && udp_reply_tx.send(ip_pkt).await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                    Err(_) => {
                                        if !got_loopback_reply {
                                            fallback_payload = last_query.take();
                                        }
                                        break;
                                    }
                                }
                            }
                            _ = cancel_rx.changed() => break,
                            _ = shutdown_rx.changed() => break,
                            _ = tokio::time::sleep(DNS_UDP_IDLE_TTL) => break,
                        }
                    }
                    if fallback_payload.is_some()
                        && let Some(socks) = socks_fallback
                    {
                        run_socks5_dns_udp_loop(
                            &conn_id,
                            tuple,
                            socks,
                            fallback_payload,
                            &mut outbound_rx,
                            &udp_reply_tx,
                            &telemetry,
                            epoch,
                            &last_active_ms,
                            &mut cancel_rx,
                            &mut shutdown_rx,
                        )
                        .await;
                    }
                } else if let Some(socks) = socks_fallback {
                    run_socks5_dns_udp_loop(
                        &conn_id,
                        tuple,
                        socks,
                        None,
                        &mut outbound_rx,
                        &udp_reply_tx,
                        &telemetry,
                        epoch,
                        &last_active_ms,
                        &mut cancel_rx,
                        &mut shutdown_rx,
                    )
                    .await;
                }
            }
        }
        telemetry.remove_connection(&conn_id);
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_full_cone_udp_relay(
    conn_id: String,
    key: UdpEndpointKey,
    action: FlowAction,
    outbound_interface: Option<String>,
    mut outbound_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    udp_reply_tx: mpsc::Sender<Vec<u8>>,
    telemetry: Arc<DivertTelemetry>,
    epoch: StdInstant,
    last_active_ms: Arc<AtomicU64>,
    is_dns_only: Arc<AtomicBool>,
    mut cancel_rx: watch::Receiver<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        match action {
            FlowAction::Direct => {
                let Ok(sock) =
                    dial_direct_bound_udp(key.src_ip.is_ipv4(), outbound_interface.as_deref())
                else {
                    telemetry.remove_connection(&conn_id);
                    return;
                };
                let mut recv_buf = vec![0u8; UDP_RECV_BUF_BYTES];
                loop {
                    let idle_ttl = if is_dns_only.load(Ordering::Relaxed) {
                        DNS_UDP_IDLE_TTL
                    } else {
                        UDP_SESSION_IDLE_TTL
                    };
                    tokio::select! {
                        maybe_dgram = outbound_rx.recv() => {
                            let Some((dst, payload)) = maybe_dgram else { break; };
                            if is_tun_or_fake_ip_addr(dst.ip()) {
                                continue;
                            }
                            if sock.send_to(&payload, dst).await.is_err() {
                                break;
                            }
                            last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                        }
                        res = sock.recv_from(&mut recv_buf) => {
                            let Ok((n, from)) = res else { break; };
                            last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                            telemetry.add_down_bytes(&conn_id, n as u64);
                            if let Some(ip_pkt) = build_udp_ip_packet(
                                from.ip(),
                                from.port(),
                                key.src_ip,
                                key.src_port,
                                &recv_buf[..n],
                            ) && udp_reply_tx.send(ip_pkt).await.is_err()
                            {
                                break;
                            }
                        }
                        _ = cancel_rx.changed() => break,
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(idle_ttl) => break,
                    }
                }
            }
            FlowAction::ForwardSocks5 {
                addr,
                port,
                user,
                pass,
                ..
            } => {
                let auth = if user.is_empty() {
                    None
                } else {
                    Some((user.as_str(), pass.as_str()))
                };
                let assoc_res = tokio::select! {
                    r = Socks5UdpAssociation::establish(&addr, port, auth) => r,
                    _ = cancel_rx.changed() => {
                        telemetry.remove_connection(&conn_id);
                        return;
                    }
                    _ = shutdown_rx.changed() => {
                        telemetry.remove_connection(&conn_id);
                        return;
                    }
                };
                let Ok(assoc) = assoc_res else {
                    telemetry.remove_connection(&conn_id);
                    return;
                };
                let mut recv_buf = vec![0u8; UDP_RECV_BUF_BYTES];
                let mut last_dst: Option<SocketAddr> = None;
                loop {
                    let idle_ttl = if is_dns_only.load(Ordering::Relaxed) {
                        DNS_UDP_IDLE_TTL
                    } else {
                        UDP_SESSION_IDLE_TTL
                    };
                    tokio::select! {
                        maybe_dgram = outbound_rx.recv() => {
                            let Some((dst, payload)) = maybe_dgram else { break; };
                            last_dst = Some(dst);
                            if assoc.send_datagram(dst.ip(), dst.port(), &payload).await.is_err() {
                                break;
                            }
                            last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                        }
                        res = assoc.recv_datagram(&mut recv_buf) => {
                            let (from, payload) = match res {
                                Ok(pair) => pair,
                                // Malformed/fragmented SOCKS5 UDP frames must NOT tear down the Full-Cone association!
                                Err(DivertError::Socks5(_)) => continue,
                                Err(_) => break,
                            };
                            let src_ip = if from.ip().is_unspecified() {
                                match last_dst {
                                    Some(d) => d.ip(),
                                    None => continue,
                                }
                            } else {
                                from.ip()
                            };
                            last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                            telemetry.add_down_bytes(&conn_id, payload.len() as u64);
                            if let Some(ip_pkt) = build_udp_ip_packet(
                                src_ip,
                                from.port(),
                                key.src_ip,
                                key.src_port,
                                &payload,
                            ) && udp_reply_tx.send(ip_pkt).await.is_err()
                            {
                                break;
                            }
                        }
                        _ = assoc.wait_control_closed() => break,
                        _ = cancel_rx.changed() => break,
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(idle_ttl) => break,
                    }
                }
            }
            FlowAction::Block => {}
        }
        telemetry.remove_connection(&conn_id);
    });
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}
