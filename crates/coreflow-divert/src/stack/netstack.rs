use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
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
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

use crate::stack::{
    PacketFiveTuple, Socks5UdpAssociation, build_udp_ip_packet, dial_direct_bound_tcp,
    dial_direct_bound_udp, dial_socks5_tcp, parse_tcp_syn_only, parse_udp_datagram,
};
use crate::{FlowAction, ProcessFlowRouter};

const TCP_RING_BYTES: usize = 64 * 1024;
const MAX_TCP_SESSIONS: usize = 2048;
const MAX_UDP_SESSIONS: usize = 1024;
const MAX_TX_QUEUE_PACKETS: usize = 4096;
const UDP_SESSION_IDLE_TTL: Duration = Duration::from_secs(60);

/// Pluggable process owner resolver (`(local_port, is_tcp) -> Option<RunningProcessInfo>`).
/// In production macOS runs, delegates to Darwin `sysctl pcblist_n`/`libproc`; in tests, accepts deterministic mocks.
pub type ProcessResolverFn = Arc<dyn Fn(u16, bool) -> Option<RunningProcessInfo> + Send + Sync>;

struct TrackedConnection {
    snapshot: ConnectionSnapshot,
    up_bytes: Arc<AtomicU64>,
    down_bytes: Arc<AtomicU64>,
}

/// Live telemetry collected directly by the `smoltcp` userspace data plane (giving Xray-core full
/// per-app connection visibility and real-time throughput metrics on macOS `utun`).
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

#[derive(Debug, Clone)]
pub struct NetstackConfig {
    pub mtu: usize,
    pub outbound_interface: Option<String>,
    pub shared_outbound_interface: Option<Arc<RwLock<Option<String>>>>,
    pub dns_hijack_addr: Option<SocketAddr>,
    pub bypass_pids: Option<Arc<RwLock<HashSet<u32>>>>,
}

impl Default for NetstackConfig {
    fn default() -> Self {
        Self {
            mtu: 1500,
            outbound_interface: None,
            shared_outbound_interface: None,
            dns_hijack_addr: None,
            bypass_pids: None,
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
    type RxToken<'a> = VecRxToken where Self: 'a;
    type TxToken<'a> = VecTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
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

struct TcpSessionBridge {
    tuple: PacketFiveTuple,
    conn_id: String,
    to_upstream: Option<mpsc::Sender<Vec<u8>>>,
    from_upstream: mpsc::Receiver<Vec<u8>>,
    pending_tx: VecDeque<u8>,
    upstream_eof: bool,
    upstream_aborted: Arc<AtomicBool>,
    local_eof_notified: bool,
    telemetry_removed: bool,
    created_at: StdInstant,
}

struct UdpNatEntry {
    conn_id: String,
    effective_dst: SocketAddr,
    outbound_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    last_active_ms: Arc<AtomicU64>,
}

struct ShutdownOnDrop(watch::Sender<bool>);
impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// Complete `smoltcp` TCP + UDP transparent proxy data plane for `utun` (primary data plane for Xray-core
/// exclusive `utun` mode and unified `coreflow-divert` per-process interception).
pub struct SmoltcpNetstack {
    config: NetstackConfig,
    outbound_iface: Arc<RwLock<Option<String>>>,
    bypass_pids: Arc<RwLock<HashSet<u32>>>,
    router: Arc<ProcessFlowRouter>,
    process_resolver: ProcessResolverFn,
    telemetry: Arc<DivertTelemetry>,
    device: VirtualIpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    epoch: StdInstant,
    tcp_sessions: HashMap<SocketHandle, TcpSessionBridge>,
    active_tcp_tuples: HashMap<PacketFiveTuple, SocketHandle>,
    udp_sessions: HashMap<PacketFiveTuple, UdpNatEntry>,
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
        let bypass_pids = config.bypass_pids.clone().unwrap_or_else(|| {
            let mut set = HashSet::new();
            set.insert(std::process::id());
            Arc::new(RwLock::new(set))
        });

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

        Self {
            config,
            outbound_iface,
            bypass_pids,
            router,
            process_resolver,
            telemetry,
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            epoch,
            tcp_sessions: HashMap::new(),
            active_tcp_tuples: HashMap::new(),
            udp_sessions: HashMap::new(),
            next_conn_seq: 1,
        }
    }

    fn current_outbound_interface(&self) -> Option<String> {
        self.outbound_iface.read().clone()
    }

    fn is_bypassed_pid(&self, pid: Option<u32>) -> bool {
        let Some(p) = pid else {
            return false;
        };
        p == std::process::id() || self.bypass_pids.read().contains(&p)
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

    fn next_poll_sleep(&mut self) -> Duration {
        if self.tcp_sessions.is_empty() && self.device.tx_queue.is_empty() {
            return Duration::from_millis(50);
        }
        let now = self.smol_now();
        match self.iface.poll_delay(now, &self.sockets) {
            Some(d) => {
                let ms = d.total_millis().clamp(1, 50);
                Duration::from_millis(ms)
            }
            None => Duration::from_millis(50),
        }
    }

    /// Runs the full asynchronous `utun` packet loop until `inbound_rx` closes or the task is aborted.
    pub async fn run_loop(
        mut self,
        mut inbound_rx: mpsc::Receiver<Vec<u8>>,
        outbound_tx: mpsc::Sender<Vec<u8>>,
    ) {
        let (wake_tx, mut wake_rx) = mpsc::channel::<()>(256);
        let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<Vec<u8>>(512);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let _shutdown_guard = ShutdownOnDrop(shutdown_tx);

        let mut last_gc = StdInstant::now();

        loop {
            let poll_wait = self.next_poll_sleep();
            tokio::select! {
                maybe_pkt = inbound_rx.recv() => {
                    let Some(pkt) = maybe_pkt else {
                        break;
                    };
                    self.ingest_ip_packet(pkt, &wake_tx, &udp_reply_tx, &shutdown_rx);
                    // Drain any immediately queued packets in batch for high throughput
                    for _ in 0..64 {
                        match inbound_rx.try_recv() {
                            Ok(next_pkt) => self.ingest_ip_packet(next_pkt, &wake_tx, &udp_reply_tx, &shutdown_rx),
                            Err(_) => break,
                        }
                    }
                    self.poll_and_pump(&outbound_tx).await;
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
                Some(_) = wake_rx.recv() => {
                    while wake_rx.try_recv().is_ok() {}
                    self.poll_and_pump(&outbound_tx).await;
                }
                _ = tokio::time::sleep(poll_wait) => {
                    self.poll_and_pump(&outbound_tx).await;
                    if last_gc.elapsed() >= Duration::from_secs(10) {
                        self.gc_idle_udp_sessions();
                        last_gc = StdInstant::now();
                    }
                }
            }
        }
        self.telemetry.clear();
    }

    /// Classifies an inbound raw IP packet from `utun` (TCP -> `smoltcp`, UDP -> NAT/SOCKS5 UDP relay).
    fn ingest_ip_packet(
        &mut self,
        packet: Vec<u8>,
        wake_tx: &mpsc::Sender<()>,
        udp_reply_tx: &mpsc::Sender<Vec<u8>>,
        shutdown_rx: &watch::Receiver<bool>,
    ) {
        // 1. Handle UDP datagrams directly (supports Direct IP_BOUND_IF + RFC 1928 SOCKS5 UDP ASSOCIATE + DNS hijack)
        if let Some((tuple, payload)) = parse_udp_datagram(&packet) {
            self.handle_udp_packet(tuple, payload, udp_reply_tx, shutdown_rx);
            return;
        }

        // 2. Handle new TCP SYN -> allocate per-flow `smoltcp` listening socket bound to original dst_ip:dst_port
        let mut newly_added_handle: Option<SocketHandle> = None;
        if let Some(tuple) = parse_tcp_syn_only(&packet) {
            // Allow replacing an existing TimeWait/Closed socket on fast ephemeral port reuse.
            if let Some(&existing_handle) = self.active_tcp_tuples.get(&tuple) {
                let stale = matches!(
                    self.sockets.get::<tcp::Socket>(existing_handle).state(),
                    tcp::State::TimeWait | tcp::State::Closed
                );
                if stale {
                    self.sockets.get_mut::<tcp::Socket>(existing_handle).abort();
                    if let Some(old_sess) = self.tcp_sessions.remove(&existing_handle) {
                        self.active_tcp_tuples.remove(&old_sess.tuple);
                        if !old_sess.telemetry_removed {
                            self.telemetry.remove_connection(&old_sess.conn_id);
                        }
                    }
                    self.sockets.remove(existing_handle);
                }
            }

            if !self.active_tcp_tuples.contains_key(&tuple) {
                if self.tcp_sessions.len() >= MAX_TCP_SESSIONS {
                    tracing::warn!("smoltcp TCP session limit ({MAX_TCP_SESSIONS}) reached; dropping SYN");
                    return;
                }

                let proc_info = (self.process_resolver)(tuple.src_port, true);
                let (pid, app_name, bundle_id, exe_path) = match proc_info {
                    Some(p) => (Some(p.pid), p.name, p.bundle_id, p.executable_path),
                    None => (None, "unknown".to_string(), None, String::new()),
                };

                let action = if self.is_bypassed_pid(pid) {
                    FlowAction::Direct
                } else {
                    self.router
                        .decide(bundle_id.as_deref(), &app_name, &exe_path)
                };

                if matches!(action, FlowAction::Block) {
                    tracing::debug!(
                        app = %app_name,
                        dst = %tuple.dst_ip,
                        port = tuple.dst_port,
                        "Blocked TCP SYN by AppRule"
                    );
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
                let (to_up_tx, to_up_rx) = mpsc::channel::<Vec<u8>>(128);
                let (from_up_tx, from_up_rx) = mpsc::channel::<Vec<u8>>(128);
                let upstream_aborted = Arc::new(AtomicBool::new(false));

                // Honor force_dns_hijack for TCP port 53 by dialing the local loopback DNS hijacker directly
                let (dial_action, dial_dst, dial_iface) = match (&action, self.config.dns_hijack_addr) {
                    (
                        FlowAction::ForwardSocks5 {
                            force_dns_hijack: true,
                            ..
                        },
                        Some(dns_addr),
                    ) if tuple.dst_port == 53 => {
                        let iface = if dns_addr.ip().is_loopback() {
                            None
                        } else {
                            self.current_outbound_interface()
                        };
                        (FlowAction::Direct, dns_addr, iface)
                    }
                    _ => (
                        action.clone(),
                        SocketAddr::new(tuple.dst_ip, tuple.dst_port),
                        self.current_outbound_interface(),
                    ),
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
                    bundle_id,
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
                        to_upstream: Some(to_up_tx),
                        from_upstream: from_up_rx,
                        pending_tx: VecDeque::new(),
                        upstream_eof: false,
                        upstream_aborted: Arc::clone(&upstream_aborted),
                        local_eof_notified: false,
                        telemetry_removed: false,
                        created_at: StdInstant::now(),
                    },
                );
                self.active_tcp_tuples.insert(tuple, handle);
                newly_added_handle = Some(handle);

                // Spawn async upstream relay (either SOCKS5 into core dynamic inbound or IP_BOUND_IF direct)
                spawn_tcp_upstream_relay(
                    conn_id,
                    dial_dst,
                    dial_action,
                    dial_iface,
                    to_up_rx,
                    from_up_tx,
                    wake_tx.clone(),
                    upstream_aborted,
                    Arc::clone(&self.telemetry),
                    shutdown_rx.clone(),
                );
            }
        }

        // Feed packet into `smoltcp` virtual IP device and immediately poll so SYN transitions socket out of Listen
        self.device.rx_queue.push_back(packet);
        let now = self.smol_now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);

        // Immediately reap newly created socket if smoltcp rejected the SYN (still stuck in Listen)
        if let Some(handle) = newly_added_handle
            && self.sockets.get::<tcp::Socket>(handle).state() == tcp::State::Listen
        {
            self.sockets.get_mut::<tcp::Socket>(handle).abort();
            if let Some(sess) = self.tcp_sessions.remove(&handle) {
                self.active_tcp_tuples.remove(&sess.tuple);
                self.telemetry.remove_connection(&sess.conn_id);
            }
            self.sockets.remove(handle);
        }
    }

    async fn poll_and_pump(&mut self, outbound_tx: &mpsc::Sender<Vec<u8>>) {
        let now = self.smol_now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);

        let handles: Vec<SocketHandle> = self.tcp_sessions.keys().copied().collect();
        let mut to_remove = Vec::new();
        let mut tmp_buf = [0u8; 16384];

        for handle in handles {
            let Some(session) = self.tcp_sessions.get_mut(&handle) else {
                continue;
            };
            let sock = self.sockets.get_mut::<tcp::Socket>(handle);

            // 1. Read reassembled TCP bytes from smoltcp -> send to upstream relay
            while sock.can_recv() {
                let Some(tx) = &session.to_upstream else {
                    break;
                };
                if tx.capacity() == 0 {
                    break;
                }
                match sock.recv_slice(&mut tmp_buf) {
                    Ok(n) if n > 0 => {
                        self.telemetry.add_up_bytes(&session.conn_id, n as u64);
                        if tx.try_send(tmp_buf[..n].to_vec()).is_err() {
                            session.to_upstream = None;
                            break;
                        }
                    }
                    _ => break,
                }
            }

            // Detect peer FIN only after handshake (never during Listen/SynReceived) and once recv_queue is drained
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

            // 2. Drain upstream response bytes -> send into smoltcp TX buffer
            while session.pending_tx.len() < TCP_RING_BYTES {
                match session.from_upstream.try_recv() {
                    Ok(chunk) if !chunk.is_empty() => {
                        session.pending_tx.extend(chunk);
                    }
                    Ok(_) => {}
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        session.upstream_eof = true;
                        break;
                    }
                }
            }

            // Drain both contiguous slices of VecDeque into smoltcp TX buffer
            while sock.can_send() && !session.pending_tx.is_empty() {
                let (s1, _) = session.pending_tx.as_slices();
                if s1.is_empty() {
                    break;
                }
                match sock.send_slice(s1) {
                    Ok(sent) if sent > 0 => {
                        session.pending_tx.drain(..sent);
                        self.telemetry.add_down_bytes(&session.conn_id, sent as u64);
                    }
                    _ => break,
                }
            }

            // Reap sockets stuck in Listen due to malformed/dropped SYN or abort immediately if upstream dial/write failed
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
            }
        }

        // Poll egress once more after pumping socket buffers
        let now2 = self.smol_now();
        self.iface.poll(now2, &mut self.device, &mut self.sockets);

        for handle in to_remove {
            if let Some(session) = self.tcp_sessions.remove(&handle) {
                self.active_tcp_tuples.remove(&session.tuple);
                if !session.telemetry_removed {
                    self.telemetry.remove_connection(&session.conn_id);
                }
            }
            self.sockets.remove(handle);
        }

        // Non-blocking flush back to `utun` so `SmoltcpNetstack` can NEVER deadlock with `utun` reader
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
        let payload = if let Some(entry) = self.udp_sessions.get_mut(&tuple) {
            entry.last_active_ms.store(now_ms, Ordering::Relaxed);
            self.telemetry.add_up_bytes(&entry.conn_id, payload_len);
            let dst = entry.effective_dst;
            match entry.outbound_tx.try_send((dst, payload)) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
                Err(mpsc::error::TrySendError::Closed((_, recovered))) => {
                    self.telemetry.remove_connection(&entry.conn_id);
                    self.udp_sessions.remove(&tuple);
                    recovered
                }
            }
        } else {
            payload
        };

        if self.udp_sessions.len() >= MAX_UDP_SESSIONS {
            self.gc_idle_udp_sessions();
            if self.udp_sessions.len() >= MAX_UDP_SESSIONS {
                tracing::warn!("smoltcp UDP session limit ({MAX_UDP_SESSIONS}) reached; dropping datagram");
                return;
            }
        }

        let proc_info = (self.process_resolver)(tuple.src_port, false);
        let (pid, app_name, bundle_id, exe_path) = match proc_info {
            Some(p) => (Some(p.pid), p.name, p.bundle_id, p.executable_path),
            None => (None, "unknown".to_string(), None, String::new()),
        };

        let action = if self.is_bypassed_pid(pid) {
            FlowAction::Direct
        } else {
            self.router
                .decide(bundle_id.as_deref(), &app_name, &exe_path)
        };
        if matches!(action, FlowAction::Block) {
            return;
        }

        // Honor per-app force_dns_hijack when app targets port 53 directly (e.g. hardcoded 8.8.8.8:53):
        // dial the local loopback DNS hijacker directly (never loop it over SOCKS5).
        let (effective_dst, relay_action, relay_iface) = match (&action, self.config.dns_hijack_addr) {
            (
                FlowAction::ForwardSocks5 {
                    force_dns_hijack: true,
                    ..
                },
                Some(dns_addr),
            ) if tuple.dst_port == 53 => {
                let iface = if dns_addr.ip().is_loopback() {
                    None
                } else {
                    self.current_outbound_interface()
                };
                (dns_addr, FlowAction::Direct, iface)
            }
            _ => (
                SocketAddr::new(tuple.dst_ip, tuple.dst_port),
                action.clone(),
                self.current_outbound_interface(),
            ),
        };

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
        let _ = tx.try_send((effective_dst, payload));
        let last_active_ms = Arc::new(AtomicU64::new(now_ms));

        self.udp_sessions.insert(
            tuple,
            UdpNatEntry {
                conn_id: conn_id.clone(),
                effective_dst,
                outbound_tx: tx,
                last_active_ms: Arc::clone(&last_active_ms),
            },
        );

        spawn_udp_nat_relay(
            conn_id,
            tuple,
            effective_dst,
            relay_action,
            relay_iface,
            rx,
            udp_reply_tx.clone(),
            Arc::clone(&self.telemetry),
            self.epoch,
            last_active_ms,
            shutdown_rx.clone(),
        );
    }

    fn gc_idle_udp_sessions(&mut self) {
        let now_ms = self.elapsed_ms_u64();
        let ttl_ms = UDP_SESSION_IDLE_TTL.as_millis() as u64;
        let expired: Vec<PacketFiveTuple> = self
            .udp_sessions
            .iter()
            .filter(|(_, e)| {
                e.outbound_tx.is_closed()
                    || now_ms.saturating_sub(e.last_active_ms.load(Ordering::Relaxed)) > ttl_ms
            })
            .map(|(k, _)| *k)
            .collect();
        for key in expired {
            if let Some(entry) = self.udp_sessions.remove(&key) {
                self.telemetry.remove_connection(&entry.conn_id);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_tcp_upstream_relay(
    conn_id: String,
    dst: SocketAddr,
    action: FlowAction,
    outbound_interface: Option<String>,
    mut to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    from_upstream_tx: mpsc::Sender<Vec<u8>>,
    wake_tx: mpsc::Sender<()>,
    upstream_aborted: Arc<AtomicBool>,
    telemetry: Arc<DivertTelemetry>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let dial_fut = async {
            match action {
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
                FlowAction::Block => Err(crate::DivertError::Socks5("blocked".to_string())),
            }
        };

        let upstream = tokio::select! {
            res = dial_fut => res,
            _ = shutdown_rx.changed() => {
                telemetry.remove_connection(&conn_id);
                return;
            }
        };

        let Ok(stream) = upstream else {
            upstream_aborted.store(true, Ordering::Relaxed);
            let _ = wake_tx.try_send(());
            telemetry.remove_connection(&conn_id);
            return;
        };

        let (mut reader, mut writer) = stream.into_split();

        let wake_writer = wake_tx.clone();
        let abort_writer = Arc::clone(&upstream_aborted);
        let mut shutdown_w = shutdown_rx.clone();
        let write_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_chunk = to_upstream_rx.recv() => {
                        let Some(chunk) = maybe_chunk else { break; };
                        if writer.write_all(&chunk).await.is_err() {
                            abort_writer.store(true, Ordering::Relaxed);
                            let _ = wake_writer.try_send(());
                            return;
                        }
                        let _ = wake_writer.try_send(());
                    }
                    _ = shutdown_w.changed() => {
                        return;
                    }
                }
            }
            let _ = writer.shutdown().await;
        });

        let mut buf = vec![0u8; 32768];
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
                            let _ = wake_tx.try_send(());
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    break;
                }
            }
        }

        drop(from_upstream_tx);
        let _ = wake_tx.try_send(());
        let _ = write_task.await;
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_udp_nat_relay(
    conn_id: String,
    tuple: PacketFiveTuple,
    effective_dst: SocketAddr,
    action: FlowAction,
    outbound_interface: Option<String>,
    mut outbound_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    udp_reply_tx: mpsc::Sender<Vec<u8>>,
    telemetry: Arc<DivertTelemetry>,
    epoch: StdInstant,
    last_active_ms: Arc<AtomicU64>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        match action {
            FlowAction::Direct => {
                let Ok(sock) =
                    dial_direct_bound_udp(effective_dst.is_ipv4(), outbound_interface.as_deref())
                else {
                    telemetry.remove_connection(&conn_id);
                    return;
                };
                // Connect UDP socket to `effective_dst` so OS filters out spoofed packets from other peers.
                if sock.connect(effective_dst).await.is_err() {
                    telemetry.remove_connection(&conn_id);
                    return;
                }
                let mut recv_buf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        maybe_dgram = outbound_rx.recv() => {
                            let Some((_dst, payload)) = maybe_dgram else { break; };
                            if sock.send(&payload).await.is_err() {
                                break;
                            }
                            last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                        }
                        res = sock.recv(&mut recv_buf) => {
                            let Ok(n) = res else { break; };
                            last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                            telemetry.add_down_bytes(&conn_id, n as u64);
                            if let Some(ip_pkt) = build_udp_ip_packet(
                                tuple.dst_ip,
                                tuple.dst_port,
                                tuple.src_ip,
                                tuple.src_port,
                                &recv_buf[..n],
                            ) && udp_reply_tx.send(ip_pkt).await.is_err() {
                                break;
                            }
                        }
                        _ = shutdown_rx.changed() => {
                            break;
                        }
                        _ = tokio::time::sleep(UDP_SESSION_IDLE_TTL) => {
                            break;
                        }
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
                    _ = shutdown_rx.changed() => {
                        telemetry.remove_connection(&conn_id);
                        return;
                    }
                };
                let Ok(assoc) = assoc_res else {
                    telemetry.remove_connection(&conn_id);
                    return;
                };
                let mut recv_buf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        maybe_dgram = outbound_rx.recv() => {
                            let Some((dst, payload)) = maybe_dgram else { break; };
                            if assoc.send_datagram(dst.ip(), dst.port(), &payload).await.is_err() {
                                break;
                            }
                            last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                        }
                        res = assoc.recv_datagram(&mut recv_buf) => {
                            let Ok((from, payload)) = res else { break; };
                            // Verify reply peer matches the NAT flow destination when proxy reports an explicit IP.
                            if !from.ip().is_unspecified() && from != effective_dst {
                                continue;
                            }
                            last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                            telemetry.add_down_bytes(&conn_id, payload.len() as u64);
                            if let Some(ip_pkt) = build_udp_ip_packet(
                                tuple.dst_ip,
                                tuple.dst_port,
                                tuple.src_ip,
                                tuple.src_port,
                                &payload,
                            ) && udp_reply_tx.send(ip_pkt).await.is_err() {
                                break;
                            }
                        }
                        _ = assoc.wait_control_closed() => {
                            break;
                        }
                        _ = shutdown_rx.changed() => {
                            break;
                        }
                        _ = tokio::time::sleep(UDP_SESSION_IDLE_TTL) => {
                            break;
                        }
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
