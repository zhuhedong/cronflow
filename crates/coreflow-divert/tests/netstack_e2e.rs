use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use coreflow_divert::*;
use coreflow_ir::*;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use uuid::Uuid;

/// Starts a minimal RFC 1928 + RFC 1929 SOCKS5 server supporting both TCP CONNECT (0x01)
/// and UDP ASSOCIATE (0x03) with username/password verification — matching Xray's dynamic local inbound.
async fn spawn_mock_socks5_server(
    expected_user: &'static str,
    expected_pass: &'static str,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                // 1. Greeting
                let mut head = [0u8; 2];
                if stream.read_exact(&mut head).await.is_err() || head[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if stream.read_exact(&mut methods).await.is_err() {
                    return;
                }
                // Select Username/Password auth (0x02)
                if stream.write_all(&[0x05, 0x02]).await.is_err() {
                    return;
                }

                // 2. RFC 1929 auth
                let mut auth_head = [0u8; 2];
                if stream.read_exact(&mut auth_head).await.is_err() {
                    return;
                }
                let mut ubuf = vec![0u8; auth_head[1] as usize];
                if stream.read_exact(&mut ubuf).await.is_err() {
                    return;
                }
                let mut plen = [0u8; 1];
                if stream.read_exact(&mut plen).await.is_err() {
                    return;
                }
                let mut pbuf = vec![0u8; plen[0] as usize];
                if stream.read_exact(&mut pbuf).await.is_err() {
                    return;
                }
                if ubuf != expected_user.as_bytes() || pbuf != expected_pass.as_bytes() {
                    let _ = stream.write_all(&[0x01, 0x01]).await;
                    return;
                }
                if stream.write_all(&[0x01, 0x00]).await.is_err() {
                    return;
                }

                // 3. Request header
                let mut req = [0u8; 4];
                if stream.read_exact(&mut req).await.is_err() {
                    return;
                }
                let cmd = req[1];
                let target_addr: SocketAddr = match req[3] {
                    0x01 => {
                        let mut rest = [0u8; 6];
                        if stream.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                        let ip = IpAddr::V4(Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]));
                        let p = u16::from_be_bytes([rest[4], rest[5]]);
                        SocketAddr::new(ip, p)
                    }
                    _ => return,
                };

                match cmd {
                    0x01 => {
                        // TCP CONNECT
                        let Ok(mut upstream) = TcpStream::connect(target_addr).await else {
                            let _ = stream
                                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                .await;
                            return;
                        };
                        let _ = stream
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                    }
                    0x03 => {
                        // UDP ASSOCIATE
                        let Ok(relay_sock) = UdpSocket::bind("127.0.0.1:0").await else {
                            return;
                        };
                        let relay_port = relay_sock.local_addr().unwrap().port();
                        let mut reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0];
                        reply[8..10].copy_from_slice(&relay_port.to_be_bytes());
                        if stream.write_all(&reply).await.is_err() {
                            return;
                        }

                        let relay_task = tokio::spawn(async move {
                            let mut buf = vec![0u8; 65535];
                            let Ok(upstream_udp) = UdpSocket::bind("127.0.0.1:0").await else {
                                return;
                            };
                            let mut client_peer: Option<SocketAddr> = None;
                            let mut ubuf = vec![0u8; 65535];
                            loop {
                                tokio::select! {
                                    Ok((n, peer)) = relay_sock.recv_from(&mut buf) => {
                                        client_peer = Some(peer);
                                        if let Ok((dst, payload)) = parse_socks5_udp_datagram(&buf[..n]) {
                                            let _ = upstream_udp.send_to(&payload, dst).await;
                                        }
                                    }
                                    Ok((n, src)) = upstream_udp.recv_from(&mut ubuf) => {
                                        if let Some(cpeer) = client_peer {
                                            let mut frame = vec![0, 0, 0, 0x01];
                                            if let IpAddr::V4(v4) = src.ip() {
                                                frame.extend_from_slice(&v4.octets());
                                            }
                                            frame.extend_from_slice(&src.port().to_be_bytes());
                                            frame.extend_from_slice(&ubuf[..n]);
                                            let _ = relay_sock.send_to(&frame, cpeer).await;
                                        }
                                    }
                                }
                            }
                        });

                        // Keep alive until TCP control closes
                        let mut drain = [0u8; 16];
                        let _ = stream.read(&mut drain).await;
                        relay_task.abort();
                    }
                    _ => {}
                }
            });
        }
    });

    (port, handle)
}

#[tokio::test]
async fn test_smoltcp_tcp_reassembly_through_authenticated_socks5() {
    // 1. Start local TCP echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let (mut r, mut w) = s.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        }
    });

    // 2. Start authenticated SOCKS5 server (simulating Xray's dynamic local inbound)
    let (socks_port, socks_task) = spawn_mock_socks5_server("xray_u1", "xray_secret_p1").await;

    // 3. Configure ProcessFlowRouter routing Safari -> SOCKS5 port
    let node_id = Uuid::now_v7();
    let router = Arc::new(ProcessFlowRouter::new());
    router.update_plan(&InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_rules: vec![AppRule::new(
            "Safari",
            AppMatcher::BundleId("com.apple.Safari".to_string()),
            OutboundTarget::Node(node_id),
        )],
        app_whitelist_only: true,
        target_ports: vec![TargetPortEntry {
            target: OutboundTarget::Node(node_id),
            listen_addr: "127.0.0.1".to_string(),
            listen_port: socks_port,
            socks_user: "xray_u1".to_string(),
            socks_pass: "xray_secret_p1".to_string(),
            outbound_label: "JP-Xray-Node".to_string(),
        }],
        mixed_port: 7897,
        dns_hijack_addr: "127.0.0.1:23953".to_string(),
        bypass_domains: vec![],
        primary_interface: None,
        primary_gateway: None,
        vps_server_ips: vec![],
        ..Default::default()
    });

    let resolver: ProcessResolverFn = Arc::new(|local_port, is_tcp| {
        if is_tcp && local_port == 54321 {
            Some(RunningProcessInfo {
                pid: 4242,
                name: "Safari".to_string(),
                executable_path: "/Applications/Safari.app/Contents/MacOS/Safari".to_string(),
                bundle_id: Some("com.apple.Safari".to_string()),
            })
        } else {
            None
        }
    });

    let telemetry = DivertTelemetry::new();
    let netstack = SmoltcpNetstack::new(
        NetstackConfig::default(),
        router,
        resolver,
        Arc::clone(&telemetry),
    );

    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(256);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(256);
    let stack_task = tokio::spawn(netstack.run_loop(to_stack_rx, from_stack_tx));

    // 4. Create an independent client-side `smoltcp` stack to drive a full multi-segment TCP session
    let mut client_dev = VirtualIpDevice::new(1500);
    let mut client_cfg = IfaceConfig::new(HardwareAddress::Ip);
    client_cfg.random_seed = 0x1234_5678;
    let epoch = StdInstant::now();
    let mut client_iface = Interface::new(client_cfg, &mut client_dev, SmolInstant::from_millis(0));
    client_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 2), 15));
    });
    let _ = client_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1));

    let mut client_sockets = SocketSet::new(vec![]);
    let client_sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 65536]),
        tcp::SocketBuffer::new(vec![0u8; 65536]),
    );
    let client_handle = client_sockets.add(client_sock);

    // Connect from 198.18.0.2:54321 -> 127.0.0.1:echo_port across the virtual `utun`
    client_sockets
        .get_mut::<tcp::Socket>(client_handle)
        .connect(
            client_iface.context(),
            IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), echo_port),
            54321,
        )
        .unwrap();

    // Build a 24 KiB payload spanning ~17 MTU segments to verify true TCP stream reassembly
    let payload: Vec<u8> = (0..24_576u32).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let mut sent_offset = 0usize;
    let mut received = Vec::with_capacity(payload.len());
    let mut c2s_pkts = 0usize;
    let mut s2c_pkts = 0usize;

    let deadline = StdInstant::now() + Duration::from_secs(2);
    while received.len() < payload.len() && StdInstant::now() < deadline {
        let now = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
        client_iface.poll(now, &mut client_dev, &mut client_sockets);

        // Flush client packets -> SmoltcpNetstack
        while let Some(pkt) = client_dev.tx_queue.pop_front() {
            c2s_pkts += 1;
            to_stack_tx.send(pkt).await.unwrap();
        }

        // Drain server packets from SmoltcpNetstack -> client
        while let Ok(pkt) = from_stack_rx.try_recv() {
            s2c_pkts += 1;
            client_dev.rx_queue.push_back(pkt);
        }

        let now2 = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
        client_iface.poll(now2, &mut client_dev, &mut client_sockets);

        let sock = client_sockets.get_mut::<tcp::Socket>(client_handle);
        if sock.can_send()
            && sent_offset < payload.len()
            && let Ok(n) = sock.send_slice(&payload[sent_offset..])
        {
            sent_offset += n;
        }
        if sock.can_recv() {
            let mut buf = [0u8; 8192];
            if let Ok(n) = sock.recv_slice(&mut buf) {
                received.extend_from_slice(&buf[..n]);
            }
        }

        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let final_state = client_sockets.get::<tcp::Socket>(client_handle).state();
    assert_eq!(
        received.len(),
        payload.len(),
        "expected full 24 KiB multi-segment TCP stream to echo through smoltcp + SOCKS5 (state={final_state:?}, sent={sent_offset}, c2s={c2s_pkts}, s2c={s2c_pkts})"
    );
    assert_eq!(received, payload);

    // Verify telemetry recorded live per-app byte counts & capture mode
    let tick = telemetry.sample_traffic_tick();
    assert!(tick.total_up_bytes >= payload.len() as u64);
    assert!(tick.total_down_bytes >= payload.len() as u64);
    let conns = telemetry.snapshot_connections();
    assert!(
        conns
            .iter()
            .any(|c| c.app_name == "Safari" && c.capture_mode == "utun+smoltcp")
    );

    stack_task.abort();
    socks_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn test_smoltcp_udp_reassembly_socks5_associate_direct_and_block() {
    // 1. Start local UDP echo server
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_port = udp_echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let mut reply = b"ECHO:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = udp_echo.send_to(&reply, peer).await;
        }
    });

    // 2. Start authenticated SOCKS5 UDP ASSOCIATE server
    let (socks_port, socks_task) = spawn_mock_socks5_server("udp_u", "udp_p").await;

    // 3. Configure per-app rules: Zed -> SOCKS5 UDP, curl -> Block, others -> Direct (whitelist)
    let node_id = Uuid::now_v7();
    let router = Arc::new(ProcessFlowRouter::new());
    router.update_plan(&InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_rules: vec![
            AppRule::new(
                "Zed",
                AppMatcher::BundleId("dev.zed.Zed".to_string()),
                OutboundTarget::Node(node_id),
            ),
            AppRule::new(
                "curl",
                AppMatcher::ProcessName("curl".to_string()),
                OutboundTarget::Block,
            ),
        ],
        app_whitelist_only: true,
        target_ports: vec![TargetPortEntry {
            target: OutboundTarget::Node(node_id),
            listen_addr: "127.0.0.1".to_string(),
            listen_port: socks_port,
            socks_user: "udp_u".to_string(),
            socks_pass: "udp_p".to_string(),
            outbound_label: "SG-UDP-Node".to_string(),
        }],
        mixed_port: 7897,
        dns_hijack_addr: "127.0.0.1:23953".to_string(),
        bypass_domains: vec![],
        primary_interface: None,
        primary_gateway: None,
        vps_server_ips: vec![],
        ..Default::default()
    });

    let resolver: ProcessResolverFn = Arc::new(|local_port, is_tcp| {
        if is_tcp {
            return None;
        }
        match local_port {
            40001 => Some(RunningProcessInfo {
                pid: 101,
                name: "zed".to_string(),
                executable_path: "/Applications/Zed.app/Contents/MacOS/zed".to_string(),
                bundle_id: Some("dev.zed.Zed".to_string()),
            }),
            40002 => Some(RunningProcessInfo {
                pid: 102,
                name: "curl".to_string(),
                executable_path: "/usr/bin/curl".to_string(),
                bundle_id: None,
            }),
            _ => Some(RunningProcessInfo {
                pid: 103,
                name: "dig".to_string(),
                executable_path: "/usr/bin/dig".to_string(),
                bundle_id: None,
            }),
        }
    });

    let telemetry = DivertTelemetry::new();
    let netstack = SmoltcpNetstack::new(
        NetstackConfig::default(),
        router,
        resolver,
        Arc::clone(&telemetry),
    );

    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let stack_task = tokio::spawn(netstack.run_loop(to_stack_rx, from_stack_tx));

    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 9));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

    // A) Send UDP from Zed (40001) -> must relay over RFC 1928 SOCKS5 UDP ASSOCIATE
    let pkt_zed =
        build_udp_ip_packet(client_ip, 40001, dst_ip, echo_port, b"hello-socks5-udp").unwrap();
    to_stack_tx.send(pkt_zed).await.unwrap();

    let reply_zed = tokio::time::timeout(Duration::from_secs(3), from_stack_rx.recv())
        .await
        .expect("socks5 udp reply timeout")
        .expect("channel open");
    let (rtuple, rpayload) = parse_udp_datagram(&reply_zed).expect("valid IPv4+UDP reply packet");
    assert_eq!(rtuple.src_ip, dst_ip);
    assert_eq!(rtuple.src_port, echo_port);
    assert_eq!(rtuple.dst_ip, client_ip);
    assert_eq!(rtuple.dst_port, 40001);
    assert_eq!(rpayload, b"ECHO:hello-socks5-udp");

    // B) Send UDP from curl (40002) -> Blocked, must produce NO reply
    let pkt_blocked =
        build_udp_ip_packet(client_ip, 40002, dst_ip, echo_port, b"should-block").unwrap();
    to_stack_tx.send(pkt_blocked).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(150), from_stack_rx.recv())
            .await
            .is_err(),
        "blocked app UDP packet must not receive a reply"
    );

    // C) Send UDP from dig (40003, unmatched under whitelist) -> Direct relay
    let pkt_direct =
        build_udp_ip_packet(client_ip, 40003, dst_ip, echo_port, b"hello-direct-udp").unwrap();
    to_stack_tx.send(pkt_direct).await.unwrap();
    let reply_direct = tokio::time::timeout(Duration::from_secs(3), from_stack_rx.recv())
        .await
        .expect("direct udp reply timeout")
        .expect("channel open");
    let (dtuple, dpayload) =
        parse_udp_datagram(&reply_direct).expect("valid direct IPv4+UDP reply");
    assert_eq!(dtuple.dst_port, 40003);
    assert_eq!(dpayload, b"ECHO:hello-direct-udp");

    stack_task.abort();
    socks_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn test_smoltcp_no_deadlock_under_tiny_channels_and_rst_on_upstream_refusal() {
    // 1. Verify upstream dial refusal immediately aborts client TCP socket (RST) instead of hanging!
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener); // Closed port -> immediate ECONNREFUSED

    let router = Arc::new(ProcessFlowRouter::new());
    router.update_plan(&InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_rules: vec![],
        app_whitelist_only: true,
        target_ports: vec![],
        mixed_port: 7897,
        dns_hijack_addr: "127.0.0.1:23953".to_string(),
        bypass_domains: vec![],
        primary_interface: None,
        primary_gateway: None,
        vps_server_ips: vec![],
        ..Default::default()
    });
    let resolver: ProcessResolverFn = Arc::new(|_, _| None);
    let telemetry = DivertTelemetry::new();
    let netstack = SmoltcpNetstack::new(
        NetstackConfig::default(),
        router,
        resolver,
        Arc::clone(&telemetry),
    );

    // Intentionally tiny bounded channels (capacity = 4) to stress-test bidirectional backpressure
    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(4);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(4);
    let stack_task = tokio::spawn(netstack.run_loop(to_stack_rx, from_stack_tx));

    let mut client_dev = VirtualIpDevice::new(1500);
    let mut client_cfg = IfaceConfig::new(HardwareAddress::Ip);
    client_cfg.random_seed = 0x9988_7766;
    let epoch = StdInstant::now();
    let mut client_iface = Interface::new(client_cfg, &mut client_dev, SmolInstant::from_millis(0));
    client_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 5), 15));
    });
    let _ = client_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1));

    let mut client_sockets = SocketSet::new(vec![]);
    let bad_sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 65536]),
        tcp::SocketBuffer::new(vec![0u8; 65536]),
    );
    let bad_handle = client_sockets.add(bad_sock);
    client_sockets
        .get_mut::<tcp::Socket>(bad_handle)
        .connect(
            client_iface.context(),
            IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), dead_port),
            55111,
        )
        .unwrap();

    let mut saw_closed = false;
    // Windows Winsock retries loopback SYN for ~2.0s before returning WSAECONNREFUSED.
    let deadline = StdInstant::now() + Duration::from_secs(6);
    while StdInstant::now() < deadline {
        let now = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
        client_iface.poll(now, &mut client_dev, &mut client_sockets);
        while let Some(pkt) = client_dev.tx_queue.pop_front() {
            let _ = to_stack_tx.send(pkt).await;
        }
        while let Ok(pkt) = from_stack_rx.try_recv() {
            client_dev.rx_queue.push_back(pkt);
        }
        let now2 = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
        client_iface.poll(now2, &mut client_dev, &mut client_sockets);
        if client_sockets.get::<tcp::Socket>(bad_handle).state() == tcp::State::Closed {
            saw_closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        saw_closed,
        "client socket must promptly receive RST and transition to Closed on upstream refusal"
    );

    stack_task.abort();
}

#[tokio::test]
async fn test_smoltcp_dns_hijack_direct_and_bypass_pids_remediation() {
    use std::collections::HashSet;

    // 1. Local mock DNS responder (represents sidecar DNS inbound on loopback)
    let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns_sock.local_addr().unwrap();
    let dns_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
            let mut reply = b"DNS:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = dns_sock.send_to(&reply, peer).await;
        }
    });

    // 2. Local echo server for bypass_pids Direct test
    let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_sock.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
            let mut reply = b"ECHO:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = echo_sock.send_to(&reply, peer).await;
        }
    });

    // 3. NormalApp routes to a dead SOCKS5 port with force_dns_hijack=true (proving port 53 dials dns_addr directly,
    //    not the dead SOCKS5), while Sidecar routes to Block (proving bypass_pids forces Direct).
    let dead_socks_node = Uuid::now_v7();
    let mut normal_rule = AppRule::new(
        "NormalApp",
        AppMatcher::ProcessName("normal".to_string()),
        OutboundTarget::Node(dead_socks_node),
    );
    normal_rule.force_dns_hijack = true;
    let router = Arc::new(ProcessFlowRouter::new());
    router.update_plan(&InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_rules: vec![
            normal_rule,
            AppRule::new(
                "Sidecar",
                AppMatcher::ProcessName("sing-box".to_string()),
                OutboundTarget::Block,
            ),
        ],
        target_ports: vec![TargetPortEntry {
            target: OutboundTarget::Node(dead_socks_node),
            listen_addr: "127.0.0.1".to_string(),
            listen_port: 1, // unreachable SOCKS5 port
            socks_user: String::new(),
            socks_pass: String::new(),
            outbound_label: "DeadSocks".to_string(),
        }],
        app_whitelist_only: false,
        mixed_port: 7897,
        dns_hijack_addr: dns_addr.to_string(),
        ..Default::default()
    });

    let resolver: ProcessResolverFn = Arc::new(|local_port, is_tcp| {
        if is_tcp {
            return None;
        }
        match local_port {
            41001 => Some(RunningProcessInfo {
                pid: 5001,
                name: "normal".to_string(),
                executable_path: "/usr/bin/normal".to_string(),
                bundle_id: None,
            }),
            41002 => Some(RunningProcessInfo {
                pid: 9999,
                name: "sing-box".to_string(),
                executable_path: "/usr/local/bin/sing-box".to_string(),
                bundle_id: None,
            }),
            _ => None,
        }
    });

    let mut bypass_set = HashSet::new();
    bypass_set.insert(9999u32);
    let cfg = NetstackConfig {
        dns_hijack_addr: Some(dns_addr),
        bypass_pids: Some(Arc::new(parking_lot::RwLock::new(bypass_set))),
        ..Default::default()
    };

    let telemetry = DivertTelemetry::new();
    let netstack = SmoltcpNetstack::new(cfg, router, resolver, telemetry);
    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let stack_task = tokio::spawn(netstack.run_loop(to_stack_rx, from_stack_tx));

    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10));
    let remote_dns = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

    // A) Send TWO consecutive DNS packets to 8.8.8.8:53 -> both must hijack directly to dns_addr
    //    and return spoofed source 8.8.8.8:53!
    for query in [b"q1".as_slice(), b"q2".as_slice()] {
        let pkt = build_udp_ip_packet(client_ip, 41001, remote_dns, 53, query).unwrap();
        to_stack_tx.send(pkt).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), from_stack_rx.recv())
            .await
            .expect("dns hijack reply timeout")
            .expect("channel open");
        let (rtuple, rpayload) = parse_udp_datagram(&reply).expect("valid dns reply packet");
        assert_eq!(rtuple.src_ip, remote_dns);
        assert_eq!(rtuple.src_port, 53);
        assert_eq!(rtuple.dst_port, 41001);
        let mut expected = b"DNS:".to_vec();
        expected.extend_from_slice(query);
        assert_eq!(rpayload, expected);
    }

    // B) Send UDP from PID 9999 (in bypass_pids) -> must bypass router Block as Direct!
    let loop_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let pkt_bypass =
        build_udp_ip_packet(client_ip, 41002, loop_ip, echo_port, b"bypass-ok").unwrap();
    to_stack_tx.send(pkt_bypass).await.unwrap();
    let reply_bypass = tokio::time::timeout(Duration::from_secs(2), from_stack_rx.recv())
        .await
        .expect("bypass_pids direct udp reply timeout")
        .expect("channel open");
    let (_, bpayload) = parse_udp_datagram(&reply_bypass).expect("valid bypass reply");
    assert_eq!(bpayload, b"ECHO:bypass-ok");

    stack_task.abort();
    dns_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn test_smoltcp_tcp_block_immediate_rst_sni_telemetry_and_close_connection() {
    // 1. Upstream server that reads ClientHello and stays open until aborted via NetstackControl
    let hold_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_port = hold_listener.local_addr().unwrap().port();
    let hold_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = hold_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let (socks_port, socks_task) = spawn_mock_socks5_server("u_sni", "p_sni").await;

    let node_id = Uuid::now_v7();
    let router = Arc::new(ProcessFlowRouter::new());
    router.update_plan(&InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_rules: vec![
            AppRule::new(
                "BlockedCurl",
                AppMatcher::ProcessName("curl".to_string()),
                OutboundTarget::Block,
            ),
            AppRule::new(
                "Safari",
                AppMatcher::BundleId("com.apple.Safari".to_string()),
                OutboundTarget::Node(node_id),
            ),
        ],
        app_whitelist_only: true,
        target_ports: vec![TargetPortEntry {
            target: OutboundTarget::Node(node_id),
            listen_addr: "127.0.0.1".to_string(),
            listen_port: socks_port,
            socks_user: "u_sni".to_string(),
            socks_pass: "p_sni".to_string(),
            outbound_label: "SNI-Node".to_string(),
        }],
        ..Default::default()
    });

    let resolver: ProcessResolverFn = Arc::new(|local_port, is_tcp| {
        if !is_tcp {
            return None;
        }
        match local_port {
            56001 => Some(RunningProcessInfo {
                pid: 7001,
                name: "curl".to_string(),
                executable_path: "/usr/bin/curl".to_string(),
                bundle_id: None,
            }),
            56002 => Some(RunningProcessInfo {
                pid: 7002,
                name: "Safari".to_string(),
                executable_path: "/Applications/Safari.app/Contents/MacOS/Safari".to_string(),
                bundle_id: Some("com.apple.Safari".to_string()),
            }),
            _ => None,
        }
    });

    let telemetry = DivertTelemetry::new();
    let netstack = SmoltcpNetstack::new(
        NetstackConfig::default(),
        router,
        resolver,
        Arc::clone(&telemetry),
    );
    let control = netstack.control();

    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(128);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(128);
    let stack_task = tokio::spawn(netstack.run_loop(to_stack_rx, from_stack_tx));

    let mut client_dev = VirtualIpDevice::new(1500);
    let mut client_cfg = IfaceConfig::new(HardwareAddress::Ip);
    client_cfg.random_seed = 0x55AA_1122;
    let epoch = StdInstant::now();
    let mut client_iface = Interface::new(client_cfg, &mut client_dev, SmolInstant::from_millis(0));
    client_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 20), 15));
    });
    let _ = client_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1));

    let mut client_sockets = SocketSet::new(vec![]);

    // A) Blocked TCP SYN (port 56001) must immediately receive synthesized RST+ACK (< 200ms)
    let blocked_handle = client_sockets.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 16384]),
        tcp::SocketBuffer::new(vec![0u8; 16384]),
    ));
    client_sockets
        .get_mut::<tcp::Socket>(blocked_handle)
        .connect(
            client_iface.context(),
            IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), hold_port),
            56001,
        )
        .unwrap();

    let rst_deadline = StdInstant::now() + Duration::from_millis(250);
    let mut blocked_closed = false;
    while StdInstant::now() < rst_deadline {
        let now = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
        client_iface.poll(now, &mut client_dev, &mut client_sockets);
        while let Some(pkt) = client_dev.tx_queue.pop_front() {
            to_stack_tx.send(pkt).await.unwrap();
        }
        while let Ok(pkt) = from_stack_rx.try_recv() {
            client_dev.rx_queue.push_back(pkt);
        }
        let now2 = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
        client_iface.poll(now2, &mut client_dev, &mut client_sockets);
        if client_sockets.get::<tcp::Socket>(blocked_handle).state() == tcp::State::Closed {
            blocked_closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(
        blocked_closed,
        "FlowAction::Block SYN must immediately receive synthesized TCP RST+ACK"
    );

    // B) Allowed TCP flow (port 56002) upgrades `target_host` via HTTP Host / SNI and aborts via `close_connection`
    let sni_handle = client_sockets.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 16384]),
        tcp::SocketBuffer::new(vec![0u8; 16384]),
    ));
    client_sockets
        .get_mut::<tcp::Socket>(sni_handle)
        .connect(
            client_iface.context(),
            IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), hold_port),
            56002,
        )
        .unwrap();

    let http_probe = b"GET / HTTP/1.1\r\nHost: sni.cloudflare.com\r\n\r\n";
    let mut sent_probe = false;
    let mut upgraded_conn_id: Option<String> = None;
    let sni_deadline = StdInstant::now() + Duration::from_secs(2);
    while StdInstant::now() < sni_deadline {
        let now = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
        client_iface.poll(now, &mut client_dev, &mut client_sockets);
        while let Some(pkt) = client_dev.tx_queue.pop_front() {
            to_stack_tx.send(pkt).await.unwrap();
        }
        while let Ok(pkt) = from_stack_rx.try_recv() {
            client_dev.rx_queue.push_back(pkt);
        }
        let now2 = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
        client_iface.poll(now2, &mut client_dev, &mut client_sockets);

        let sock = client_sockets.get_mut::<tcp::Socket>(sni_handle);
        if sock.can_send() && !sent_probe {
            let _ = sock.send_slice(http_probe);
            sent_probe = true;
        }
        if let Some(conn) = telemetry
            .snapshot_connections()
            .into_iter()
            .find(|c| c.target_host == "sni.cloudflare.com")
        {
            upgraded_conn_id = Some(conn.id);
            break;
        }
        tokio::time::sleep(Duration::from_millis(3)).await;
    }

    let conn_id =
        upgraded_conn_id.expect("telemetry target_host should upgrade to sni.cloudflare.com");
    assert!(
        control.close_connection(&conn_id).await,
        "NetstackControl::close_connection should find and abort active TCP session"
    );
    assert!(
        !telemetry
            .snapshot_connections()
            .iter()
            .any(|c| c.id == conn_id),
        "closed connection must be removed from active telemetry snapshot"
    );

    stack_task.abort();
    socks_task.abort();
    hold_task.abort();
}

#[tokio::test]
async fn test_smoltcp_full_cone_udp_multiplexing_and_malformed_socks5_resilience() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Start TWO distinct destination UDP echo servers
    let echo_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port_a = echo_a.local_addr().unwrap().port();
    let task_a = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((n, peer)) = echo_a.recv_from(&mut buf).await {
            let mut out = b"A:".to_vec();
            out.extend_from_slice(&buf[..n]);
            let _ = echo_a.send_to(&out, peer).await;
        }
    });

    let echo_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port_b = echo_b.local_addr().unwrap().port();
    let task_b = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((n, peer)) = echo_b.recv_from(&mut buf).await {
            let mut out = b"B:".to_vec();
            out.extend_from_slice(&buf[..n]);
            let _ = echo_b.send_to(&out, peer).await;
        }
    });

    // Custom SOCKS5 UDP ASSOCIATE server that counts associations and injects malformed frames
    let associate_count = Arc::new(AtomicUsize::new(0));
    let associate_count_srv = Arc::clone(&associate_count);
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let socks_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = socks_listener.accept().await {
            let counter = Arc::clone(&associate_count_srv);
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if stream.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&[0x05, 0x00]).await; // no-auth
                let mut req = [0u8; 10];
                if stream.read_exact(&mut req).await.is_err() || req[1] != 0x03 {
                    return;
                }
                counter.fetch_add(1, Ordering::SeqCst);

                let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let relay_port = relay_sock.local_addr().unwrap().port();
                let mut reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0];
                reply[8..10].copy_from_slice(&relay_port.to_be_bytes());
                let _ = stream.write_all(&reply).await;

                let relay_task = tokio::spawn(async move {
                    let upstream_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let mut cbuf = [0u8; 4096];
                    let mut ubuf = [0u8; 4096];
                    let mut client_peer: Option<SocketAddr> = None;
                    loop {
                        tokio::select! {
                            Ok((n, peer)) = relay_sock.recv_from(&mut cbuf) => {
                                client_peer = Some(peer);
                                // Inject a malformed SOCKS5 UDP frame (`FRAG=1`, invalid `ATYP=0xFE`) BEFORE forwarding!
                                let _ = relay_sock.send_to(&[0x00, 0x00, 0x01, 0xFE], peer).await;
                                if let Ok((dst, payload)) = parse_socks5_udp_datagram(&cbuf[..n]) {
                                    let _ = upstream_udp.send_to(&payload, dst).await;
                                }
                            }
                            Ok((n, src)) = upstream_udp.recv_from(&mut ubuf) => {
                                if let Some(cpeer) = client_peer {
                                    let mut frame = vec![0, 0, 0, 0x01];
                                    if let IpAddr::V4(v4) = src.ip() {
                                        frame.extend_from_slice(&v4.octets());
                                    }
                                    frame.extend_from_slice(&src.port().to_be_bytes());
                                    frame.extend_from_slice(&ubuf[..n]);
                                    let _ = relay_sock.send_to(&frame, cpeer).await;
                                }
                            }
                        }
                    }
                });
                let mut drain = [0u8; 8];
                let _ = stream.read(&mut drain).await;
                relay_task.abort();
            });
        }
    });

    let node_id = Uuid::now_v7();
    let router = Arc::new(ProcessFlowRouter::new());
    router.update_plan(&InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_rules: vec![AppRule::new(
            "QuicClient",
            AppMatcher::ProcessName("quic-app".to_string()),
            OutboundTarget::Node(node_id),
        )],
        app_whitelist_only: true,
        target_ports: vec![TargetPortEntry {
            target: OutboundTarget::Node(node_id),
            listen_addr: "127.0.0.1".to_string(),
            listen_port: socks_port,
            socks_user: String::new(),
            socks_pass: String::new(),
            outbound_label: "FullCone-Node".to_string(),
        }],
        ..Default::default()
    });

    let resolver: ProcessResolverFn = Arc::new(|local_port, is_tcp| {
        (!is_tcp && local_port == 45000).then(|| RunningProcessInfo {
            pid: 8800,
            name: "quic-app".to_string(),
            executable_path: "/usr/local/bin/quic-app".to_string(),
            bundle_id: None,
        })
    });

    let telemetry = DivertTelemetry::new();
    let netstack = SmoltcpNetstack::new(
        NetstackConfig::default(),
        router,
        resolver,
        Arc::clone(&telemetry),
    );
    let control = netstack.control();

    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let stack_task = tokio::spawn(netstack.run_loop(to_stack_rx, from_stack_tx));

    let src_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 33));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

    // Send datagrams from the SAME `(src_ip, 45000)` to TWO different destination ports (`port_a` and `port_b`)
    let pkt1 = build_udp_ip_packet(src_ip, 45000, dst_ip, port_a, b"ping-1").unwrap();
    to_stack_tx.send(pkt1).await.unwrap();
    let rep1 = tokio::time::timeout(Duration::from_secs(2), from_stack_rx.recv())
        .await
        .expect("reply 1 timeout")
        .unwrap();
    let (t1, p1) = parse_udp_datagram(&rep1).unwrap();
    assert_eq!(t1.src_port, port_a);
    assert_eq!(t1.dst_port, 45000);
    assert_eq!(p1, b"A:ping-1");

    let pkt2 = build_udp_ip_packet(src_ip, 45000, dst_ip, port_b, b"ping-2").unwrap();
    to_stack_tx.send(pkt2).await.unwrap();
    let rep2 = tokio::time::timeout(Duration::from_secs(2), from_stack_rx.recv())
        .await
        .expect("reply 2 timeout")
        .unwrap();
    let (t2, p2) = parse_udp_datagram(&rep2).unwrap();
    assert_eq!(t2.src_port, port_b);
    assert_eq!(t2.dst_port, 45000);
    assert_eq!(p2, b"B:ping-2");

    // Full-Cone NAT MUST have opened only ONE SOCKS5 UDP ASSOCIATE session for both destinations!
    assert_eq!(
        associate_count.load(Ordering::SeqCst),
        1,
        "Full-Cone UDP endpoint must multiplex multiple remote destinations over 1 SOCKS5 association"
    );

    // `close_all_connections` tears down active UDP NAT endpoints
    let closed_count = control.close_all_connections().await;
    assert!(closed_count >= 1);

    stack_task.abort();
    socks_task.abort();
    task_a.abort();
    task_b.abort();
}

#[tokio::test]
async fn test_smoltcp_udp_binding_invalidated_on_reload_and_close_all_connections() {
    // Upstream UDP echo server that prefixes replies with the tag it received
    let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_sock.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
            let _ = echo_sock.send_to(&buf[..n], peer).await;
        }
    });

    // Two distinct SOCKS5 UDP relays that tag payloads with `SOCKS_A:` and `SOCKS_B:` so we can
    // prove which outbound relayed each datagram from the exact same `(src_ip, src_port)`.
    async fn spawn_tagged_socks5_udp(tag: &'static [u8]) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut head = [0u8; 2];
                    if stream.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; head[1] as usize];
                    if stream.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    let _ = stream.write_all(&[0x05, 0x00]).await;
                    let mut req = [0u8; 10];
                    if stream.read_exact(&mut req).await.is_err() || req[1] != 0x03 {
                        return;
                    }
                    let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let relay_port = relay_sock.local_addr().unwrap().port();
                    let mut reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0];
                    reply[8..10].copy_from_slice(&relay_port.to_be_bytes());
                    if stream.write_all(&reply).await.is_err() {
                        return;
                    }
                    let relay_task = tokio::spawn(async move {
                        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                        let mut cbuf = [0u8; 4096];
                        let mut ubuf = [0u8; 4096];
                        let mut cpeer: Option<SocketAddr> = None;
                        loop {
                            tokio::select! {
                                Ok((n, peer)) = relay_sock.recv_from(&mut cbuf) => {
                                    cpeer = Some(peer);
                                    if let Ok((dst, payload)) = parse_socks5_udp_datagram(&cbuf[..n]) {
                                        let mut tagged = tag.to_vec();
                                        tagged.extend_from_slice(&payload);
                                        let _ = upstream.send_to(&tagged, dst).await;
                                    }
                                }
                                Ok((n, src)) = upstream.recv_from(&mut ubuf) => {
                                    if let Some(peer) = cpeer {
                                        let mut frame = vec![0, 0, 0, 0x01];
                                        if let IpAddr::V4(v4) = src.ip() {
                                            frame.extend_from_slice(&v4.octets());
                                        }
                                        frame.extend_from_slice(&src.port().to_be_bytes());
                                        frame.extend_from_slice(&ubuf[..n]);
                                        let _ = relay_sock.send_to(&frame, peer).await;
                                    }
                                }
                            }
                        }
                    });
                    let mut drain = [0u8; 8];
                    let _ = stream.read(&mut drain).await;
                    relay_task.abort();
                });
            }
        });
        (port, handle)
    }

    let (socks_a_port, socks_a_task) = spawn_tagged_socks5_udp(b"SOCKS_A:").await;
    let (socks_b_port, socks_b_task) = spawn_tagged_socks5_udp(b"SOCKS_B:").await;

    let node_a = Uuid::now_v7();
    let node_b = Uuid::now_v7();
    let router = Arc::new(ProcessFlowRouter::new());

    // Start in Direct mode (`proxy_port = 0`)
    router.update_plan(&InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_whitelist_only: true,
        ..Default::default()
    });

    let resolver: ProcessResolverFn = Arc::new(|local_port, _is_tcp| {
        (local_port == 46001 || local_port == 56099).then(|| RunningProcessInfo {
            pid: 6100,
            name: "quic-browser".to_string(),
            executable_path: "/Applications/Browser.app/Contents/MacOS/Browser".to_string(),
            bundle_id: Some("com.example.Browser".to_string()),
        })
    });

    let telemetry = DivertTelemetry::new();
    let netstack = SmoltcpNetstack::new(
        NetstackConfig::default(),
        Arc::clone(&router),
        resolver,
        Arc::clone(&telemetry),
    );
    let control = netstack.control();

    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let stack_task = tokio::spawn(netstack.run_loop(to_stack_rx, from_stack_tx));

    let src_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 40));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

    // 1. Initial datagram binds `(src_ip, 46001) -> proxy_port=0` (Direct)
    to_stack_tx
        .send(build_udp_ip_packet(src_ip, 46001, dst_ip, echo_port, b"step1").unwrap())
        .await
        .unwrap();
    let rep1 = tokio::time::timeout(Duration::from_secs(2), from_stack_rx.recv())
        .await
        .expect("step1 direct timeout")
        .unwrap();
    assert_eq!(parse_udp_datagram(&rep1).unwrap().1, b"step1");

    // 2. Reload rules to route Browser -> `socks_a_port` (without `close_all_connections`!)
    //    `plan_epoch` auto-reconcile must immediately evict `proxy_port = 0` from `udp_port_binding`!
    router.update_plan(&InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_rules: vec![AppRule::new(
            "Browser",
            AppMatcher::BundleId("com.example.Browser".to_string()),
            OutboundTarget::Node(node_a),
        )],
        app_whitelist_only: true,
        target_ports: vec![TargetPortEntry {
            target: OutboundTarget::Node(node_a),
            listen_addr: "127.0.0.1".to_string(),
            listen_port: socks_a_port,
            socks_user: String::new(),
            socks_pass: String::new(),
            outbound_label: "NodeA".to_string(),
        }],
        ..Default::default()
    });

    to_stack_tx
        .send(build_udp_ip_packet(src_ip, 46001, dst_ip, echo_port, b"step2").unwrap())
        .await
        .unwrap();
    let rep2 = tokio::time::timeout(Duration::from_secs(2), from_stack_rx.recv())
        .await
        .expect("step2 socks_a timeout")
        .unwrap();
    assert_eq!(parse_udp_datagram(&rep2).unwrap().1, b"SOCKS_A:step2");

    // 3. Switch Browser from `socks_a_port` -> `socks_b_port` and notify reload
    router.update_plan(&InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_rules: vec![AppRule::new(
            "Browser",
            AppMatcher::BundleId("com.example.Browser".to_string()),
            OutboundTarget::Node(node_b),
        )],
        app_whitelist_only: true,
        target_ports: vec![TargetPortEntry {
            target: OutboundTarget::Node(node_b),
            listen_addr: "127.0.0.1".to_string(),
            listen_port: socks_b_port,
            socks_user: String::new(),
            socks_pass: String::new(),
            outbound_label: "NodeB".to_string(),
        }],
        ..Default::default()
    });
    control.notify_reload().await;

    to_stack_tx
        .send(build_udp_ip_packet(src_ip, 46001, dst_ip, echo_port, b"step3").unwrap())
        .await
        .unwrap();
    let rep3 = tokio::time::timeout(Duration::from_secs(2), from_stack_rx.recv())
        .await
        .expect("step3 socks_b timeout")
        .unwrap();
    assert_eq!(parse_udp_datagram(&rep3).unwrap().1, b"SOCKS_B:step3");

    // 4. `close_all_connections` clears UDP NAT table cleanly and subsequent packets re-bind cleanly
    assert!(control.close_all_connections().await >= 1);
    to_stack_tx
        .send(build_udp_ip_packet(src_ip, 46001, dst_ip, echo_port, b"step4").unwrap())
        .await
        .unwrap();
    let rep4 = tokio::time::timeout(Duration::from_secs(2), from_stack_rx.recv())
        .await
        .expect("step4 post-close timeout")
        .unwrap();
    assert_eq!(parse_udp_datagram(&rep4).unwrap().1, b"SOCKS_B:step4");

    // 5. Switch global `default_outbound` to `OutboundTarget::Block` -> existing UDP socket on 46001
    //    must immediately drop packets instead of leaking through `socks_b` or `Direct`!
    router.update_plan(
        &InterceptionPlan {
            mode: EngineMode::UtunSplit,
            app_whitelist_only: false,
            ..Default::default()
        }
        .with_default_outbound(OutboundTarget::Block),
    );
    to_stack_tx
        .send(build_udp_ip_packet(src_ip, 46001, dst_ip, echo_port, b"step5-blocked").unwrap())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(180), from_stack_rx.recv())
            .await
            .is_err(),
        "default_outbound == Block must drop UDP datagrams after reload"
    );

    stack_task.abort();
    socks_a_task.abort();
    socks_b_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn test_smoltcp_dns_hijack_sentinel_tunnels_over_socks5_and_live_bypass_pids() {
    use std::collections::HashSet;

    // Mock upstream DNS server reachable ONLY via our mock SOCKS5 server on loopback
    let upstream_dns_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_dns_port = upstream_dns_udp.local_addr().unwrap().port();
    let dns_udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = upstream_dns_udp.recv_from(&mut buf).await {
            let mut resp = b"TUNNELED_DNS:".to_vec();
            resp.extend_from_slice(&buf[..n]);
            let _ = upstream_dns_udp.send_to(&resp, peer).await;
        }
    });

    // Mock SOCKS5 server that redirects port-53 UDP/TCP targets to `127.0.0.1:upstream_dns_port`
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let socks_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = socks_listener.accept().await {
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if stream.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&[0x05, 0x00]).await;
                let mut req = [0u8; 10];
                if stream.read_exact(&mut req).await.is_err() {
                    return;
                }
                if req[1] == 0x03 {
                    let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let relay_port = relay_sock.local_addr().unwrap().port();
                    let mut reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0];
                    reply[8..10].copy_from_slice(&relay_port.to_be_bytes());
                    if stream.write_all(&reply).await.is_err() {
                        return;
                    }
                    let relay_task = tokio::spawn(async move {
                        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                        let mut cbuf = [0u8; 4096];
                        let mut ubuf = [0u8; 4096];
                        let mut cpeer: Option<SocketAddr> = None;
                        let mut orig_dst: Option<SocketAddr> = None;
                        loop {
                            tokio::select! {
                                Ok((n, peer)) = relay_sock.recv_from(&mut cbuf) => {
                                    cpeer = Some(peer);
                                    if let Ok((dst, payload)) = parse_socks5_udp_datagram(&cbuf[..n]) {
                                        // Verify SmoltpcNetstack NEVER sent 198.18.0.0/15 as the remote DNS target!
                                        assert!(
                                            !is_tun_or_fake_ip_addr(dst.ip()),
                                            "SOCKS5 DNS target must not be a synthetic 198.18.0.0/15 IP: {dst}"
                                        );
                                        assert_eq!(dst.port(), 53);
                                        orig_dst = Some(dst);
                                        let _ = upstream
                                            .send_to(&payload, SocketAddr::from(([127, 0, 0, 1], upstream_dns_port)))
                                            .await;
                                    }
                                }
                                Ok((n, _)) = upstream.recv_from(&mut ubuf) => {
                                    if let (Some(peer), Some(odst)) = (cpeer, orig_dst) {
                                        let mut frame = vec![0, 0, 0, 0x01];
                                        if let IpAddr::V4(v4) = odst.ip() {
                                            frame.extend_from_slice(&v4.octets());
                                        }
                                        frame.extend_from_slice(&53u16.to_be_bytes());
                                        frame.extend_from_slice(&ubuf[..n]);
                                        let _ = relay_sock.send_to(&frame, peer).await;
                                    }
                                }
                            }
                        }
                    });
                    let mut drain = [0u8; 8];
                    let _ = stream.read(&mut drain).await;
                    relay_task.abort();
                }
            });
        }
    });

    // Local UDP echo server for testing live `bypass_pids` add/remove in-place
    let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_sock.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
            let _ = echo_sock.send_to(&buf[..n], peer).await;
        }
    });

    let router = Arc::new(ProcessFlowRouter::new());
    router.update_plan(&InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_rules: vec![AppRule::new(
            "SidecarCandidate",
            AppMatcher::ProcessName("xray".to_string()),
            OutboundTarget::Block,
        )],
        app_whitelist_only: false,
        target_ports: vec![TargetPortEntry {
            target: OutboundTarget::DefaultOutbound,
            listen_addr: "127.0.0.1".to_string(),
            listen_port: socks_port,
            socks_user: String::new(),
            socks_pass: String::new(),
            outbound_label: "DefaultSocks".to_string(),
        }],
        mixed_port: socks_port,
        dns_hijack_addr: "198.18.0.1:53".to_string(),
        ..Default::default()
    });

    let resolver: ProcessResolverFn = Arc::new(|local_port, _is_tcp| match local_port {
        47001 | 47002 => Some(RunningProcessInfo {
            pid: 5100,
            name: "mDNSResponder".to_string(),
            executable_path: "/usr/sbin/mDNSResponder".to_string(),
            bundle_id: None,
        }),
        47777 => Some(RunningProcessInfo {
            pid: 7777,
            name: "xray".to_string(),
            executable_path: "/usr/local/bin/xray".to_string(),
            bundle_id: None,
        }),
        _ => None,
    });

    let shared_iface = Arc::new(parking_lot::RwLock::new(Some(
        "nonexistent_phys_nic0".to_string(),
    )));
    let shared_dns = Arc::new(parking_lot::RwLock::new(Some(
        "198.18.0.1:53".parse::<SocketAddr>().unwrap(),
    )));
    let shared_bypass = Arc::new(parking_lot::RwLock::new(HashSet::<u32>::new()));

    let netstack = SmoltcpNetstack::new(
        NetstackConfig {
            shared_outbound_interface: Some(Arc::clone(&shared_iface)),
            dns_hijack_addr: Some("198.18.0.1:53".parse().unwrap()),
            shared_dns_hijack_addr: Some(Arc::clone(&shared_dns)),
            bypass_pids: Some(Arc::clone(&shared_bypass)),
            ..Default::default()
        },
        Arc::clone(&router),
        resolver,
        DivertTelemetry::new(),
    );

    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let stack_task = tokio::spawn(netstack.run_loop(to_stack_rx, from_stack_tx));

    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 55));

    // A) Querying macOS sentinel `198.18.0.2:53` when `dns_hijack_addr == 198.18.0.1:53` MUST NOT
    //    touch `nonexistent_phys_nic0` (which would fail!), must tunnel via SOCKS5 to `1.1.1.1:53`,
    //    and must spoof the reply source back to `198.18.0.2:53`!
    let sentinel_dns = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
    to_stack_tx
        .send(build_udp_ip_packet(client_ip, 47001, sentinel_dns, 53, b"example.com").unwrap())
        .await
        .unwrap();
    let dns_rep = tokio::time::timeout(Duration::from_secs(2), from_stack_rx.recv())
        .await
        .expect("tunneled sentinel DNS reply timeout")
        .unwrap();
    let (dtuple, dpayload) = parse_udp_datagram(&dns_rep).unwrap();
    assert_eq!(dtuple.src_ip, sentinel_dns);
    assert_eq!(dtuple.src_port, 53);
    assert_eq!(dtuple.dst_port, 47001);
    assert_eq!(dpayload, b"TUNNELED_DNS:example.com");

    // B) Hot-switching `shared_dns_hijack_addr` to an unreachable loopback port (`127.0.0.1:<dead>`)
    //    must seamlessly fall back to tunneling over SOCKS5 without dropping the first query!
    let dead_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_dns_addr = dead_udp.local_addr().unwrap();
    drop(dead_udp);
    *shared_dns.write() = Some(dead_dns_addr);

    let public_dns = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    to_stack_tx
        .send(build_udp_ip_packet(client_ip, 47002, public_dns, 53, b"fallback.org").unwrap())
        .await
        .unwrap();
    let fb_rep = tokio::time::timeout(Duration::from_secs(2), from_stack_rx.recv())
        .await
        .expect("loopback-refused SOCKS5 DNS fallback timeout")
        .unwrap();
    let (ftuple, fpayload) = parse_udp_datagram(&fb_rep).unwrap();
    assert_eq!(ftuple.src_ip, public_dns);
    assert_eq!(ftuple.src_port, 53);
    assert_eq!(fpayload, b"TUNNELED_DNS:fallback.org");

    // C) Live `bypass_pids` update in-place:
    //    Clear `shared_iface` to `None` so loopback Direct succeeds when bypassed.
    *shared_iface.write() = None;
    let loop_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

    // Initially PID 7777 is NOT in `bypass_pids` -> rule `Block` drops UDP
    to_stack_tx
        .send(build_udp_ip_packet(client_ip, 47777, loop_ip, echo_port, b"blocked-before").unwrap())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(150), from_stack_rx.recv())
            .await
            .is_err()
    );

    // Add PID 7777 to `bypass_pids` in-place -> immediately bypasses as Direct!
    shared_bypass.write().insert(7777);
    to_stack_tx
        .send(build_udp_ip_packet(client_ip, 47777, loop_ip, echo_port, b"live-bypass").unwrap())
        .await
        .unwrap();
    let byp_rep = tokio::time::timeout(Duration::from_secs(2), from_stack_rx.recv())
        .await
        .expect("live bypass_pids reply timeout")
        .unwrap();
    assert_eq!(parse_udp_datagram(&byp_rep).unwrap().1, b"live-bypass");

    // Remove PID 7777 from `bypass_pids` in-place -> cached `udp_port_binding` on `(client_ip, 47777)`
    // immediately detects `was_bypassed != is_bypassed_pid(7777)`, evicts Direct relay, and drops!
    shared_bypass.write().remove(&7777);
    to_stack_tx
        .send(build_udp_ip_packet(client_ip, 47777, loop_ip, echo_port, b"blocked-after").unwrap())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(150), from_stack_rx.recv())
            .await
            .is_err(),
        "removing PID from bypass_pids must immediately invalidate its cached Direct UDP binding"
    );

    stack_task.abort();
    socks_task.abort();
    dns_udp_task.abort();
    echo_task.abort();
}

fn synth_raw_tcp_ip_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq_num: u32,
    ack_num: Option<u32>,
    control: smoltcp::wire::TcpControl,
    psh: bool,
    payload: &[u8],
) -> Vec<u8> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpPacket, TcpRepr, TcpSeqNumber,
    };

    let checksum_caps = ChecksumCapabilities::default();
    let tcp_repr = TcpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
        control,
        seq_number: TcpSeqNumber(seq_num as i32),
        ack_number: ack_num.map(|a| TcpSeqNumber(a as i32)),
        window_len: 65535,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    };
    let tcp_len = tcp_repr.buffer_len();

    match (src.ip(), dst.ip()) {
        (IpAddr::V4(sv4), IpAddr::V4(dv4)) => {
            let ip_repr = Ipv4Repr {
                src_addr: sv4,
                dst_addr: dv4,
                next_header: IpProtocol::Tcp,
                payload_len: tcp_len,
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_len];
            let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt, &checksum_caps);
            let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
            tcp_repr.emit(
                &mut tcp_pkt,
                &IpAddress::Ipv4(sv4),
                &IpAddress::Ipv4(dv4),
                &checksum_caps,
            );
            if psh {
                tcp_pkt.set_psh(true);
                tcp_pkt.fill_checksum(&IpAddress::Ipv4(sv4), &IpAddress::Ipv4(dv4));
            }
            buf
        }
        (IpAddr::V6(sv6), IpAddr::V6(dv6)) => {
            let ip_repr = Ipv6Repr {
                src_addr: sv6,
                dst_addr: dv6,
                next_header: IpProtocol::Tcp,
                payload_len: tcp_len,
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_len];
            let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt);
            let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
            tcp_repr.emit(
                &mut tcp_pkt,
                &IpAddress::Ipv6(sv6),
                &IpAddress::Ipv6(dv6),
                &checksum_caps,
            );
            if psh {
                tcp_pkt.set_psh(true);
                tcp_pkt.fill_checksum(&IpAddress::Ipv6(sv6), &IpAddress::Ipv6(dv6));
            }
            buf
        }
        _ => unreachable!("mismatched IP versions"),
    }
}

#[tokio::test]
async fn test_smoltcp_unknown_midstream_tcp_emits_immediate_valid_rst_v4_and_v6() {
    use smoltcp::wire::{
        IpListenEndpoint, Ipv4Packet, Ipv6Packet, TcpControl, TcpPacket, TcpSeqNumber,
    };
    use std::net::Ipv6Addr;

    let router = Arc::new(ProcessFlowRouter::new());
    router.update_plan(&InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_whitelist_only: true,
        ..Default::default()
    });
    let resolver: ProcessResolverFn = Arc::new(|_, _| None);
    let telemetry = DivertTelemetry::new();
    let netstack = SmoltcpNetstack::new(
        NetstackConfig::default(),
        router,
        resolver,
        Arc::clone(&telemetry),
    );

    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(64);
    let stack_task = tokio::spawn(netstack.run_loop(to_stack_rx, from_stack_tx));

    // 1. IPv4 unknown mid-stream `PSH+ACK` (reproducing pre-TUN WeChat `192.168.1.24:56422 -> 14.116.242.216:80`)
    let v4_client = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 24));
    let v4_server = IpAddr::V4(Ipv4Addr::new(14, 116, 242, 216));
    let psh_ack_v4 = synth_raw_tcp_ip_packet(
        SocketAddr::new(v4_client, 56422),
        SocketAddr::new(v4_server, 80),
        0x1122_3344,
        Some(0x5566_7788),
        TcpControl::None,
        true,
        b"POST /mmtls/00000001 HTTP/1.1\r\nHost: short.weixin.qq.com\r\n\r\n",
    );
    to_stack_tx.send(psh_ack_v4).await.unwrap();

    let rst_v4_raw = tokio::time::timeout(Duration::from_millis(500), from_stack_rx.recv())
        .await
        .expect("expected immediate IPv4 TCP RST for unknown mid-stream PSH+ACK")
        .unwrap();
    let ip4 = Ipv4Packet::new_checked(&rst_v4_raw).expect("valid IPv4 packet");
    assert!(ip4.verify_checksum(), "IPv4 header checksum must be valid");
    assert_eq!(ip4.src_addr(), Ipv4Addr::new(14, 116, 242, 216));
    assert_eq!(ip4.dst_addr(), Ipv4Addr::new(192, 168, 1, 24));
    let tcp4 = TcpPacket::new_checked(ip4.payload()).expect("valid TCP segment");
    assert!(
        tcp4.verify_checksum(
            &IpAddress::Ipv4(ip4.src_addr()),
            &IpAddress::Ipv4(ip4.dst_addr()),
        ),
        "IPv4 TCP checksum must be valid"
    );
    assert_eq!(tcp4.src_port(), 80);
    assert_eq!(tcp4.dst_port(), 56422);
    assert!(tcp4.rst(), "RST flag must be set");
    assert!(
        !tcp4.ack(),
        "ACK flag must be clear when replying to ACKed mid-stream segment"
    );
    assert_eq!(tcp4.seq_number(), TcpSeqNumber(0x5566_7788u32 as i32));

    // 2. IPv6 unknown mid-stream `PSH+ACK` (`[2001:db8::24]:56423 -> [2606:4700:4700::1111]:443`)
    let v6_client: Ipv6Addr = "2001:db8::24".parse().unwrap();
    let v6_server: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
    let psh_ack_v6 = synth_raw_tcp_ip_packet(
        SocketAddr::new(IpAddr::V6(v6_client), 56423),
        SocketAddr::new(IpAddr::V6(v6_server), 443),
        0x2233_4455,
        Some(0x99AA_BBCC),
        TcpControl::None,
        true,
        b"\x17\x03\x03\x00\x05hello",
    );
    to_stack_tx.send(psh_ack_v6).await.unwrap();

    let rst_v6_raw = tokio::time::timeout(Duration::from_millis(500), from_stack_rx.recv())
        .await
        .expect("expected immediate IPv6 TCP RST for unknown mid-stream PSH+ACK")
        .unwrap();
    let ip6 = Ipv6Packet::new_checked(&rst_v6_raw).expect("valid IPv6 packet");
    assert_eq!(ip6.src_addr(), v6_server);
    assert_eq!(ip6.dst_addr(), v6_client);
    let tcp6 = TcpPacket::new_checked(ip6.payload()).expect("valid IPv6 TCP segment");
    assert!(
        tcp6.verify_checksum(
            &IpAddress::Ipv6(ip6.src_addr()),
            &IpAddress::Ipv6(ip6.dst_addr()),
        ),
        "IPv6 TCP checksum must be valid"
    );
    assert_eq!(tcp6.src_port(), 443);
    assert_eq!(tcp6.dst_port(), 56423);
    assert!(tcp6.rst(), "RST flag must be set");
    assert!(!tcp6.ack(), "ACK flag must be clear");
    assert_eq!(tcp6.seq_number(), TcpSeqNumber(0x99AA_BBCCu32 as i32));

    // 3. Non-ACK unknown segment (`ACK` flag clear, 12-byte payload) -> `RST|ACK`, `seq = 0`, `ack = seq + len`
    let no_ack_pkt = synth_raw_tcp_ip_packet(
        SocketAddr::new(v4_client, 56424),
        SocketAddr::new(v4_server, 80),
        0x0102_0304,
        None,
        TcpControl::None,
        true,
        b"twelve-bytes",
    );
    to_stack_tx.send(no_ack_pkt).await.unwrap();
    let rst_ack_raw = tokio::time::timeout(Duration::from_millis(500), from_stack_rx.recv())
        .await
        .expect("expected RST|ACK for non-ACK unknown TCP segment")
        .unwrap();
    let ip4_noack = Ipv4Packet::new_checked(&rst_ack_raw).unwrap();
    let tcp4_noack = TcpPacket::new_checked(ip4_noack.payload()).unwrap();
    assert!(tcp4_noack.verify_checksum(
        &IpAddress::Ipv4(ip4_noack.src_addr()),
        &IpAddress::Ipv4(ip4_noack.dst_addr()),
    ));
    assert!(tcp4_noack.rst() && tcp4_noack.ack());
    assert_eq!(tcp4_noack.seq_number(), TcpSeqNumber(0));
    assert_eq!(tcp4_noack.ack_number(), TcpSeqNumber(0x0102_0304 + 12));

    // 4. Incoming unknown `RST` MUST NOT trigger a reply `RST` (preventing RST storms)
    let incoming_rst = synth_raw_tcp_ip_packet(
        SocketAddr::new(v4_client, 56425),
        SocketAddr::new(v4_server, 80),
        0x4455_6677,
        None,
        TcpControl::Rst,
        false,
        &[],
    );
    to_stack_tx.send(incoming_rst).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(120), from_stack_rx.recv())
            .await
            .is_err(),
        "unknown incoming RST must be dropped without replying RST"
    );

    // 5. Real `smoltcp` TCP state-machine verification: establish a pre-TUN socket against an old
    // peer first, then cut over its outbound `PSH+ACK` into `SmoltcpNetstack` and confirm the
    // client socket immediately transitions `Established -> Closed`!
    let epoch = StdInstant::now();
    let mut cli_dev = VirtualIpDevice::new(1500);
    let mut cli_cfg = IfaceConfig::new(HardwareAddress::Ip);
    cli_cfg.random_seed = 0xCAFE_1234;
    let mut cli_iface = Interface::new(cli_cfg, &mut cli_dev, SmolInstant::from_millis(0));
    cli_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(192, 168, 1, 24), 24));
    });
    let _ = cli_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(192, 168, 1, 1));
    let mut cli_sockets = SocketSet::new(vec![]);
    let cli_h = cli_sockets.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 8192]),
        tcp::SocketBuffer::new(vec![0u8; 8192]),
    ));

    let mut srv_dev = VirtualIpDevice::new(1500);
    let mut srv_cfg = IfaceConfig::new(HardwareAddress::Ip);
    srv_cfg.random_seed = 0xBEEF_5678;
    let mut srv_iface = Interface::new(srv_cfg, &mut srv_dev, SmolInstant::from_millis(0));
    srv_iface.set_any_ip(true);
    srv_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(14, 116, 242, 216), 32));
    });
    let _ = srv_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(14, 116, 242, 216));
    let mut srv_sockets = SocketSet::new(vec![]);
    let srv_h = srv_sockets.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 8192]),
        tcp::SocketBuffer::new(vec![0u8; 8192]),
    ));
    srv_sockets
        .get_mut::<tcp::Socket>(srv_h)
        .listen(IpListenEndpoint {
            addr: Some(IpAddress::v4(14, 116, 242, 216)),
            port: 80,
        })
        .unwrap();
    cli_sockets
        .get_mut::<tcp::Socket>(cli_h)
        .connect(
            cli_iface.context(),
            IpEndpoint::new(IpAddress::v4(14, 116, 242, 216), 80),
            56499,
        )
        .unwrap();

    for _ in 0..8 {
        let now = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
        cli_iface.poll(now, &mut cli_dev, &mut cli_sockets);
        while let Some(p) = cli_dev.tx_queue.pop_front() {
            srv_dev.rx_queue.push_back(p);
        }
        srv_iface.poll(now, &mut srv_dev, &mut srv_sockets);
        while let Some(p) = srv_dev.tx_queue.pop_front() {
            cli_dev.rx_queue.push_back(p);
        }
    }
    assert_eq!(
        cli_sockets.get::<tcp::Socket>(cli_h).state(),
        tcp::State::Established,
        "pre-TUN client socket should be Established before TUN cutover"
    );

    // Now simulate TUN starting: client writes payload on the pre-TUN socket, and its `PSH+ACK`
    // enters `SmoltcpNetstack` instead of the physical gateway!
    cli_sockets
        .get_mut::<tcp::Socket>(cli_h)
        .send_slice(b"wechat-keepalive")
        .unwrap();
    let now_send = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
    cli_iface.poll(now_send, &mut cli_dev, &mut cli_sockets);
    while let Some(pkt) = cli_dev.tx_queue.pop_front() {
        to_stack_tx.send(pkt).await.unwrap();
    }

    let rst_reply = tokio::time::timeout(Duration::from_millis(500), from_stack_rx.recv())
        .await
        .expect("expected immediate RST from SmoltcpNetstack for pre-TUN Established socket")
        .unwrap();
    cli_dev.rx_queue.push_back(rst_reply);
    let now_rx = SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
    cli_iface.poll(now_rx, &mut cli_dev, &mut cli_sockets);
    assert_eq!(
        cli_sockets.get::<tcp::Socket>(cli_h).state(),
        tcp::State::Closed,
        "client TCP state machine must accept synthesized RST and immediately close stale pre-TUN socket"
    );

    stack_task.abort();
}
