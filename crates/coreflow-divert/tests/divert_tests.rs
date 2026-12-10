use coreflow_divert::*;
use coreflow_ir::*;
use uuid::Uuid;

#[test]
fn test_process_flow_router_bundle_and_whitelist_semantics() {
    let node_jp = Uuid::now_v7();
    let chain_us = Uuid::now_v7();

    let rule_safari = AppRule::new(
        "Safari",
        AppMatcher::BundleId("com.apple.Safari".to_string()),
        OutboundTarget::Node(node_jp),
    );
    let rule_zed = AppRule::new(
        "Zed",
        AppMatcher::BundleId("dev.zed.Zed".to_string()),
        OutboundTarget::Chain(chain_us),
    );
    let rule_curl = AppRule::new(
        "curl",
        AppMatcher::ProcessName("curl".to_string()),
        OutboundTarget::Block,
    );

    let plan = InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_rules: vec![rule_safari, rule_zed, rule_curl],
        app_whitelist_only: true,
        target_ports: vec![
            TargetPortEntry {
                target: OutboundTarget::Node(node_jp),
                listen_addr: "127.0.0.1".to_string(),
                listen_port: 24001,
                socks_user: "u1".to_string(),
                socks_pass: "p1".to_string(),
                outbound_label: "JP-Node".to_string(),
            },
            TargetPortEntry {
                target: OutboundTarget::Chain(chain_us),
                listen_addr: "127.0.0.1".to_string(),
                listen_port: 24002,
                socks_user: "u2".to_string(),
                socks_pass: "p2".to_string(),
                outbound_label: "HK->US-Chain".to_string(),
            },
        ],
        mixed_port: 7897,
        dns_hijack_addr: "198.18.0.1:53".to_string(),
        bypass_domains: vec![],
        primary_interface: Some("en0".to_string()),
        primary_gateway: Some("192.168.1.1".to_string()),
        vps_server_ips: vec![],
        ..Default::default()
    };

    let router = ProcessFlowRouter::new();
    router.update_plan(&plan);

    // Safari -> JP port 24001
    match router.decide(
        Some("com.apple.Safari"),
        "Safari",
        "/Applications/Safari.app/Contents/MacOS/Safari",
    ) {
        FlowAction::ForwardSocks5 { port, .. } => assert_eq!(port, 24001),
        other => panic!("expected ForwardSocks5(24001), got {other:?}"),
    }

    // Zed -> Chain port 24002
    match router.decide(Some("dev.zed.Zed"), "zed", "/Applications/Zed.app/Contents/MacOS/zed") {
        FlowAction::ForwardSocks5 { port, .. } => assert_eq!(port, 24002),
        other => panic!("expected ForwardSocks5(24002), got {other:?}"),
    }

    // curl -> Block
    assert_eq!(
        router.decide(None, "curl", "/usr/bin/curl"),
        FlowAction::Block
    );

    // Unmatched app in whitelist_only mode -> Direct
    assert_eq!(
        router.decide(Some("com.apple.finder"), "Finder", "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"),
        FlowAction::Direct
    );
}

#[test]
fn test_ipv4_tcp_five_tuple_parser() {
    // Minimal 20-byte IPv4 header + 4 bytes TCP src/dst ports
    let mut pkt = vec![0u8; 24];
    pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&[198, 18, 0, 2]);
    pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
    pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());

    let tuple = parse_ip_five_tuple(&pkt).expect("valid ipv4 tcp packet");
    assert_eq!(tuple.src_port, 51234);
    assert_eq!(tuple.dst_port, 443);
    assert_eq!(tuple.protocol, 6);
}

#[test]
fn test_ip_parser_rejects_fragments_walks_ipv6_ext_and_checks_udp_bounds() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    // 1. IPv4 fragment (non-zero fragment offset or MF bit) must be rejected
    let mut frag_pkt = vec![0u8; 24];
    frag_pkt[0] = 0x45;
    frag_pkt[6] = 0x20; // MF = 1
    frag_pkt[9] = 17; // UDP
    assert!(parse_ip_five_tuple(&frag_pkt).is_none());

    let mut frag_off = vec![0u8; 24];
    frag_off[0] = 0x45;
    frag_off[7] = 0x08; // fragment offset != 0
    frag_off[9] = 6; // TCP
    assert!(parse_ip_five_tuple(&frag_off).is_none());

    // 2. IPv6 with Hop-by-Hop (0) -> Destination Options (60) -> UDP (17)
    let mut v6 = vec![0u8; 40 + 8 + 8 + 8];
    v6[0] = 0x60; // version 6
    v6[4..6].copy_from_slice(&24u16.to_be_bytes()); // payload len = 8 + 8 + 8
    v6[6] = 0; // Hop-by-Hop Options
    v6[7] = 64;
    let src6 = Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 2);
    let dst6 = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
    v6[8..24].copy_from_slice(&src6.octets());
    v6[24..40].copy_from_slice(&dst6.octets());
    // Hop-by-Hop (8 bytes): next = 60, hdr_ext_len = 0
    v6[40] = 60;
    v6[41] = 0;
    // Destination Options (8 bytes): next = 17 (UDP), hdr_ext_len = 0
    v6[48] = 17;
    v6[49] = 0;
    // UDP header at offset 56
    v6[56..58].copy_from_slice(&44444u16.to_be_bytes());
    v6[58..60].copy_from_slice(&53u16.to_be_bytes());
    v6[60..62].copy_from_slice(&8u16.to_be_bytes());

    let t6 = parse_ip_five_tuple(&v6).expect("should walk IPv6 extension headers to UDP");
    assert_eq!(t6.src_ip, IpAddr::V6(src6));
    assert_eq!(t6.dst_ip, IpAddr::V6(dst6));
    assert_eq!(t6.src_port, 44444);
    assert_eq!(t6.dst_port, 53);
    assert_eq!(t6.protocol, 17);

    // 3. Oversized UDP payload (> 65507 bytes for IPv4) must return None instead of wrapping u16
    let huge = vec![0xAAu8; 65520];
    assert!(
        build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
            1234,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            &huge,
        )
        .is_none()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn test_macos_app_and_process_discovery() {
    let apps = coreflow_divert::macos::scan_installed_apps();
    assert!(!apps.is_empty(), "macOS should find installed .app bundles");
    let procs = coreflow_divert::macos::list_running_processes();
    assert!(!procs.is_empty(), "libproc should enumerate running processes");

    // Verify zero-fork Darwin `sysctl` `pcblist_n` attributes both TCP & UDP ephemeral ports to current PID
    let my_pid = std::process::id();
    let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let tcp_owner = coreflow_divert::macos::lookup_process_by_local_port(tcp_port, true)
        .expect("sysctl tcp pcblist_n should resolve owning process");
    assert_eq!(tcp_owner.pid, my_pid);

    let udp_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_port = udp_sock.local_addr().unwrap().port();
    let udp_owner = coreflow_divert::macos::lookup_process_by_local_port(udp_port, false)
        .expect("sysctl udp pcblist_n should resolve owning process");
    assert_eq!(udp_owner.pid, my_pid);
}
