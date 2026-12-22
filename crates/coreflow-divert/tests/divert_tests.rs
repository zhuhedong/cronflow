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
    match router.decide(
        Some("dev.zed.Zed"),
        "zed",
        "/Applications/Zed.app/Contents/MacOS/zed",
    ) {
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
        router.decide(
            Some("com.apple.finder"),
            "Finder",
            "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"
        ),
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
    assert!(
        !procs.is_empty(),
        "libproc should enumerate running processes"
    );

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

    // Verify parent process lookup (`PROC_PIDTBSDINFO` `pbi_ppid`) resolves our parent process cleanly
    let _ = coreflow_divert::macos::lookup_parent_process(my_pid);
}

#[test]
fn test_is_routable_public_vps_ip_rejects_all_bogons_fakeip_and_mapped_v6() {
    use std::net::IpAddr;

    for rejected in [
        "0.0.0.0",
        "0.42.1.1",
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "169.254.10.20",
        "198.18.0.1",
        "198.18.0.2",
        "198.19.255.255",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:198.18.0.5",
        "::ffff:192.168.0.1",
    ] {
        let ip: IpAddr = rejected.parse().unwrap();
        assert!(
            !is_routable_public_vps_ip(ip),
            "expected {rejected} to be rejected as non-routable/bogon/Fake-IP"
        );
    }

    for accepted in [
        "1.1.1.1",
        "8.8.8.8",
        "198.17.255.254",
        "198.20.0.1",
        "203.0.113.42",
        "2606:4700:4700::1111",
        "::ffff:8.8.8.8",
    ] {
        let ip: IpAddr = accepted.parse().unwrap();
        assert!(
            is_routable_public_vps_ip(ip),
            "expected {accepted} to be accepted as routable unicast VPS IP"
        );
    }
}

#[test]
fn test_port_owner_cache_handles_ephemeral_port_burst_and_targeted_lookup() {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let cache = PortOwnerCache::new(Duration::from_secs(1), Duration::from_millis(50));
    let snapshot_calls = AtomicUsize::new(0);

    // 1. Initial miss populates port 50001
    let p1 = cache.lookup(50001, true, || {
        snapshot_calls.fetch_add(1, Ordering::SeqCst);
        Some(HashMap::from([(50001u16, 1001u32)]))
    });
    assert_eq!(p1, Some(1001));
    assert_eq!(snapshot_calls.load(Ordering::SeqCst), 1);

    // 2. Immediate burst miss (< 1ms, inside 50ms min_refresh_interval) on newly opened port 50002 MUST refresh!
    let p2 = cache.lookup(50002, true, || {
        snapshot_calls.fetch_add(1, Ordering::SeqCst);
        Some(HashMap::from([(50001u16, 1001u32), (50002u16, 2002u32)]))
    });
    assert_eq!(p2, Some(2002));
    assert_eq!(snapshot_calls.load(Ordering::SeqCst), 2);

    // 3. Subsequent hit on 50001 is served in O(1) without calling fetch
    let p1_again = cache.lookup(50001, true, || {
        snapshot_calls.fetch_add(1, Ordering::SeqCst);
        None
    });
    assert_eq!(p1_again, Some(1001));
    assert_eq!(snapshot_calls.load(Ordering::SeqCst), 2);

    // 4. `lookup_with_targeted` resolves port 50003 via targeted query without full snapshot
    let p3 = cache.lookup_with_targeted(
        50003,
        true,
        |port| (port == 50003).then_some(3003),
        || {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            None
        },
    );
    assert_eq!(p3, Some(3003));
    assert_eq!(snapshot_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn test_process_flow_router_priority_wildcards_and_ancestor_inheritance() {
    let node_us = Uuid::now_v7();
    let node_jp = Uuid::now_v7();

    let mut rule_block = AppRule::new(
        "BlockedCLI",
        AppMatcher::ProcessName("blocked-cli".to_string()),
        OutboundTarget::Block,
    );
    rule_block.priority = 5;

    let mut rule_vscode = AppRule::new(
        "VSCode",
        AppMatcher::BundleId("com.microsoft.VSCode".to_string()),
        OutboundTarget::Node(node_us),
    );
    rule_vscode.priority = 10;
    rule_vscode.include_child_processes = true;

    let mut rule_git_direct = AppRule::new(
        "GitDirect",
        AppMatcher::ProcessName("git".to_string()),
        OutboundTarget::Direct,
    );
    rule_git_direct.priority = 20;

    let mut rule_opt_wildcard = AppRule::new(
        "OptTools",
        AppMatcher::ExecutablePath("/opt/custom/bin/*".to_string()),
        OutboundTarget::Node(node_jp),
    );
    rule_opt_wildcard.priority = 30;

    let router = ProcessFlowRouter::new();
    router.update_plan(&InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_rules: vec![rule_git_direct, rule_opt_wildcard, rule_vscode, rule_block],
        app_whitelist_only: true,
        target_ports: vec![
            TargetPortEntry {
                target: OutboundTarget::Node(node_us),
                listen_addr: "127.0.0.1".to_string(),
                listen_port: 24101,
                socks_user: String::new(),
                socks_pass: String::new(),
                outbound_label: "US".to_string(),
            },
            TargetPortEntry {
                target: OutboundTarget::Node(node_jp),
                listen_addr: "127.0.0.1".to_string(),
                listen_port: 24102,
                socks_user: String::new(),
                socks_pass: String::new(),
                outbound_label: "JP".to_string(),
            },
        ],
        ..Default::default()
    });

    assert!(router.has_child_process_rules());
    assert!(router.has_active_proxy_targets());

    let parent_tree = |pid: u32| -> Option<RunningProcessInfo> {
        match pid {
            // 300 (node) -> 200 (zsh) -> 100 (VSCode)
            300..=302 => Some(RunningProcessInfo {
                pid: 200,
                name: "zsh".to_string(),
                executable_path: "/bin/zsh".to_string(),
                bundle_id: None,
            }),
            200 => Some(RunningProcessInfo {
                pid: 100,
                name: "Code Helper".to_string(),
                executable_path: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"
                    .to_string(),
                bundle_id: Some("com.microsoft.VSCode".to_string()),
            }),
            // Pathological cycle 400 <-> 401
            400 => Some(RunningProcessInfo {
                pid: 401,
                name: "loop-a".to_string(),
                executable_path: "/tmp/loop-a".to_string(),
                bundle_id: None,
            }),
            401 => Some(RunningProcessInfo {
                pid: 400,
                name: "loop-b".to_string(),
                executable_path: "/tmp/loop-b".to_string(),
                bundle_id: None,
            }),
            _ => None,
        }
    };

    // Child `node` (unmatched directly) inherits grandparent VSCode (port 24101)
    match router.decide_with_ancestors(Some(300), None, "node", "/usr/local/bin/node", parent_tree)
    {
        FlowAction::ForwardSocks5 { port, .. } => assert_eq!(port, 24101),
        other => panic!("expected inherited ForwardSocks5(24101), got {other:?}"),
    }

    // Child `git` (priority 20 Direct) under VSCode (priority 10, include_child_processes=true)
    // yields to higher-priority ancestor rule (10 < 20)!
    match router.decide_with_ancestors(Some(301), None, "git", "/usr/bin/git", parent_tree) {
        FlowAction::ForwardSocks5 { port, .. } => assert_eq!(port, 24101),
        other => panic!("expected higher-priority ancestor rule 24101, got {other:?}"),
    }

    // Child `blocked-cli` (priority 5 Block < 10 VSCode) keeps its own higher-priority Block!
    assert_eq!(
        router.decide_with_ancestors(
            Some(302),
            None,
            "blocked-cli",
            "/usr/local/bin/blocked-cli",
            parent_tree
        ),
        FlowAction::Block
    );

    // Cycle in `ppid` terminates cleanly without hanging
    assert_eq!(
        router.decide_with_ancestors(Some(400), None, "unmatched", "/tmp/x", parent_tree),
        FlowAction::Direct
    );

    // Path wildcard matches `/opt/custom/bin/tool` but NOT `/opt/custom/binary_other`
    match router.decide(None, "tool", "/opt/custom/bin/tool") {
        FlowAction::ForwardSocks5 { port, .. } => assert_eq!(port, 24102),
        other => panic!("expected ForwardSocks5(24102), got {other:?}"),
    }
    assert_eq!(
        router.decide(None, "binary_other", "/opt/custom/binary_other"),
        FlowAction::Direct
    );
}

#[tokio::test]
async fn test_extract_stream_hostname_and_ne_bridge_fails_closed() {
    // 1. Build minimal RFC 8446 TLS ClientHello with SNI `api.openai.com`
    let host = b"api.openai.com";
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes()); // ext_type = server_name
    let sni_list_len = (3 + host.len()) as u16;
    sni_ext.extend_from_slice(&(sni_list_len + 2).to_be_bytes()); // ext_len
    sni_ext.extend_from_slice(&sni_list_len.to_be_bytes()); // list_len
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host);

    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    ch_body.extend_from_slice(&[0x11; 32]); // random
    ch_body.push(0x00); // session_id_len = 0
    ch_body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len = 2
    ch_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    ch_body.extend_from_slice(&[0x01, 0x00]); // compression_methods = [null]
    ch_body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&sni_ext);

    let mut tls_record = vec![0x16, 0x03, 0x01];
    let hs_total = 4 + ch_body.len();
    tls_record.extend_from_slice(&(hs_total as u16).to_be_bytes());
    tls_record.push(0x01); // ClientHello
    let ch_len = ch_body.len() as u32;
    tls_record.extend_from_slice(&ch_len.to_be_bytes()[1..4]);
    tls_record.extend_from_slice(&ch_body);

    assert_eq!(
        extract_stream_hostname(&tls_record).as_deref(),
        Some("api.openai.com")
    );

    // 2. HTTP/1.1 Host header extraction (stripping port, lowercasing, rejecting bare IPs)
    let http_req =
        b"GET /v1/health HTTP/1.1\r\nUser-Agent: test\r\nHost: Api.GitHub.com:8443\r\n\r\n";
    assert_eq!(
        extract_stream_hostname(http_req).as_deref(),
        Some("api.github.com")
    );
    let ip_http = b"GET / HTTP/1.1\r\nHost: 1.1.1.1:80\r\n\r\n";
    assert_eq!(extract_stream_hostname(ip_http), None);

    // 3. `MacNeAppProxyBackend` must fail closed with `DivertError::Unsupported`
    let ne = coreflow_divert::macos::MacNeAppProxyBackend;
    let err = ne.start(InterceptionPlan::default()).await.unwrap_err();
    assert!(
        matches!(err, DivertError::Unsupported(_)),
        "expected DivertError::Unsupported, got {err:?}"
    );
}

#[test]
fn test_process_flow_router_block_default_outbound_never_leaks_direct() {
    let mapped_node = Uuid::now_v7();
    let missing_node = Uuid::now_v7();

    let rule_default = AppRule::new(
        "FollowDefaultApp",
        AppMatcher::ProcessName("follow-default".to_string()),
        OutboundTarget::DefaultOutbound,
    );
    let rule_missing = AppRule::new(
        "MissingNodeApp",
        AppMatcher::ProcessName("missing-node".to_string()),
        OutboundTarget::Node(missing_node),
    );
    let rule_direct = AppRule::new(
        "ExplicitDirectApp",
        AppMatcher::ProcessName("explicit-direct".to_string()),
        OutboundTarget::Direct,
    );
    let rule_mapped = AppRule::new(
        "MappedApp",
        AppMatcher::ProcessName("mapped-app".to_string()),
        OutboundTarget::Node(mapped_node),
    );

    let base_plan = InterceptionPlan {
        mode: EngineMode::UtunSplit,
        app_rules: vec![rule_default, rule_missing, rule_direct, rule_mapped],
        app_whitelist_only: false,
        target_ports: vec![TargetPortEntry {
            target: OutboundTarget::Node(mapped_node),
            listen_addr: "127.0.0.1".to_string(),
            listen_port: 24501,
            socks_user: String::new(),
            socks_pass: String::new(),
            outbound_label: "MappedNode".to_string(),
        }],
        ..Default::default()
    };

    let router = ProcessFlowRouter::new();
    let epoch0 = router.plan_epoch();

    // 1. Explicit `update_plan_with_default(..., &OutboundTarget::Block)` without sentinel in `target_ports`
    router.update_plan_with_default(&base_plan, &OutboundTarget::Block);
    assert!(router.plan_epoch() > epoch0);
    assert_eq!(
        router.decide(None, "unmatched-app", "/usr/bin/unmatched"),
        FlowAction::Block,
        "unmatched app must Block when default_outbound == OutboundTarget::Block"
    );
    assert_eq!(
        router.decide(None, "follow-default", "/usr/bin/follow-default"),
        FlowAction::Block,
        "DefaultOutbound rule must Block when default_outbound == OutboundTarget::Block"
    );
    assert_eq!(
        router.decide(None, "missing-node", "/usr/bin/missing-node"),
        FlowAction::Block,
        "unmapped target must fail closed to Block when default_outbound == OutboundTarget::Block"
    );
    assert_eq!(
        router.decide(None, "explicit-direct", "/usr/bin/explicit-direct"),
        FlowAction::Direct
    );
    assert!(matches!(
        router.decide(None, "mapped-app", "/usr/bin/mapped-app"),
        FlowAction::ForwardSocks5 { port: 24501, .. }
    ));

    // 2. Sentinel `with_default_outbound(OutboundTarget::Block)` + `app_whitelist_only: true`:
    //    unmatched apps bypass as Direct, while a rule explicitly targeting `DefaultOutbound` still Blocks!
    let mut whitelist_plan = base_plan
        .clone()
        .with_default_outbound(OutboundTarget::Block);
    whitelist_plan.app_whitelist_only = true;
    let epoch1 = router.plan_epoch();
    router.update_plan(&whitelist_plan);
    assert!(router.plan_epoch() > epoch1);
    assert_eq!(
        router.decide(None, "unmatched-app", "/usr/bin/unmatched"),
        FlowAction::Direct
    );
    assert_eq!(
        router.decide(None, "follow-default", "/usr/bin/follow-default"),
        FlowAction::Block
    );
}

#[tokio::test]
async fn test_is_tun_or_fake_ip_addr_and_direct_dial_guard() {
    use std::net::{IpAddr, SocketAddr};

    for synthetic in [
        "198.18.0.1",
        "198.18.0.2",
        "198.19.255.254",
        "::ffff:198.18.0.1",
        "fc00::1",
        "fc00:0:1234::1",
        "fdfe:dcba:9876::1",
    ] {
        let ip: IpAddr = synthetic.parse().unwrap();
        assert!(
            is_tun_or_fake_ip_addr(ip),
            "expected {synthetic} to be classified as virtual TUN/Fake-IP"
        );
    }

    for normal in [
        "127.0.0.1",
        "1.1.1.1",
        "8.8.8.8",
        "198.17.255.254",
        "198.20.0.1",
        "::1",
        "2606:4700:4700::1111",
    ] {
        let ip: IpAddr = normal.parse().unwrap();
        assert!(
            !is_tun_or_fake_ip_addr(ip),
            "expected {normal} NOT to be classified as virtual TUN/Fake-IP"
        );
    }

    let sentinel_dst: SocketAddr = "198.18.0.1:53".parse().unwrap();
    let err = dial_direct_bound_tcp(sentinel_dst, None)
        .await
        .expect_err("direct TCP dial to 198.18.0.1:53 must fail closed immediately");
    assert!(matches!(err, DivertError::NetworkConfig(_)));
}

#[test]
fn test_compute_macos_vps_route_diff_prunes_stale_v4_and_v6_host_routes() {
    use coreflow_divert::macos::{
        InstalledRoute, MacUtunSplitBackend, compute_macos_vps_route_diff,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    let initial_plan = InterceptionPlan {
        mode: EngineMode::UtunSplit,
        primary_interface: Some("en0".to_string()),
        primary_gateway: Some("192.168.1.1".to_string()),
        primary_gateway_v6: Some("fe80::1%en0".to_string()),
        ..Default::default()
    };
    let old_v4 = vec![
        Ipv4Addr::new(198, 51, 100, 10),
        Ipv4Addr::new(203, 0, 113, 1),
    ];
    let old_v6 = vec!["2001:db8::10".parse::<Ipv6Addr>().unwrap()];
    let existing = MacUtunSplitBackend::compute_dual_stack_routes_with_resolved(
        "utun77",
        &initial_plan,
        &old_v4,
        &old_v6,
    );

    let desired_v4 = vec![
        Ipv4Addr::new(203, 0, 113, 1),
        Ipv4Addr::new(203, 0, 113, 77),
    ];
    let desired_v6 = vec!["2001:db8::77".parse::<Ipv6Addr>().unwrap()];
    let (to_upsert, to_remove) = compute_macos_vps_route_diff(
        &existing,
        &desired_v4,
        &desired_v6,
        Some("192.168.1.1"),
        Some("fe80::1%en0"),
    );

    // Newly added IPv4 /32 and IPv6 /128 are scheduled for installation; unchanged 203.0.113.1/32 is not duplicated
    assert_eq!(
        to_upsert,
        vec![
            InstalledRoute {
                dest_cidr: "203.0.113.77/32".to_string(),
                is_ipv6: false,
                via_interface: None,
                via_gateway: Some("192.168.1.1".to_string()),
            },
            InstalledRoute {
                dest_cidr: "2001:db8::77/128".to_string(),
                is_ipv6: true,
                via_interface: None,
                via_gateway: Some("fe80::1%en0".to_string()),
            },
        ]
    );

    // Stale VPS /32 and /128 routes are scheduled for deletion, while LAN/split/link-local routes are untouched
    assert_eq!(
        to_remove,
        vec![
            InstalledRoute {
                dest_cidr: "198.51.100.10/32".to_string(),
                is_ipv6: false,
                via_interface: None,
                via_gateway: Some("192.168.1.1".to_string()),
            },
            InstalledRoute {
                dest_cidr: "2001:db8::10/128".to_string(),
                is_ipv6: true,
                via_interface: None,
                via_gateway: Some("fe80::1%en0".to_string()),
            },
        ]
    );
}

#[tokio::test]
async fn test_split_backends_reload_rules_and_update_bypass_pids_in_place() {
    let mac = coreflow_divert::macos::MacUtunSplitBackend::new();
    let win = coreflow_divert::windows::WinTunSplitBackend::new();
    let lin = coreflow_divert::linux::LinuxTunSplitBackend::new();

    let mut plan = InterceptionPlan {
        mode: EngineMode::UtunSplit,
        dns_hijack_addr: "127.0.0.1:1053".to_string(),
        bypass_pids: vec![1111, 2222],
        ..Default::default()
    };
    plan.set_default_outbound(OutboundTarget::Block);

    for backend in [
        &mac as &dyn TrafficInterceptor,
        &win as &dyn TrafficInterceptor,
        &lin as &dyn TrafficInterceptor,
    ] {
        backend.update_bypass_pids(&[3333]);
        backend
            .reload_rules(plan.clone())
            .await
            .expect("in-place reload_rules should succeed without recreating TUN");
    }
    assert_eq!(
        mac.router().decide(None, "any-app", "/usr/bin/any"),
        FlowAction::Block
    );
}

#[test]
fn test_ipv6_connectivity_detection_rejects_utun0_link_local_and_ula() {
    use coreflow_divert::linux::{parse_linux_ip6_default_routes, parse_linux_proc_net_ipv6_route};
    use coreflow_divert::macos::{
        InterfaceAddressSnapshot, detect_primary_ipv6_gateway_for_interface,
        parse_macos_route_get_ipv6_gateway,
    };
    use coreflow_divert::windows::detect_windows_primary_ipv6_gateway_for_interface;
    use coreflow_divert::windows::win_net::parse_windows_netsh_ipv6_default_route;

    // 1. macOS Continuity dummy IPv6 route (`default fe80::%utun0 UGcIg utun0`) MUST be rejected!
    let macos_continuity_route = "\
   route to: default
destination: default
       mask: default
    gateway: fe80::%utun0
  interface: utun0
      flags: <UP,GATEWAY,DONE,CLONING,IFSCOPE>
";
    assert_eq!(
        parse_macos_route_get_ipv6_gateway(macos_continuity_route, None),
        None,
        "macOS Continuity fe80::%utun0 route must never be treated as a physical IPv6 gateway"
    );

    // Every virtual/tunnel/link-only interface in `interface:` or `%zone` must be rejected
    for virt_if in [
        "utun0",
        "utun88",
        "tun0",
        "tap0",
        "ipsec0",
        "gif0",
        "stf0",
        "awdl0",
        "llw0",
        "bridge0",
        "lo0",
        "veth0",
        "CoreFlowTun",
        "MihomoTun",
        "wintun0",
    ] {
        assert!(
            is_virtual_or_tunnel_interface(virt_if),
            "expected {virt_if} to be classified as virtual/tunnel"
        );
        let sample =
            format!("gateway: fe80::1%{virt_if}\ninterface: {virt_if}\nflags: <UP,GATEWAY,DONE>\n");
        assert_eq!(parse_macos_route_get_ipv6_gateway(&sample, None), None);
    }

    // Legitimate physical interface names (including Windows "Local Area Connection") must NOT be rejected
    for phys_if in [
        "en0",
        "en1",
        "eth0",
        "wlan0",
        "Wi-Fi",
        "Ethernet",
        "Local Area Connection",
    ] {
        assert!(
            !is_virtual_or_tunnel_interface(phys_if),
            "expected {phys_if} to be accepted as physical interface"
        );
    }

    // Bare all-zero-IID `fe80::%en0`, ULA `fc00::1%en0`, and interface mismatch must be rejected
    let bare_fe80_en0 = "gateway: fe80::%en0\ninterface: en0\nflags: <UP,GATEWAY,DONE>\n";
    assert_eq!(
        parse_macos_route_get_ipv6_gateway(bare_fe80_en0, Some("en0")),
        None
    );
    let ula_gw_en0 = "gateway: fdfe:dcba:9876::1%en0\ninterface: en0\nflags: <UP,GATEWAY,DONE>\n";
    assert_eq!(
        parse_macos_route_get_ipv6_gateway(ula_gw_en0, Some("en0")),
        None
    );
    let valid_en0 =
        "gateway: fe80::1%en0\ninterface: en0\nflags: <UP,GATEWAY,DONE,STATIC,IFSCOPE>\n";
    assert_eq!(
        parse_macos_route_get_ipv6_gateway(valid_en0, Some("en1")),
        None
    );
    assert_eq!(
        parse_macos_route_get_ipv6_gateway(valid_en0, Some("en0")).as_deref(),
        Some("fe80::1%en0")
    );

    // 2. Windows `netsh` & Linux `/proc/net/ipv6_route` + `ip -6 route` parsers reject virtual/ULA/fe80::
    let win_sample = "\
No  Manual    1    ::/0   18  fe80::%utun0
No  Manual    2    ::/0   19  fdfe:dcba:9876::1
No  Manual    5    ::/0   MihomoTun  fe80::1
No  Autoconf  256  ::/0   12  fe80::21a:2bff:fe3c:4d5e%12
";
    assert_eq!(
        parse_windows_netsh_ipv6_default_route(win_sample),
        Some(("12".to_string(), "fe80::21a:2bff:fe3c:4d5e".to_string()))
    );

    let linux_proc_v6 = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000000 00000001 00000001 00000000 00000003 utun0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fdfedcba987600000000000000000001 00000002 00000001 00000000 00000003 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000005 00000001 00000000 00000003 veth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0
";
    assert_eq!(
        parse_linux_proc_net_ipv6_route(linux_proc_v6),
        Some(("eth0".to_string(), "fe80::1".to_string()))
    );
    let linux_ip6_cmd = "\
default via fe80:: dev utun0 metric 1024
default via fe80::1 dev MihomoTun metric 10
default via fdfe:dcba:9876::1 dev eth0 metric 20
default via fe80::1 dev eth0 proto ra metric 100
";
    assert_eq!(
        parse_linux_ip6_default_routes(linux_ip6_cmd),
        vec![("eth0".to_string(), "fe80::1".to_string())]
    );

    // 3. Global Unicast IPv6 (`2000::/3`) requirement on physical interface snapshots
    let snapshots = vec![
        InterfaceAddressSnapshot {
            name: "en0".to_string(),
            ipv4: vec!["192.168.1.24".to_string()],
            ipv6: vec![
                "fe80::1234%en0".to_string(),
                "fd12:3456:789a::24".to_string(),
            ],
        },
        InterfaceAddressSnapshot {
            name: "utun88".to_string(),
            ipv4: vec!["172.19.0.1".to_string()],
            ipv6: vec!["2001:db8::1".to_string()],
        },
    ];
    assert!(
        !interface_has_global_unicast_ipv6(&snapshots, Some("en0")),
        "link-local fe80::/10 and ULA fc00::/7 must NOT count as usable global unicast IPv6"
    );
    assert!(
        !interface_has_global_unicast_ipv6(&snapshots, None),
        "virtual utun88 GUA must NOT satisfy physical host global IPv6 check"
    );

    let dual_stack_snapshots = vec![InterfaceAddressSnapshot {
        name: "en0".to_string(),
        ipv4: vec!["192.168.1.24".to_string()],
        ipv6: vec!["240e:390:1234::88".to_string()],
    }];
    assert!(interface_has_global_unicast_ipv6(
        &dual_stack_snapshots,
        Some("en0")
    ));

    // 4. Live host verification: virtual/nonexistent interfaces ALWAYS return false/None, and any
    // IPv4-only host without a 2000::/3 physical address MUST return None / false!
    assert!(!host_has_usable_ipv6(Some("utun0")));
    assert!(!host_has_usable_ipv6(Some("CoreFlowTun")));
    assert!(!host_has_usable_ipv6(Some("MihomoTun")));
    assert!(!host_has_usable_ipv6(Some("nonexistent_phys99")));
    assert_eq!(
        detect_primary_ipv6_gateway_for_interface(Some("utun0")),
        None
    );
    assert_eq!(
        detect_windows_primary_ipv6_gateway_for_interface(Some("CoreFlowTun")),
        None
    );
    assert_eq!(
        coreflow_divert::linux::detect_linux_primary_ipv6_gateway_for_interface(Some("tun0")),
        None
    );

    let live_ifaces = coreflow_divert::macos::enumerate_active_interfaces();
    if !interface_has_global_unicast_ipv6(&live_ifaces, None) {
        assert_eq!(
            coreflow_divert::macos::detect_primary_ipv6_gateway(),
            None,
            "IPv4-only host without 2000::/3 GUA must return None for detect_primary_ipv6_gateway()"
        );
        assert!(
            !host_has_usable_ipv6(None),
            "IPv4-only host without 2000::/3 GUA must return false for host_has_usable_ipv6(None)"
        );
    }
}

#[test]
fn test_split_backends_omit_ipv6_tun_routes_when_primary_gateway_v6_is_none() {
    use coreflow_divert::linux::LinuxTunSplitBackend;
    use coreflow_divert::macos::MacUtunSplitBackend;
    use coreflow_divert::windows::WinTunSplitBackend;

    let plan_v4_only = InterceptionPlan {
        mode: EngineMode::UtunSplit,
        primary_interface: Some("en0".to_string()),
        primary_gateway: Some("192.168.1.1".to_string()),
        primary_gateway_v6: None,
        vps_server_ips: vec![
            "203.0.113.88".to_string(),
            "2606:4700:4700::1111".to_string(),
        ],
        ..Default::default()
    };

    // 1. macOS `MacUtunSplitBackend`
    let mac_routes = MacUtunSplitBackend::compute_dual_stack_routes("utun88", &plan_v4_only);
    assert!(
        mac_routes
            .iter()
            .any(|r| r.dest_cidr == "0.0.0.0/1" && !r.is_ipv6)
    );
    assert!(
        mac_routes
            .iter()
            .any(|r| r.dest_cidr == "128.0.0.0/1" && !r.is_ipv6)
    );
    assert!(
        mac_routes
            .iter()
            .any(|r| r.dest_cidr == "203.0.113.88/32" && !r.is_ipv6)
    );
    assert!(
        !mac_routes.iter().any(|r| {
            r.via_interface.as_deref() == Some("utun88") && r.is_ipv6
                || matches!(r.dest_cidr.as_str(), "::/1" | "8000::/1" | "2000::/3")
        }),
        "macOS utun must NOT install global IPv6 split routes when primary_gateway_v6 is None"
    );

    // 2. Windows `WinTunSplitBackend`
    let win_cmds = WinTunSplitBackend::build_windows_route_commands("CoreFlowTun", &plan_v4_only);
    assert!(
        win_cmds
            .iter()
            .any(|(add, _)| add.contains(&"0.0.0.0/1".to_string()))
    );
    assert!(
        win_cmds
            .iter()
            .any(|(add, _)| add.contains(&"128.0.0.0/1".to_string()))
    );
    assert!(
        !win_cmds.iter().any(|(add, _)| {
            add.iter()
                .any(|arg| matches!(arg.as_str(), "::/1" | "8000::/1" | "2000::/3"))
        }),
        "Windows Wintun must NOT install global IPv6 split routes when primary_gateway_v6 is None"
    );

    // 3. Linux `LinuxTunSplitBackend`
    let linux_cmds = LinuxTunSplitBackend::build_linux_route_commands("cftun0", &plan_v4_only);
    assert!(
        linux_cmds
            .iter()
            .any(|(add, _)| add.contains(&"0.0.0.0/1".to_string()))
    );
    assert!(
        linux_cmds
            .iter()
            .any(|(add, _)| add.contains(&"128.0.0.0/1".to_string()))
    );
    assert!(
        !linux_cmds.iter().any(|(add, _)| {
            add.iter()
                .any(|arg| matches!(arg.as_str(), "::/1" | "8000::/1" | "2000::/3"))
        }),
        "Linux TUN must NOT install global IPv6 split routes when primary_gateway_v6 is None"
    );
}
