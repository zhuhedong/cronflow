use std::time::Duration;

use coreflow_adapter::*;
use coreflow_ir::*;
use tokio::net::TcpListener;

fn sample_bundle() -> (UnifiedIrBundle, NodeId, NodeId, ChainId) {
    let relay = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@hk-relay.example.com:443?security=reality&sni=www.apple.com&pbk=pubKeyA&sid=12ab&flow=xtls-rprx-vision#HK-Relay",
    )
    .unwrap();
    let exit = parse_share_link("socks5://user:pass@jp-home.example.com:1080#JP-Home").unwrap();
    let chain = ProxyChain::new("HK->JP家宽链", vec![relay.id, exit.id]);

    let rule_safari = AppRule::new(
        "Safari",
        AppMatcher::BundleId("com.apple.Safari".to_string()),
        OutboundTarget::Node(relay.id),
    );
    let rule_zed = AppRule::new(
        "Zed",
        AppMatcher::BundleId("dev.zed.Zed".to_string()),
        OutboundTarget::Chain(chain.id),
    );

    let runtime = RuntimeConfig {
        default_outbound: OutboundTarget::Node(relay.id),
        engine_mode: EngineMode::UtunSplit,
        ..Default::default()
    };

    let bundle = UnifiedIrBundle {
        nodes: vec![relay.clone(), exit.clone()],
        chains: vec![chain.clone()],
        app_rules: vec![rule_safari, rule_zed],
        runtime,
        ..Default::default()
    };
    (bundle, relay.id, exit.id, chain.id)
}

#[test]
fn test_compile_all_three_cores_with_chains_and_dynamic_inbounds() {
    let (bundle, _n1, _n2, _chain_id) = sample_bundle();
    let opts = CompileOptions {
        outbound_interface: Some("en0".to_string()),
        use_dynamic_inbound_mapping: true,
        dynamic_port_base: 25000,
        ..Default::default()
    };

    // 1. sing-box (1.12+/1.14+ schema)
    let sb = compile_bundle(&bundle, CoreKind::SingBox, &opts).unwrap();
    assert!(sb.config_content.contains("\"detour\""));
    assert!(sb.config_content.contains("\"default_interface\": \"en0\""));
    assert!(sb.config_content.contains("\"default_domain_resolver\": \"domestic-dns\""));
    assert!(sb.config_content.contains("\"action\": \"sniff\""));
    assert!(sb.config_content.contains("\"action\": \"hijack-dns\""));
    assert!(!sb.config_content.contains("\"independent_cache\""));
    assert!(!sb.config_content.contains("\"dns-out\""));
    assert!(!sb.config_content.contains("\"outbound\": \"any\""));
    assert_eq!(sb.dynamic_inbounds.len(), 3); // DefaultOutbound + Node + Chain

    // 2. Mihomo
    let mh = compile_bundle(&bundle, CoreKind::Mihomo, &opts).unwrap();
    assert!(mh.config_content.contains("dialer-proxy:"));
    assert!(mh.config_content.contains("IN-NAME,"));
    assert_eq!(mh.dynamic_inbounds.len(), 3);

    // 3. Xray-core
    let xr = compile_bundle(&bundle, CoreKind::Xray, &opts).unwrap();
    assert!(xr.config_content.contains("\"dialerProxy\""));
    assert!(xr.config_content.contains("\"StatsService\""));
    assert!(!xr.config_content.contains("\"HandlerService\""));
    assert_eq!(xr.dynamic_inbounds.len(), 3);
}

#[test]
fn test_xray_blocks_hysteria2_tuic_and_anytls_with_recommendation() {
    let hy2 = parse_share_link("hysteria2://pw@hy.example.com:443?sni=hy.example.com#HY2").unwrap();
    let tuic = parse_share_link("tuic://11111111-2222-3333-4444-555555555555:pw@t.example.com:443#TUIC").unwrap();
    let anytls = parse_share_link("anytls://anypw@any.example.com:443/?sni=any.example.com&fp=chrome&idle_session_timeout=30#AnyTLS").unwrap();
    let bundle = UnifiedIrBundle {
        nodes: vec![hy2, tuic, anytls],
        chains: vec![],
        app_rules: vec![],
        runtime: RuntimeConfig::default(),
        ..Default::default()
    };

    let diags = check_compatibility(&bundle, CoreKind::Xray);
    assert!(has_blocking_errors(&diags));
    assert!(diags.iter().any(|d| d.code == "XRAY_NO_ANYTLS"));
    assert!(diags.iter().all(|d| d.recommended_core == Some(CoreKind::SingBox)));

    let err = compile_bundle(&bundle, CoreKind::Xray, &CompileOptions::default()).unwrap_err();
    assert!(err.to_string().contains("compatibility check blocked"));

    // Switching to sing-box and Mihomo both compile AnyTLS cleanly
    let sb = compile_bundle(&bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    assert!(sb.config_content.contains("\"type\": \"anytls\""));
    assert!(sb.config_content.contains("\"idle_session_timeout\": \"30s\""));

    let mh = compile_bundle(&bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    assert!(mh.config_content.contains("type: anytls"));
    assert!(mh.config_content.contains("idle-session-timeout: 30"));
}

#[tokio::test]
async fn test_tcping_probe_local_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await;
    });

    let id = uuid::Uuid::now_v7();
    let results = probe_tcping_batch(
        vec![(id, "127.0.0.1".to_string(), port)],
        4,
        Duration::from_secs(2),
    )
    .await;
    accept_task.abort();

    assert_eq!(results.len(), 1);
    assert!(results[0].tcping_ms.is_some());
    assert!(results[0].error.is_none());
}

#[test]
fn test_singbox_114_all_eight_protocols_endpoints_and_fakeip_scoping() {
    let vless = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?security=reality&sni=www.apple.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=12ab&flow=xtls-rprx-vision#VLESS",
    )
    .unwrap();
    let hy2 = parse_share_link(
        "hysteria2://pw@hy.example.com:443?sni=hy.example.com&mport=20000-30000#HY2",
    )
    .unwrap();
    let tuic = parse_share_link(
        "tuic://11111111-2222-3333-4444-555555555555:pw@tuic.example.com:443?sni=tuic.example.com#TUIC",
    )
    .unwrap();
    let anytls = parse_share_link(
        "anytls://anypw@any.example.com:443/?sni=any.example.com&fp=chrome&idle_session_timeout=30#AnyTLS",
    )
    .unwrap();
    let ss = parse_share_link("ss://YWVzLTI1Ni1nY206c2VjcmV0@ss.example.com:8388#SS").unwrap();
    let trojan = parse_share_link("trojan://tpw@tr.example.com:443?sni=tr.example.com#Trojan").unwrap();
    let socks = parse_share_link("socks5://u:p@socks.example.com:1080#SOCKS5").unwrap();
    let wg = parse_share_link(
        "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32, fd00::2/128\nMTU = 1420\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = wg.example.com:51820\n",
    )
    .unwrap();

    let chain = ProxyChain::new("AnyTLS->WG", vec![anytls.id, wg.id]);
    let block_rule = AppRule::new(
        "Telemetry",
        AppMatcher::ProcessName("TelemetryAgent".to_string()),
        OutboundTarget::Block,
    );

    let runtime = RuntimeConfig {
        default_outbound: OutboundTarget::Node(anytls.id),
        engine_mode: EngineMode::UtunSplit,
        ..Default::default()
    };

    let bundle_utun = UnifiedIrBundle {
        nodes: vec![vless, hy2, tuic, anytls.clone(), ss, trojan, socks, wg],
        chains: vec![chain],
        app_rules: vec![block_rule],
        runtime,
        ..Default::default()
    };

    let utun_compiled = compile_bundle(
        &bundle_utun,
        CoreKind::SingBox,
        &CompileOptions {
            outbound_interface: Some("en0".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let utun_json: serde_json::Value = serde_json::from_str(&utun_compiled.config_content).unwrap();

    // WireGuard must be compiled into top-level `endpoints` (not `outbounds`)
    let endpoints = utun_json["endpoints"].as_array().expect("endpoints array");
    assert_eq!(endpoints.len(), 2); // standalone WG + chain hop WG
    assert_eq!(endpoints[0]["type"], "wireguard");
    assert!(endpoints[0]["peers"][0]["address"].is_string());

    // FakeIP must be a typed DNS server under `dns.servers`, not legacy `dns.fakeip`
    assert!(utun_json["dns"].get("fakeip").is_none());
    let dns_servers = utun_json["dns"]["servers"].as_array().unwrap();
    assert!(dns_servers.iter().any(|s| s["type"] == "fakeip"));
    assert!(utun_compiled.config_content.contains("\"action\": \"reject\""));
    assert!(!utun_compiled.config_content.contains("\"type\": \"block\""));
    assert!(!utun_compiled.config_content.contains("\"sniff\": true"));

    // Hysteria2 with port hopping should use `server_ports` without conflicting `server_port`
    let outbounds = utun_json["outbounds"].as_array().unwrap();
    let hy2_out = outbounds.iter().find(|o| o["type"] == "hysteria2").unwrap();
    assert!(hy2_out.get("server_ports").is_some());
    assert!(hy2_out.get("server_port").is_none());

    // In SystemProxy mode (no tun-in), FakeIP server must NOT be emitted
    let mut bundle_sys = bundle_utun.clone();
    bundle_sys.runtime.engine_mode = EngineMode::SystemProxy;
    bundle_sys.runtime.tun_enabled = false;
    let sys_compiled = compile_bundle(&bundle_sys, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    let sys_json: serde_json::Value = serde_json::from_str(&sys_compiled.config_content).unwrap();
    let sys_dns_servers = sys_json["dns"]["servers"].as_array().unwrap();
    assert!(!sys_dns_servers.iter().any(|s| s["type"] == "fakeip"));

    // Dynamic SOCKS5 inbound mode (Plan B / multi-app independent outbounds)
    let dyn_compiled = compile_bundle(
        &bundle_sys,
        CoreKind::SingBox,
        &CompileOptions {
            outbound_interface: Some("en0".to_string()),
            use_dynamic_inbound_mapping: true,
            dynamic_port_base: 26000,
            ..Default::default()
        },
    )
    .unwrap();

    // If a real local sing-box binary is installed, validate all 3 compiled configs with `sing-box check`
    if let Ok(home) = std::env::var("HOME") {
        let sb_bin = std::path::PathBuf::from(home)
            .join("Library/Application Support/CoreFlow/service/cores/sing-box");
        if sb_bin.exists() {
            for (label, content) in [
                ("utun", &utun_compiled.config_content),
                ("sysproxy", &sys_compiled.config_content),
                ("dynamic", &dyn_compiled.config_content),
            ] {
                let tmp = std::env::temp_dir().join(format!("coreflow-sb-check-{label}.json"));
                std::fs::write(&tmp, content).unwrap();
                let out = std::process::Command::new(&sb_bin)
                    .args(["check", "-c"])
                    .arg(&tmp)
                    .output()
                    .unwrap();
                let _ = std::fs::remove_file(&tmp);
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                assert!(
                    out.status.success(),
                    "sing-box check failed for {label}: stdout={stdout} stderr={stderr}"
                );
                assert!(
                    !stderr.contains("WARN") && !stderr.contains("deprecated"),
                    "sing-box check emitted deprecation/warning for {label}: {stderr}"
                );
            }
        }
    }
}

#[test]
fn test_vmess_http_ssh_groups_traffic_rules_and_routing_modes() {
    let vmess = StandaloneNode::new(
        "VMess-WS",
        "vmess.example.com",
        443,
        ProtocolConfig::Vmess(VmessConfig {
            uuid: "11111111-2222-3333-4444-555555555555".to_string(),
            alter_id: 0,
            security: "auto".to_string(),
            tls: TlsSettings {
                enabled: true,
                server_name: Some("vmess.example.com".to_string()),
                ..Default::default()
            },
            transport: TransportSettings::Ws {
                path: "/vmess-ws".to_string(),
                host: Some("vmess.example.com".to_string()),
            },
        }),
    );

    let http_proxy = StandaloneNode::new(
        "HTTP-TLS",
        "http.example.com",
        8443,
        ProtocolConfig::HttpProxy(HttpProxyConfig {
            username: Some("alice".to_string()),
            password: Some("secret123".to_string()),
            tls: TlsSettings {
                enabled: true,
                server_name: Some("http.example.com".to_string()),
                ..Default::default()
            },
        }),
    );

    let ssh_node = StandaloneNode::new(
        "SSH-Bastion",
        "ssh.example.com",
        22,
        ProtocolConfig::Ssh(SshConfig {
            user: "ubuntu".to_string(),
            password: Some("sshpass".to_string()),
            private_key: None,
            host_key: None,
        }),
    );

    // 1. Xray blocks SSH with XRAY_NO_SSH recommending SingBox
    let ssh_bundle = UnifiedIrBundle {
        nodes: vec![vmess.clone(), http_proxy.clone(), ssh_node.clone()],
        ..Default::default()
    };
    let xr_ssh_diags = check_compatibility(&ssh_bundle, CoreKind::Xray);
    assert!(has_blocking_errors(&xr_ssh_diags));
    let ssh_diag = xr_ssh_diags
        .iter()
        .find(|d| d.code == "XRAY_NO_SSH")
        .expect("expected XRAY_NO_SSH diagnostic");
    assert_eq!(ssh_diag.recommended_core, Some(CoreKind::SingBox));

    // Empty group emits non-blocking warning EMPTY_PROXY_GROUP
    let empty_group = ProxyGroup::new("EmptyGroup", ProxyGroupKind::Select, vec![]);
    let urltest_group = ProxyGroup::new(
        "AutoFast",
        ProxyGroupKind::UrlTest,
        vec![vmess.id, http_proxy.id, ssh_node.id],
    );

    let mut rule_geosite_cn = TrafficRule::new(
        TrafficRuleKind::GeoSite,
        "cn",
        OutboundTarget::Direct,
    );
    rule_geosite_cn.priority = 10;

    let mut rule_geoip_cn = TrafficRule::new(
        TrafficRuleKind::GeoIp,
        "cn",
        OutboundTarget::Direct,
    );
    rule_geoip_cn.no_resolve = true;
    rule_geoip_cn.priority = 20;

    let mut rule_openai = TrafficRule::new(
        TrafficRuleKind::DomainSuffix,
        "openai.com",
        OutboundTarget::Group(urltest_group.id),
    );
    rule_openai.priority = 5;

    let mut rule_port_range = TrafficRule::new(
        TrafficRuleKind::DstPort,
        "8000-8080",
        OutboundTarget::Node(http_proxy.id),
    );
    rule_port_range.priority = 30;

    let provider_ads = RuleProvider::new(
        "category-ads-all",
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
        "domain",
        "srs",
    );
    let rule_ads = TrafficRule::new(
        TrafficRuleKind::RuleSet,
        "category-ads-all",
        OutboundTarget::Block,
    );

    let mut runtime = RuntimeConfig {
        routing_mode: RoutingMode::Rule,
        default_outbound: OutboundTarget::Group(urltest_group.id),
        ..Default::default()
    };
    runtime.config_override.ntp_enabled = true;
    runtime.config_override.ntp_server = "time.apple.com".to_string();

    let full_bundle = UnifiedIrBundle {
        nodes: vec![vmess.clone(), http_proxy.clone(), ssh_node],
        proxy_groups: vec![empty_group.clone(), urltest_group.clone()],
        traffic_rules: vec![
            rule_geosite_cn.clone(),
            rule_geoip_cn.clone(),
            rule_openai.clone(),
            rule_port_range.clone(),
            rule_ads,
        ],
        rule_providers: vec![provider_ads],
        runtime,
        ..Default::default()
    };

    // 2. SingBox 1.14.6 compilation & live check
    let sb = compile_bundle(&full_bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    assert!(sb.diagnostics.iter().any(|d| d.code == "EMPTY_PROXY_GROUP"));
    let sb_val: serde_json::Value = serde_json::from_str(&sb.config_content).unwrap();

    let sb_outs = sb_val["outbounds"].as_array().unwrap();
    assert!(sb_outs.iter().any(|o| o["type"] == "vmess"));
    assert!(sb_outs.iter().any(|o| o["type"] == "http"));
    assert!(sb_outs.iter().any(|o| o["type"] == "ssh"));
    assert!(sb_outs.iter().any(|o| o["type"] == "selector" && o["tag"] == group_tag(empty_group.id)));
    assert!(sb_outs.iter().any(|o| o["type"] == "urltest" && o["tag"] == group_tag(urltest_group.id)));

    // GeoSite & GeoIp must be synthesized as remote .srs rule_set (no legacy `geosite`/`geoip` rule keys)
    assert!(!sb.config_content.contains("\"geosite\":"));
    assert!(!sb.config_content.contains("\"geoip\":"));
    let sb_rule_sets = sb_val["route"]["rule_set"].as_array().expect("route.rule_set");
    assert!(sb_rule_sets.iter().any(|rs| rs["tag"] == "geosite-cn" && rs["type"] == "remote"));
    assert!(sb_rule_sets.iter().any(|rs| rs["tag"] == "geoip-cn" && rs["type"] == "remote"));
    assert!(sb_rule_sets.iter().any(|rs| rs["tag"] == "category-ads-all"));
    assert_eq!(sb_val["ntp"]["enabled"], true);
    assert_eq!(sb_val["route"]["final"], group_tag(urltest_group.id));

    if let Ok(home) = std::env::var("HOME") {
        let sb_bin = std::path::PathBuf::from(home)
            .join("Library/Application Support/CoreFlow/service/cores/sing-box");
        if sb_bin.exists() {
            let tmp = std::env::temp_dir().join("coreflow-sb-check-11proto.json");
            std::fs::write(&tmp, &sb.config_content).unwrap();
            let out = std::process::Command::new(&sb_bin)
                .args(["check", "-c"])
                .arg(&tmp)
                .output()
                .unwrap();
            let _ = std::fs::remove_file(&tmp);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success(),
                "sing-box check failed for 11proto: stdout={stdout} stderr={stderr}"
            );
            assert!(
                !stderr.contains("WARN") && !stderr.contains("deprecated"),
                "sing-box check emitted deprecation/warning for 11proto: {stderr}"
            );
        }
    }

    // 3. Mihomo compilation (all 11 protocols, proxy-groups, rule-providers, no-resolve, yaml_append)
    let mut mh_bundle = full_bundle.clone();
    mh_bundle.runtime.config_override.enabled = true;
    mh_bundle.runtime.config_override.yaml_append = "sniffer:\n  enable: true".to_string();
    let mh = compile_bundle(&mh_bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    assert!(mh.config_content.contains("mode: rule"));
    assert!(mh.config_content.contains("type: vmess"));
    assert!(mh.config_content.contains("type: http"));
    assert!(mh.config_content.contains("type: ssh"));
    assert!(mh.config_content.contains("proxy-groups:"));
    assert!(mh.config_content.contains("type: url-test"));
    assert!(mh.config_content.contains("rule-providers:"));
    assert!(mh.config_content.contains("GEOIP,cn,DIRECT,no-resolve"));
    assert!(mh.config_content.contains("DOMAIN-SUFFIX,openai.com,"));
    assert!(mh.config_content.contains("sniffer:\n  enable: true"));

    // 4. Xray compilation (VMess + HttpProxy + ProxyGroup + TrafficRules + json_patch)
    let xr_group = ProxyGroup::new(
        "XrayGroup",
        ProxyGroupKind::UrlTest,
        vec![vmess.id, http_proxy.id],
    );
    let mut xr_runtime = RuntimeConfig {
        default_outbound: OutboundTarget::Group(xr_group.id),
        ..Default::default()
    };
    xr_runtime.config_override.enabled = true;
    xr_runtime.config_override.json_patch = r#"{"log":{"loglevel":"info"}}"#.to_string();
    let xr_bundle = UnifiedIrBundle {
        nodes: vec![vmess, http_proxy],
        proxy_groups: vec![xr_group.clone()],
        traffic_rules: vec![rule_geosite_cn, rule_geoip_cn, rule_port_range],
        runtime: xr_runtime,
        ..Default::default()
    };
    let xr = compile_bundle(&xr_bundle, CoreKind::Xray, &CompileOptions::default()).unwrap();
    let xr_val: serde_json::Value = serde_json::from_str(&xr.config_content).unwrap();
    assert_eq!(xr_val["log"]["loglevel"], "info");
    let xr_outs = xr_val["outbounds"].as_array().unwrap();
    assert!(xr_outs.iter().any(|o| o["protocol"] == "vmess"));
    assert!(xr_outs.iter().any(|o| o["protocol"] == "http"));
    assert!(xr_outs.iter().any(|o| o["tag"] == group_tag(xr_group.id)));

    // 5. RoutingMode::Direct & RoutingMode::Global
    let mut direct_bundle = full_bundle.clone();
    direct_bundle.runtime.routing_mode = RoutingMode::Direct;
    let sb_direct = compile_bundle(&direct_bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    let sb_direct_val: serde_json::Value = serde_json::from_str(&sb_direct.config_content).unwrap();
    assert_eq!(sb_direct_val["route"]["final"], "direct");
    assert!(sb_direct_val["route"].get("rule_set").is_none());

    let mh_direct = compile_bundle(&direct_bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    assert!(mh_direct.config_content.contains("mode: direct"));
    assert!(mh_direct.config_content.contains("MATCH,DIRECT"));

    let mut global_bundle = full_bundle;
    global_bundle.runtime.routing_mode = RoutingMode::Global;
    let sb_global = compile_bundle(&global_bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    let sb_global_val: serde_json::Value = serde_json::from_str(&sb_global.config_content).unwrap();
    assert_eq!(sb_global_val["route"]["final"], group_tag(urltest_group.id));
    assert!(sb_global_val["route"].get("rule_set").is_none());

    let mh_global = compile_bundle(&global_bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    assert!(mh_global.config_content.contains("mode: global"));
}

#[test]
fn test_hybrid_clash_subscription_topology_plus_standalone_nodes_and_js_override() {
    let raw_sub = r#"
proxies:
  - name: "香港 IEPL 01"
    type: ss
    server: hk1.sub.example.com
    port: 8388
    cipher: aes-256-gcm
    password: subpw
  - name: "日本 BGP 01"
    type: vless
    server: jp1.sub.example.com
    port: 443
    uuid: "11111111-2222-3333-4444-555555555555"
    tls: true
    servername: www.apple.com

proxy-groups:
  - name: "主力选择"
    type: select
    proxies:
      - "智能优选"
      - "香港 IEPL 01"
      - DIRECT
  - name: "智能优选"
    type: smart
    proxies:
      - "香港 IEPL 01"
      - "日本 BGP 01"
    uselightgbm: true

rules:
  - AND,((NETWORK,udp),(DST-PORT,443)),REJECT
  - IP-ASN,13335,主力选择,no-resolve
  - MATCH,主力选择
"#;

    let parsed = coreflow_ir::parse_subscription_full(raw_sub, "机场主力订阅", None).unwrap();
    assert_eq!(parsed.nodes.len(), 2);
    assert_eq!(parsed.proxy_groups.len(), 2);

    // Coexist seamlessly with a first-class standalone self-hosted Snell v4 node (no fake subscription needed!)
    let self_snell = StandaloneNode::new(
        "自建美国家宽 Snell",
        "us-home.self.example.com",
        1443,
        ProtocolConfig::Snell(coreflow_ir::SnellConfig {
            psk: "my-snell-psk".to_string(),
            version: 4,
            obfs_mode: Some("tls".to_string()),
            obfs_host: Some("itunes.apple.com".to_string()),
        }),
    );

    let mut nodes = parsed.nodes;
    nodes.push(self_snell.clone());

    let mut runtime = RuntimeConfig {
        tun_stack: coreflow_ir::TunStack::Mixed,
        default_outbound: parsed.default_target.unwrap(),
        ..Default::default()
    };
    runtime.sniffer.enabled = true;
    runtime.config_override.enabled = true;
    runtime.config_override.yaml_append =
        "prepend-rules:\n  - DOMAIN-SUFFIX,claude.ai,PROXY".to_string();
    let run_js = cfg!(target_os = "macos");
    runtime.config_override.js_enabled = run_js;
    runtime.config_override.js_script = r#"
function main(config, profileName) {
  config["unified-delay"] = true;
  return config;
}
"#
    .to_string();

    let bundle = UnifiedIrBundle {
        nodes,
        proxy_groups: parsed.proxy_groups,
        traffic_rules: parsed.traffic_rules,
        rule_providers: parsed.rule_providers,
        runtime,
        ..Default::default()
    };

    let mh = compile_bundle(&bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    assert!(mh.config_content.contains("type: snell"));
    assert!(mh.config_content.contains("type: smart"));
    assert!(mh.config_content.contains("uselightgbm: true"));
    assert!(mh.config_content.contains("stack: mixed"));
    assert!(mh.config_content.contains("AND,((NETWORK,udp),(DST-PORT,443)),REJECT"));
    assert!(mh.config_content.contains("IP-ASN,13335,"));
    assert!(mh.config_content.contains("DOMAIN-SUFFIX,claude.ai,group-"));
    if run_js {
        assert!(mh.config_content.contains("unified-delay: true"));
    }
    assert!(mh.config_content.contains("store-selected: true"));
    assert!(mh.config_content.contains("store-fake-ip: true"));
    assert!(mh.config_content.contains("GEOSITE,cn,DIRECT"));
    assert!(mh.config_content.contains("GEOIP,cn,DIRECT,no-resolve"));
}

#[test]
fn test_anti_stall_compiler_guarantees_bypass_cn_cache_file_group_selection_and_xray_sockopt() {
    let n1 = parse_share_link("ss://YWVzLTI1Ni1nY206cHc@hk.example.com:8388#HK-01").unwrap();
    let n2 = parse_share_link("ss://YWVzLTI1Ni1nY206cHc@jp.example.com:8388#JP-02").unwrap();
    let mut sel_grp = ProxyGroup::new("手动选择", ProxyGroupKind::Select, vec![n1.id, n2.id]);
    sel_grp.selected = Some(OutboundTarget::Node(n2.id));

    let mut runtime = RuntimeConfig {
        routing_mode: RoutingMode::Rule,
        default_outbound: OutboundTarget::Group(sel_grp.id),
        ..Default::default()
    };
    runtime.geo_routing.bypass_cn = true;
    runtime.geo_routing.block_ads = true;

    let bundle = UnifiedIrBundle {
        nodes: vec![n1.clone(), n2.clone()],
        proxy_groups: vec![sel_grp.clone()],
        runtime,
        ..Default::default()
    };
    let opts = CompileOptions {
        outbound_interface: Some("en0".to_string()),
        ..Default::default()
    };

    // 1. sing-box: auto_detect_interface=true, cache_file.store_fakeip=true, selector.default=n2, CN DNS+route bypass
    let sb = compile_bundle(&bundle, CoreKind::SingBox, &opts).unwrap();
    let sb_val: serde_json::Value = serde_json::from_str(&sb.config_content).unwrap();
    assert_eq!(sb_val["route"]["auto_detect_interface"], true);
    assert_eq!(sb_val["experimental"]["cache_file"]["enabled"], true);
    assert_eq!(sb_val["experimental"]["cache_file"]["store_fakeip"], true);
    let sel_out = sb_val["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == group_tag(sel_grp.id))
        .unwrap();
    assert_eq!(sel_out["default"], node_tag(n2.id));
    let dns_rules = sb_val["dns"]["rules"].as_array().unwrap();
    assert!(dns_rules.iter().any(|r| r["server"] == "domestic-dns" && r["rule_set"][0] == "geosite-cn"));

    // 2. Xray: direct & dns-out & node outbounds bind `sockopt.interface = "en0"` to prevent utun loop
    let xr = compile_bundle(&bundle, CoreKind::Xray, &opts).unwrap();
    let xr_val: serde_json::Value = serde_json::from_str(&xr.config_content).unwrap();
    let xr_outs = xr_val["outbounds"].as_array().unwrap();
    let direct_out = xr_outs.iter().find(|o| o["tag"] == "direct").unwrap();
    assert_eq!(direct_out["streamSettings"]["sockopt"]["interface"], "en0");
    let dns_out = xr_outs.iter().find(|o| o["tag"] == "dns-out").unwrap();
    assert_eq!(dns_out["streamSettings"]["sockopt"]["interface"], "en0");
}

#[test]
fn test_compiler_security_and_correctness_remediations() {
    // 1. sing-box skips undefined YAML rule_set (prevents sing-box run FATAL crash),
    //    fixes TUN route_exclude_address (no fc00::/7 or 172.16.0.0/12 overlapping TUN),
    //    defaults uTLS on Reality, omits uTLS on QUIC Hysteria2, and enforces loopback clash_api.
    let vless_no_fp = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@v.example.com:443?security=reality&sni=www.apple.com&pbk=pubKeyA&sid=12ab#RealityNoFp",
    )
    .unwrap();
    let hy2_pin = parse_share_link(
        "hysteria2://pw@h.example.com:443?sni=h.example.com&pinSHA256=AA:BB:CC&fp=chrome#HY2Pin",
    )
    .unwrap();
    let yaml_provider = RuleProvider::new(
        "my-yaml-provider",
        "https://example.com/list.yaml",
        "domain",
        "yaml",
    );
    let yaml_rule = TrafficRule::new(
        TrafficRuleKind::RuleSet,
        "my-yaml-provider",
        OutboundTarget::Node(vless_no_fp.id),
    );
    let mut rt = RuntimeConfig {
        engine_mode: EngineMode::UtunSplit,
        tun_enabled: true,
        default_outbound: OutboundTarget::Node(vless_no_fp.id),
        ..Default::default()
    };
    rt.config_override.enabled = true;
    rt.config_override.json_patch =
        r#"{"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090","secret":""}}}"#
            .to_string();

    let bundle = UnifiedIrBundle {
        nodes: vec![vless_no_fp.clone(), hy2_pin.clone()],
        rule_providers: vec![yaml_provider],
        traffic_rules: vec![yaml_rule],
        runtime: rt,
        ..Default::default()
    };

    let sb = compile_bundle(&bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    assert!(sb.diagnostics.iter().any(|d| d.code == "RULESET_FORMAT_UNSUPPORTED"));
    let sb_val: serde_json::Value = serde_json::from_str(&sb.config_content).unwrap();
    // Must not emit undefined rule_set reference
    assert!(!sb.config_content.contains("\"my-yaml-provider\""));
    // Must not route through unsolicited third-party ghfast.top mirror
    assert!(!sb.config_content.contains("ghfast.top"));
    // TUN route_exclude_address must not contain fc00::/7 or 172.16.0.0/12
    let tun_in = sb_val["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["type"] == "tun")
        .unwrap();
    let excl: Vec<&str> = tun_in["route_exclude_address"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(!excl.contains(&"fc00::/7"));
    assert!(!excl.contains(&"172.16.0.0/12"));
    // Reality gets default chrome uTLS; Hysteria2 QUIC omits uTLS
    let outs = sb_val["outbounds"].as_array().unwrap();
    let vless_out = outs.iter().find(|o| o["type"] == "vless").unwrap();
    assert_eq!(vless_out["tls"]["utls"]["fingerprint"], "chrome");
    let hy2_out = outs.iter().find(|o| o["type"] == "hysteria2").unwrap();
    assert!(hy2_out["tls"].get("utls").is_none());
    // clash_api loopback & secret enforced post-override
    assert!(
        sb_val["experimental"]["clash_api"]["external_controller"]
            .as_str()
            .unwrap()
            .starts_with("127.0.0.1:")
    );
    assert!(
        !sb_val["experimental"]["clash_api"]["secret"]
            .as_str()
            .unwrap()
            .is_empty()
    );

    // 2. Xray nested ProxyGroup resolves recursively instead of leaking to `freedom`
    let leaf = parse_share_link("trojan://pw@t.example.com:443?sni=t.example.com#Leaf").unwrap();
    let child_grp = ProxyGroup::new("Child", ProxyGroupKind::Select, vec![leaf.id]);
    let mut parent_grp = ProxyGroup::new("Parent", ProxyGroupKind::Select, vec![]);
    parent_grp.sub_groups.push(child_grp.id);
    let xr_rt = RuntimeConfig {
        default_outbound: OutboundTarget::Group(parent_grp.id),
        ..Default::default()
    };
    let xr_bundle = UnifiedIrBundle {
        nodes: vec![leaf.clone()],
        proxy_groups: vec![parent_grp.clone(), child_grp],
        runtime: xr_rt,
        ..Default::default()
    };
    let xr = compile_bundle(&xr_bundle, CoreKind::Xray, &CompileOptions::default()).unwrap();
    let xr_val: serde_json::Value = serde_json::from_str(&xr.config_content).unwrap();
    let xr_outs = xr_val["outbounds"].as_array().unwrap();
    // default_outbound must be placed first at outbounds[0] and resolved to trojan (not freedom!)
    assert_eq!(xr_outs[0]["tag"], group_tag(parent_grp.id));
    assert_eq!(xr_outs[0]["protocol"], "trojan");

    // 3. Mihomo Global mode defines explicit GLOBAL group with default_outbound first,
    //    gates subscription overrides, and uses `./rulesets/` sanitized paths
    let mut mh_bundle = xr_bundle;
    mh_bundle.runtime.routing_mode = RoutingMode::Global;
    mh_bundle.rule_providers.push(RuleProvider::new(
        "../../evil",
        "https://example.com/a.yaml",
        "domain",
        "yaml",
    ));
    let mh = compile_bundle(&mh_bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    assert!(mh.config_content.contains("name: GLOBAL"));
    assert!(mh.config_content.contains("path: ./rulesets/evil.yaml"));
}

#[tokio::test]
async fn test_step3_engines_security_and_audit_remediations() {
    // 1. MITM CA shell quoting neutralizes command substitution
    let evil_path = std::path::Path::new("/tmp/$(id)`whoami`/coreflow-ca.crt");
    let trust_cmd = build_macos_trust_command(evil_path);
    assert!(trust_cmd.contains("'/tmp/$(id)`whoami`/coreflow-ca.crt'"));
    let untrust_cmd = build_macos_untrust_command(evil_path);
    assert!(untrust_cmd.contains("delete-certificate"));

    // 2. sub_sync: no unsolicited mirrors, reject http mirror, reject http WebDAV creds & traversal
    let cands = candidate_github_urls(None, "https://github.com/org/repo/releases/download/v1/a.tar.gz");
    assert_eq!(cands.len(), 1);
    assert!(!cands[0].contains("ghfast.top"));
    assert_eq!(
        apply_github_mirror_url("http://evil.example.com/", "https://github.com/a/b"),
        "https://github.com/a/b"
    );
    assert!(build_webdav_urls("https://dav.example.com/dav", "../secret.cfbak").is_err());
    assert!(
        webdav_upload("http://dav.example.com/dav", "user", "pass", "/a.cfbak", b"hi")
            .await
            .is_err()
    );
    assert!(
        download_rule_or_geo_asset(
            "https://example.com/a.yaml",
            std::path::Path::new("/tmp/../etc/evil.yaml"),
            None
        )
        .await
        .is_err()
    );

    // 3. audit: `anytls` timeout must NOT be misclassified as TlsHandshake, and IPv6 target preserved
    let auditor = RequestAuditor::new();
    auditor.ingest_log_for_dns_and_failures(
        "sing-box",
        "ERROR outbound/anytls[HK-AnyTLS]: dial tcp [2001:db8::1]:443: i/o timeout",
    );
    let fails = auditor.recent_failures(5);
    assert_eq!(fails.len(), 1);
    assert_eq!(fails[0].kind, DialFailureKind::Timeout);
    assert_eq!(fails[0].target_host.as_deref(), Some("[2001:db8::1]:443"));

    // 4. override_engine: compound rule PROXY replacement + fallback to DIRECT + null key removal
    let mut root_val: serde_yaml::Value =
        serde_yaml::from_str("mixed-port: 7897\nfoo: bar\nrules:\n  - MATCH,DIRECT\n").unwrap();
    let root = root_val.as_mapping_mut().unwrap();
    apply_yaml_deep_merge(
        root,
        "foo: null\nprepend-rules:\n  - AND,((NETWORK,udp),(DST-PORT,443)),PROXY,no-resolve\n",
        None,
    )
    .unwrap();
    assert!(root.get(serde_yaml::Value::String("foo".to_string())).is_none());
    let rules = root
        .get(serde_yaml::Value::String("rules".to_string()))
        .unwrap()
        .as_sequence()
        .unwrap();
    assert_eq!(
        rules[0].as_str(),
        Some("AND,((NETWORK,udp),(DST-PORT,443)),DIRECT,no-resolve")
    );
}

#[test]
fn test_empirical_singbox_114_check_and_run_with_yaml_providers_reality_hy2_pin_and_tun_fakeip() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let bundled_sb = workspace_root.join("target/bundle/CoreFlow.app/Contents/Resources/cores/sing-box");
    if !bundled_sb.is_file() {
        eprintln!("skipping empirical sing-box run: {:?} not present", bundled_sb);
        return;
    }

    // Build a realistic bundle covering all four previously-crashing edge cases:
    // 1. Clash YAML `rule-providers` + RuleSet rule referencing it
    // 2. Reality VLESS node WITHOUT explicit `fp` (must auto-default uTLS chrome)
    // 3. Hysteria2 node WITH `pinSHA256` and `fp=chrome` (must omit QUIC uTLS and emit valid pin)
    // 4. TUN + Fake-IP (`UtunSplit` mode)
    let reality_no_fp = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@vless-edge.example.com:443?encryption=none&security=reality&sni=www.apple.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=12ab#Reality-NoFp",
    )
    .unwrap();
    let hy2_pinned = parse_share_link(
        "hysteria2://hy2pass@hy2-edge.example.com:8443?sni=hy2-edge.example.com&pinSHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&fp=chrome#HY2-Pinned",
    )
    .unwrap();
    let clash_yaml_provider = RuleProvider::new(
        "clash-reject-yaml",
        "https://example.com/reject.yaml",
        "domain",
        "yaml",
    );
    let clash_ruleset_rule = TrafficRule::new(
        TrafficRuleKind::RuleSet,
        "clash-reject-yaml",
        OutboundTarget::Block,
    );
    let grp = ProxyGroup::new(
        "AutoSelect",
        ProxyGroupKind::Select,
        vec![reality_no_fp.id, hy2_pinned.id],
    );

    let tmp_dir = std::env::temp_dir().join(format!(
        "coreflow-sb-empirical-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // Part A: TUN + Fake-IP full config -> `sing-box check`
    let mut tun_rt = RuntimeConfig {
        engine_mode: EngineMode::UtunSplit,
        tun_enabled: true,
        routing_mode: RoutingMode::Rule,
        default_outbound: OutboundTarget::Group(grp.id),
        ..Default::default()
    };
    tun_rt.dns.enable_fake_ip = true;
    tun_rt.geo_routing.bypass_cn = true;

    let tun_bundle = UnifiedIrBundle {
        nodes: vec![reality_no_fp.clone(), hy2_pinned.clone()],
        proxy_groups: vec![grp.clone()],
        rule_providers: vec![clash_yaml_provider.clone()],
        traffic_rules: vec![clash_ruleset_rule.clone()],
        runtime: tun_rt,
        ..Default::default()
    };

    let tun_compiled =
        compile_bundle(&tun_bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    let tun_cfg_path = tmp_dir.join("tun-fakeip.json");
    std::fs::write(&tun_cfg_path, &tun_compiled.config_content).unwrap();

    let check_tun = std::process::Command::new(&bundled_sb)
        .args(["check", "-c"])
        .arg(&tun_cfg_path)
        .current_dir(&tmp_dir)
        .output()
        .expect("run sing-box check on TUN+Fake-IP config");
    let tun_stderr = String::from_utf8_lossy(&check_tun.stderr);
    let tun_stdout = String::from_utf8_lossy(&check_tun.stdout);
    assert!(
        check_tun.status.success(),
        "sing-box check failed on TUN+Fake-IP config:\nstdout={tun_stdout}\nstderr={tun_stderr}\nconfig={}",
        tun_compiled.config_content
    );
    assert!(
        !tun_stderr.contains("FATAL") && !tun_stderr.contains("deprecated"),
        "sing-box check emitted FATAL/deprecated warning:\n{tun_stderr}"
    );

    // Part B: Non-root SystemProxy mixed-inbound config -> `sing-box check` + short `sing-box run`
    let mixed_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mixed_port = mixed_probe.local_addr().unwrap().port();
    drop(mixed_probe);
    let api_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let api_port = api_probe.local_addr().unwrap().port();
    drop(api_probe);

    let mut run_rt = RuntimeConfig {
        engine_mode: EngineMode::SystemProxy,
        tun_enabled: false,
        mixed_port,
        control_api_port: api_port,
        routing_mode: RoutingMode::Rule,
        default_outbound: OutboundTarget::Group(grp.id),
        ..Default::default()
    };
    run_rt.dns.enable_fake_ip = false;
    run_rt.geo_routing.bypass_cn = false;

    let run_bundle = UnifiedIrBundle {
        nodes: vec![reality_no_fp, hy2_pinned],
        proxy_groups: vec![grp],
        rule_providers: vec![clash_yaml_provider],
        traffic_rules: vec![clash_ruleset_rule],
        runtime: run_rt,
        ..Default::default()
    };
    let run_compiled =
        compile_bundle(&run_bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    let run_cfg_path = tmp_dir.join("run-systemproxy.json");
    std::fs::write(&run_cfg_path, &run_compiled.config_content).unwrap();

    let check_run = std::process::Command::new(&bundled_sb)
        .args(["check", "-c"])
        .arg(&run_cfg_path)
        .current_dir(&tmp_dir)
        .output()
        .expect("run sing-box check on SystemProxy config");
    assert!(
        check_run.status.success(),
        "sing-box check failed on SystemProxy config: {}",
        String::from_utf8_lossy(&check_run.stderr)
    );

    let mut child = std::process::Command::new(&bundled_sb)
        .args(["run", "-c"])
        .arg(&run_cfg_path)
        .current_dir(&tmp_dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn sing-box run");

    let mut listener_ready = false;
    for _ in 0..30 {
        if let Some(exit) = child.try_wait().unwrap() {
            let out = child.wait_with_output().unwrap();
            let _ = std::fs::remove_dir_all(&tmp_dir);
            panic!(
                "sing-box run exited prematurely ({exit}):\nstdout={}\nstderr={}\nconfig={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
                run_compiled.config_content
            );
        }
        if std::net::TcpStream::connect(("127.0.0.1", mixed_port)).is_ok() {
            listener_ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    let _ = child.kill();
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let run_stderr = String::from_utf8_lossy(&out.stderr);
    let run_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        listener_ready,
        "sing-box mixed inbound 127.0.0.1:{mixed_port} did not become ready:\nstdout={run_stdout}\nstderr={run_stderr}"
    );
    assert!(
        !run_stderr.contains("FATAL") && !run_stderr.contains("deprecated"),
        "sing-box run emitted FATAL/deprecated warning:\n{run_stderr}"
    );
    eprintln!("EMPIRICAL sing-box 1.14.6 CHECK + RUN PASSED! stderr:\n{run_stderr}");
}
