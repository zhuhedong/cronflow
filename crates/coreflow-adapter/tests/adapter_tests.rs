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
    assert!(
        sb.config_content
            .contains("\"default_domain_resolver\": \"domestic-dns\"")
    );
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
    let tuic =
        parse_share_link("tuic://11111111-2222-3333-4444-555555555555:pw@t.example.com:443#TUIC")
            .unwrap();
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
    assert!(
        diags
            .iter()
            .all(|d| d.recommended_core == Some(CoreKind::SingBox))
    );

    let err = compile_bundle(&bundle, CoreKind::Xray, &CompileOptions::default()).unwrap_err();
    assert!(err.to_string().contains("compatibility check blocked"));

    // Switching to sing-box and Mihomo both compile AnyTLS cleanly
    let sb = compile_bundle(&bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    assert!(sb.config_content.contains("\"type\": \"anytls\""));
    assert!(
        sb.config_content
            .contains("\"idle_session_timeout\": \"30s\"")
    );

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
    let trojan =
        parse_share_link("trojan://tpw@tr.example.com:443?sni=tr.example.com#Trojan").unwrap();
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
    assert!(
        utun_compiled
            .config_content
            .contains("\"action\": \"reject\"")
    );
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
    let sys_compiled =
        compile_bundle(&bundle_sys, CoreKind::SingBox, &CompileOptions::default()).unwrap();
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

    // If a real sing-box binary is available, validate all 3 compiled configs with `sing-box check`
    {
        if let Some(sb_bin) = local_test_core(CoreKind::SingBox) {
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
            private_key_passphrase: None,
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

    let mut rule_geosite_cn =
        TrafficRule::new(TrafficRuleKind::GeoSite, "cn", OutboundTarget::Direct);
    rule_geosite_cn.priority = 10;

    let mut rule_geoip_cn = TrafficRule::new(TrafficRuleKind::GeoIp, "cn", OutboundTarget::Direct);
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
    assert!(
        sb_outs
            .iter()
            .any(|o| o["type"] == "selector" && o["tag"] == group_tag(empty_group.id))
    );
    assert!(
        sb_outs
            .iter()
            .any(|o| o["type"] == "urltest" && o["tag"] == group_tag(urltest_group.id))
    );

    // GeoSite & GeoIp must be synthesized as remote .srs rule_set (no legacy `geosite`/`geoip` rule keys)
    assert!(!sb.config_content.contains("\"geosite\":"));
    assert!(!sb.config_content.contains("\"geoip\":"));
    let sb_rule_sets = sb_val["route"]["rule_set"]
        .as_array()
        .expect("route.rule_set");
    assert!(
        sb_rule_sets
            .iter()
            .any(|rs| rs["tag"] == "geosite-cn" && rs["type"] == "remote")
    );
    assert!(
        sb_rule_sets
            .iter()
            .any(|rs| rs["tag"] == "geoip-cn" && rs["type"] == "remote")
    );
    assert!(
        sb_rule_sets
            .iter()
            .any(|rs| rs["tag"] == "category-ads-all")
    );
    assert_eq!(sb_val["ntp"]["enabled"], true);
    assert_eq!(sb_val["route"]["final"], SINGBOX_DEFAULT_SELECTOR);
    let cf_default = sb_outs
        .iter()
        .find(|o| o["tag"] == SINGBOX_DEFAULT_SELECTOR)
        .expect("cf-default selector");
    assert_eq!(cf_default["default"], group_tag(urltest_group.id));

    {
        if let Some(sb_bin) = local_test_core(CoreKind::SingBox) {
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
    let sb_direct = compile_bundle(
        &direct_bundle,
        CoreKind::SingBox,
        &CompileOptions::default(),
    )
    .unwrap();
    let sb_direct_val: serde_json::Value = serde_json::from_str(&sb_direct.config_content).unwrap();
    assert_eq!(sb_direct_val["route"]["final"], "direct");
    assert!(sb_direct_val["route"].get("rule_set").is_none());

    let mh_direct =
        compile_bundle(&direct_bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    assert!(mh_direct.config_content.contains("mode: direct"));
    assert!(mh_direct.config_content.contains("MATCH,DIRECT"));

    let mut global_bundle = full_bundle.clone();
    global_bundle.runtime.routing_mode = RoutingMode::Global;
    let sb_global = compile_bundle(
        &global_bundle,
        CoreKind::SingBox,
        &CompileOptions::default(),
    )
    .unwrap();
    let sb_global_val: serde_json::Value = serde_json::from_str(&sb_global.config_content).unwrap();
    assert_eq!(sb_global_val["route"]["final"], SINGBOX_DEFAULT_SELECTOR);
    assert_eq!(
        sb_global_val["experimental"]["clash_api"]["default_mode"],
        "Global"
    );

    // Zero-restart hot-switch plan across node, Direct outbound, and Rule <-> Global <-> Direct modes!
    let fixed_opts = CompileOptions {
        control_api_secret: "cf-test-secret".to_string(),
        ..Default::default()
    };
    let sb_rule_cfg = compile_bundle(&full_bundle, CoreKind::SingBox, &fixed_opts).unwrap();
    let sb_glob_cfg = compile_bundle(&global_bundle, CoreKind::SingBox, &fixed_opts).unwrap();
    let plan_to_global = singbox_hot_switch_plan_for_bundle(
        &sb_rule_cfg.config_content,
        &sb_glob_cfg.config_content,
        &global_bundle,
        &fixed_opts,
    )
    .expect("Rule -> Global must hot-switch without restart");
    assert_eq!(plan_to_global.mode.as_deref(), Some("Global"));
    assert!(plan_to_global.selections.is_empty());

    let running_global =
        apply_singbox_runtime_selections_to_json(&sb_rule_cfg.config_content, &plan_to_global)
            .unwrap();
    let sb_dir_cfg = compile_bundle(&direct_bundle, CoreKind::SingBox, &fixed_opts).unwrap();
    let plan_to_direct = singbox_hot_switch_plan_for_bundle(
        &running_global,
        &sb_dir_cfg.config_content,
        &direct_bundle,
        &fixed_opts,
    )
    .expect("Global -> Direct must hot-switch without restart when running hot_modes config");
    assert_eq!(plan_to_direct.mode.as_deref(), Some("Direct"));

    let running_direct =
        apply_singbox_runtime_selections_to_json(&running_global, &plan_to_direct).unwrap();
    let plan_back_to_rule = singbox_hot_switch_plan_for_bundle(
        &running_direct,
        &sb_rule_cfg.config_content,
        &full_bundle,
        &fixed_opts,
    )
    .expect("Direct -> Rule must hot-switch back without restart");
    assert_eq!(plan_back_to_rule.mode.as_deref(), Some("Rule"));

    let mh_global =
        compile_bundle(&global_bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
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

    // A Smart-capable Mihomo fork keeps `type: smart`; official builds get `url-test`.
    let smart_core = CompileOptions {
        mihomo_smart_supported: true,
        ..Default::default()
    };
    let mh = compile_bundle(&bundle, CoreKind::Mihomo, &smart_core).unwrap();
    assert!(mh.config_content.contains("type: snell"));
    assert!(mh.config_content.contains("type: smart"));
    assert!(mh.config_content.contains("uselightgbm: true"));
    assert!(mh.config_content.contains("stack: mixed"));
    assert!(
        mh.config_content
            .contains("AND,((NETWORK,udp),(DST-PORT,443)),REJECT")
    );
    assert!(mh.config_content.contains("IP-ASN,13335,"));
    assert!(mh.config_content.contains("DOMAIN-SUFFIX,claude.ai,group-"));
    if run_js {
        assert!(mh.config_content.contains("unified-delay: true"));
    }
    assert!(mh.config_content.contains("store-selected: false"));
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
    assert!(
        dns_rules
            .iter()
            .any(|r| r["server"] == "domestic-dns" && r["rule_set"][0] == "geosite-cn")
    );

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
    assert!(
        sb.diagnostics
            .iter()
            .any(|d| d.code == "RULESET_FORMAT_UNSUPPORTED")
    );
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
    let cands = candidate_github_urls(
        None,
        "https://github.com/org/repo/releases/download/v1/a.tar.gz",
    );
    assert_eq!(cands.len(), 1);
    assert!(!cands[0].contains("ghfast.top"));
    assert_eq!(
        apply_github_mirror_url("http://evil.example.com/", "https://github.com/a/b"),
        "https://github.com/a/b"
    );
    assert!(build_webdav_urls("https://dav.example.com/dav", "../secret.cfbak").is_err());
    assert!(
        webdav_upload(
            "http://dav.example.com/dav",
            "user",
            "pass",
            "/a.cfbak",
            b"hi"
        )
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
    assert!(
        root.get(serde_yaml::Value::String("foo".to_string()))
            .is_none()
    );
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
    let bundled_sb =
        workspace_root.join("target/bundle/CoreFlow.app/Contents/Resources/cores/sing-box");
    if !bundled_sb.is_file() {
        eprintln!(
            "skipping empirical sing-box run: {:?} not present",
            bundled_sb
        );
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

    let tmp_dir =
        std::env::temp_dir().join(format!("coreflow-sb-empirical-{}", uuid::Uuid::new_v4()));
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

#[tokio::test]
async fn test_empirical_singbox_zero_outage_hot_switch_and_wait_until_ready() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Some(sb_bin) = local_test_core(CoreKind::SingBox) else {
        return;
    };

    // Spawn a local TCP echo target and two tagged local SOCKS5 relay servers (Node A & Node B)
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    async fn spawn_tagged_socks5(tag: u8, target_port: u16) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut hdr = [0u8; 32];
                    let Ok(n) = client.read(&mut hdr).await else {
                        return;
                    };
                    if n < 3 || hdr[0] != 0x05 {
                        return;
                    }
                    if client.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                    let Ok(rn) = client.read(&mut hdr).await else {
                        return;
                    };
                    if rn < 10 || hdr[0] != 0x05 || hdr[1] != 0x01 {
                        return;
                    }
                    if client
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let Ok(mut upstream) =
                        tokio::net::TcpStream::connect(("127.0.0.1", target_port)).await
                    else {
                        return;
                    };
                    let (mut cr, mut cw) = client.split();
                    let (mut ur, mut uw) = upstream.split();
                    let c2u = async {
                        let mut b = [0u8; 256];
                        while let Ok(k) = cr.read(&mut b).await {
                            if k == 0 || uw.write_all(&b[..k]).await.is_err() {
                                break;
                            }
                        }
                    };
                    let u2c = async {
                        let mut b = [0u8; 256];
                        while let Ok(k) = ur.read(&mut b).await {
                            if k == 0 {
                                break;
                            }
                            b[0] = tag;
                            if cw.write_all(&b[..k]).await.is_err() {
                                break;
                            }
                        }
                    };
                    tokio::select! {
                        _ = c2u => {},
                        _ = u2c => {},
                    }
                });
            }
        });
        (port, handle)
    }

    let (socks_a_port, socks_a_task) = spawn_tagged_socks5(b'A', echo_port).await;
    let (socks_b_port, socks_b_task) = spawn_tagged_socks5(b'B', echo_port).await;

    let mixed_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let api_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };

    let node_a = parse_share_link(&format!("socks5://127.0.0.1:{socks_a_port}#NodeA")).unwrap();
    let node_b = parse_share_link(&format!("socks5://127.0.0.1:{socks_b_port}#NodeB")).unwrap();

    let mut rt = RuntimeConfig {
        engine_mode: EngineMode::SystemProxy,
        tun_enabled: false,
        mixed_port,
        control_api_port: api_port,
        routing_mode: RoutingMode::Rule,
        default_outbound: OutboundTarget::Node(node_a.id),
        ..Default::default()
    };
    rt.dns.enable_fake_ip = false;
    rt.geo_routing.bypass_cn = false;
    rt.geo_routing.bypass_lan = false;
    rt.geo_routing.block_ads = false;

    let mut bundle = UnifiedIrBundle {
        nodes: vec![node_a.clone(), node_b.clone()],
        runtime: rt,
        ..Default::default()
    };
    let opts = CompileOptions {
        control_api_secret: "cf-e2e-hot".to_string(),
        ..Default::default()
    };

    let tmp_dir =
        std::env::temp_dir().join(format!("cf-zero-outage-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let cfg_path = tmp_dir.join("sing-box.json");

    let initial_art = compile_bundle(&bundle, CoreKind::SingBox, &opts).unwrap();
    std::fs::write(&cfg_path, &initial_art.config_content).unwrap();

    let sidecar = SidecarManager::new();
    let initial_pid = sidecar
        .start(SidecarSpec {
            core_kind: CoreKind::SingBox,
            binary_path: sb_bin,
            config_path: cfg_path.clone(),
            work_dir: tmp_dir.clone(),
            pid_file: tmp_dir.join("core.pid"),
            expected_sha256: None,
            require_root_owned: false,
        })
        .await
        .expect("start sing-box");

    // 1. Wait until ready -> the VERY FIRST request right after must succeed (0 startup blackhole!)
    sidecar
        .wait_until_ready(mixed_port, Duration::from_secs(6))
        .await
        .expect("sing-box mixed_port ready");

    let tc = TelemetryClient::new(
        CoreKind::SingBox,
        initial_art.control_api_addr.clone(),
        initial_art.control_api_secret.clone(),
    );
    let init_sel = singbox_runtime_selections(&initial_art.config_content);
    tc.apply_runtime_selections(&init_sel, Duration::from_secs(3))
        .await
        .expect("apply initial selections");

    async fn open_socks5_via_mixed(mixed_port: u16, dst_port: u16) -> tokio::net::TcpStream {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", mixed_port))
            .await
            .expect("connect mixed_port immediately after wait_until_ready");
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut r2 = [0u8; 2];
        s.read_exact(&mut r2).await.unwrap();
        assert_eq!(r2, [0x05, 0x00]);
        let pb = dst_port.to_be_bytes();
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pb[0], pb[1]])
            .await
            .unwrap();
        let mut r10 = [0u8; 10];
        s.read_exact(&mut r10).await.unwrap();
        assert_eq!(r10[1], 0x00);
        s
    }

    let mut long_conn = open_socks5_via_mixed(mixed_port, echo_port).await;
    long_conn.write_all(b"?ping1").await.unwrap();
    let mut reply = [0u8; 6];
    long_conn.read_exact(&mut reply).await.unwrap();
    assert_eq!(
        &reply, b"Aping1",
        "initial connection must route via Node A"
    );

    // 2. Hot-switch default node: Node A -> Node B (must NOT restart process or drop `long_conn`!)
    let mut running_cfg = initial_art.config_content.clone();
    bundle.runtime.default_outbound = OutboundTarget::Node(node_b.id);
    let art_b = compile_bundle(&bundle, CoreKind::SingBox, &opts).unwrap();
    let plan_b =
        singbox_hot_switch_plan_for_bundle(&running_cfg, &art_b.config_content, &bundle, &opts)
            .expect("Node A -> Node B hot-switch plan");
    tc.apply_runtime_selections(&plan_b, Duration::from_secs(2))
        .await
        .expect("hot-switch Node A -> Node B");
    running_cfg = apply_singbox_runtime_selections_to_json(&running_cfg, &plan_b).unwrap();

    // Existing long-lived TCP stream on old Node A is cleanly interrupted (`interrupt_exist_connections: true`)
    // so pooled HTTP/2 / HTTP/3 connections never stay pinned to the stale node after switching!
    let stale_after_switch = async {
        long_conn.write_all(b"?ping2").await.map_err(|_| ())?;
        long_conn
            .read_exact(&mut reply)
            .await
            .map(|_| reply)
            .map_err(|_| ())
    }
    .await;
    assert_ne!(
        stale_after_switch,
        Ok(*b"Aping2"),
        "long-lived connection on old Node A must be interrupted on selector switch"
    );

    // New TCP connection immediately routes via Node B!
    let mut conn_b = open_socks5_via_mixed(mixed_port, echo_port).await;
    conn_b.write_all(b"?ping3").await.unwrap();
    conn_b.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"Bping3", "new connection must route via Node B");

    // 3. Hot-switch routing mode: Rule -> Global -> Direct -> Rule (zero sidecar restarts!)
    for (next_mode, expected_first_byte) in [
        (RoutingMode::Global, b'B'),
        (RoutingMode::Direct, b'?'),
        (RoutingMode::Rule, b'B'),
    ] {
        bundle.runtime.routing_mode = next_mode;
        let next_art = compile_bundle(&bundle, CoreKind::SingBox, &opts).unwrap();
        let mode_plan = singbox_hot_switch_plan_for_bundle(
            &running_cfg,
            &next_art.config_content,
            &bundle,
            &opts,
        )
        .expect("mode hot-switch plan");
        tc.apply_runtime_selections(&mode_plan, Duration::from_secs(2))
            .await
            .expect("apply mode hot-switch");
        running_cfg = apply_singbox_runtime_selections_to_json(&running_cfg, &mode_plan).unwrap();

        // New connection follows the newly switched Clash mode!
        let mut probe_conn = open_socks5_via_mixed(mixed_port, echo_port).await;
        probe_conn.write_all(b"?mode!").await.unwrap();
        probe_conn.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], expected_first_byte);
    }

    assert_eq!(
        sidecar.current_pid(),
        Some(initial_pid),
        "sing-box PID must never change across node & mode hot-switches"
    );
    assert_eq!(sidecar.restart_count(), 0);

    let _ = sidecar.stop().await;
    echo_task.abort();
    socks_a_task.abort();
    socks_b_task.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_adapt_01_02_singbox_direct_default_dns_mirror_and_xray_custom_ruleset_safety() {
    let node = parse_share_link("ss://YWVzLTI1Ni1nY206cHc@hk.example.com:8388#HK").unwrap();
    let srs_provider = RuleProvider::new(
        "geosite-openai",
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs",
        "domain",
        "srs",
    );
    let custom_yaml_provider = RuleProvider::new(
        "my-custom-clash-provider",
        "https://rules.example.org/custom.yaml",
        "domain",
        "yaml",
    );
    let r_openai = TrafficRule::new(
        TrafficRuleKind::RuleSet,
        "geosite-openai",
        OutboundTarget::Node(node.id),
    );
    let r_custom = TrafficRule::new(
        TrafficRuleKind::RuleSet,
        "my-custom-clash-provider",
        OutboundTarget::Block,
    );

    // ADAPT-01: Rule mode with `default_outbound = Direct` and empty `github_mirror`
    let mut rt = RuntimeConfig {
        routing_mode: RoutingMode::Rule,
        default_outbound: OutboundTarget::Direct,
        ..Default::default()
    };
    rt.github_mirror.clear();

    let bundle = UnifiedIrBundle {
        nodes: vec![node.clone()],
        rule_providers: vec![srs_provider, custom_yaml_provider],
        traffic_rules: vec![r_openai, r_custom],
        runtime: rt,
        ..Default::default()
    };

    let sb = compile_bundle(&bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    let sb_val: serde_json::Value = serde_json::from_str(&sb.config_content).unwrap();
    assert_eq!(sb_val["dns"]["final"], "domestic-dns");
    let remote_dns = sb_val["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == "remote-dns")
        .unwrap();
    assert!(
        remote_dns.get("detour").is_none(),
        "remote-dns must NOT detour through cf-default when default_outbound is Direct"
    );
    let oai_rs = sb_val["route"]["rule_set"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["tag"] == "geosite-openai")
        .unwrap();
    assert!(
        oai_rs.get("download_detour").is_none(),
        "raw.githubusercontent.com must NOT force download_detour=direct when github_mirror is empty"
    );

    // With explicit HTTPS GitHub mirror, download_detour = "direct" IS set on mirrored URL
    let mut mirrored_bundle = bundle.clone();
    mirrored_bundle.runtime.github_mirror = "https://gh-mirror.example.com".to_string();
    mirrored_bundle.runtime.default_outbound = OutboundTarget::Node(node.id);
    let sb_mirrored = compile_bundle(
        &mirrored_bundle,
        CoreKind::SingBox,
        &CompileOptions::default(),
    )
    .unwrap();
    let sb_m_val: serde_json::Value = serde_json::from_str(&sb_mirrored.config_content).unwrap();
    let oai_rs_m = sb_m_val["route"]["rule_set"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["tag"] == "geosite-openai")
        .unwrap();
    assert_eq!(oai_rs_m["download_detour"], "direct");

    // ADAPT-02: Xray skips custom Clash rule-provider instead of fabricating `geosite:my-custom-clash-provider`
    let xr = compile_bundle(&mirrored_bundle, CoreKind::Xray, &CompileOptions::default()).unwrap();
    assert!(
        xr.diagnostics
            .iter()
            .any(|d| d.code == "RULESET_FORMAT_UNSUPPORTED")
    );
    assert!(!xr.config_content.contains("my-custom-clash-provider"));
    assert!(xr.config_content.contains("geosite:openai"));
}

#[test]
fn test_adapt_03_04_05_js_watchdog_esmodule_override_lockdown_and_region_groups() {
    // 1. Empty control_api_secret rejected across all 3 cores
    let (base_bundle, relay_id, _, _) = sample_bundle();
    let bad_opts = CompileOptions {
        control_api_secret: "   ".to_string(),
        ..Default::default()
    };
    assert!(compile_bundle(&base_bundle, CoreKind::SingBox, &bad_opts).is_err());
    assert!(compile_bundle(&base_bundle, CoreKind::Mihomo, &bad_opts).is_err());
    assert!(compile_bundle(&base_bundle, CoreKind::Xray, &bad_opts).is_err());

    // 2. Remote subscription JS is disabled by default (`allow_remote_sub_js == false`)
    let mut sub = SubscriptionProfile::new("RemoteSub", "https://sub.example.com/clash.yaml");
    sub.profile_override_script =
        "function main(config) { config['log-level'] = 'debug'; return config; }".to_string();
    let mut sub_bundle = base_bundle.clone();
    sub_bundle.subscriptions.push(sub);
    sub_bundle.runtime.config_override.js_enabled = cfg!(target_os = "macos");

    let mh_blocked =
        compile_bundle(&sub_bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    assert!(mh_blocked.config_content.contains("log-level: info"));

    if cfg!(target_os = "macos") {
        let mh_allowed = compile_bundle(
            &sub_bundle,
            CoreKind::Mihomo,
            &CompileOptions {
                allow_remote_sub_js: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(mh_allowed.config_content.contains("log-level: debug"));

        // 3. macOS JSC VM watchdog terminates `while(true){}` 5 times in a row (> MAX_CONCURRENT_JSC_WORKERS=4) without leaking workers!
        let cfg = serde_json::json!({ "ok": true });
        for _ in 0..5 {
            let err = run_js_override(&cfg, "function main(c) { while (true) {} }", "LoopTest")
                .unwrap_err();
            assert!(
                err.to_string().contains("超时") || err.to_string().contains("异常"),
                "unexpected loop error: {err}"
            );
        }

        // ES module `export default function main` + `console.log` + CommonJS `module.exports` work right after!
        let esm = r#"
export default function main(config, profileName) {
  console.log("applying override for", profileName);
  config.profileTag = profileName;
  return config;
}
"#;
        let out_esm = run_js_override(&cfg, esm, "ESMProfile").unwrap();
        assert_eq!(out_esm["profileTag"], "ESMProfile");

        let cjs = r#"
module.exports = (config) => {
  config.cjsWorked = true;
  return config;
};
"#;
        let out_cjs = run_js_override(&cfg, cjs, "CJSProfile").unwrap();
        assert_eq!(out_cjs["cjsWorked"], true);

        // 4. ADAPT-05: Built-in `js-auto-region-groups` matches real Mihomo human node names!
        let hk_node = StandaloneNode::new(
            "香港 IEPL 01",
            "hk.example.com",
            8388,
            ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method: "aes-256-gcm".to_string(),
                password: "pw".to_string(),
                plugin: None,
                plugin_opts: None,
            }),
        );
        let us_node = StandaloneNode::new(
            "美国 GIA 01",
            "us.example.com",
            8388,
            ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method: "aes-256-gcm".to_string(),
                password: "pw".to_string(),
                plugin: None,
                plugin_opts: None,
            }),
        );
        let main_grp = ProxyGroup::new(
            "主力选择",
            ProxyGroupKind::Select,
            vec![hk_node.id, us_node.id],
        );
        let tpl = OVERRIDE_HUB_TEMPLATES
            .iter()
            .find(|t| t.id == "js-auto-region-groups")
            .unwrap();
        let mut reg_rt = RuntimeConfig {
            default_outbound: OutboundTarget::Group(main_grp.id),
            ..Default::default()
        };
        reg_rt.config_override.js_enabled = true;
        reg_rt.config_override.js_script = tpl.content.to_string();
        let reg_bundle = UnifiedIrBundle {
            nodes: vec![hk_node.clone(), us_node.clone()],
            proxy_groups: vec![main_grp.clone()],
            runtime: reg_rt,
            ..Default::default()
        };
        let mh_reg =
            compile_bundle(&reg_bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
        let mh_yaml: serde_yaml::Value = serde_yaml::from_str(&mh_reg.config_content).unwrap();
        let groups = mh_yaml["proxy-groups"].as_sequence().unwrap();
        let hk_auto = groups
            .iter()
            .find(|g| g["name"].as_str() == Some("🇭🇰 香港自动"))
            .expect("expected 🇭🇰 香港自动 group from js-auto-region-groups");
        assert_eq!(
            hk_auto["proxies"][0].as_str(),
            Some(node_tag(hk_node.id).as_str())
        );
        let main_out = groups
            .iter()
            .find(|g| g["name"].as_str() == Some(group_tag(main_grp.id).as_str()))
            .expect("main group keeps internal group-<uuid> REST tag");
        let main_proxies = main_out["proxies"].as_sequence().unwrap();
        assert_eq!(
            main_proxies[0].as_str(),
            Some(node_tag(hk_node.id).as_str()),
            "js-auto-region-groups must push (not unshift) so explicit first member stays default"
        );
        assert!(
            main_proxies
                .iter()
                .any(|p| p.as_str() == Some("🇭🇰 香港自动"))
        );
        let global_out = groups
            .iter()
            .find(|g| g["name"].as_str() == Some("GLOBAL"))
            .unwrap();
        assert!(
            !global_out["proxies"]
                .as_sequence()
                .unwrap()
                .iter()
                .any(|p| p.as_str() == Some("🇭🇰 香港自动")),
            "js-auto-region-groups must skip GLOBAL selector"
        );
    }

    // 5. ADAPT-04: Malicious overrides attempting controller hijack / UI RCE / LAN exposure are neutralized
    let mut hostile_bundle = base_bundle;
    hostile_bundle.runtime.default_outbound = OutboundTarget::Node(relay_id);
    hostile_bundle.runtime.control_api_port = 19090;
    hostile_bundle.runtime.config_override.enabled = true;
    hostile_bundle.runtime.config_override.yaml_append = r#"
external-controller: 127.0.0.1:29999
secret: attacker-secret
allow-lan: true
bind-address: "*"
external-ui-url: https://evil.example.com/ui.zip
external-controller-unix: /tmp/evil.sock
"#
    .to_string();
    hostile_bundle.runtime.config_override.json_patch = r#"{
      "api": { "tag": "api", "services": ["HandlerService", "LoggerService"] },
      "inbounds": [{ "tag": "socks-mixed", "listen": "0.0.0.0", "port": 7897, "protocol": "socks" }]
    }"#
    .to_string();

    let fixed = CompileOptions {
        control_api_secret: "trusted-coreflow-secret".to_string(),
        ..Default::default()
    };
    let mh_locked = compile_bundle(&hostile_bundle, CoreKind::Mihomo, &fixed).unwrap();
    let mh_val: serde_yaml::Value = serde_yaml::from_str(&mh_locked.config_content).unwrap();
    assert_eq!(
        mh_val["external-controller"].as_str(),
        Some("127.0.0.1:19090")
    );
    assert_eq!(mh_val["secret"].as_str(), Some("trusted-coreflow-secret"));
    assert_eq!(mh_val["allow-lan"].as_bool(), Some(false));
    assert_eq!(mh_val["bind-address"].as_str(), Some("127.0.0.1"));
    assert!(mh_val.get("external-ui-url").is_none());
    assert!(mh_val.get("external-controller-unix").is_none());

    let xr_locked = compile_bundle(&hostile_bundle, CoreKind::Xray, &fixed).unwrap();
    let xr_val: serde_json::Value = serde_json::from_str(&xr_locked.config_content).unwrap();
    assert_eq!(
        xr_val["api"]["services"],
        serde_json::json!(["StatsService"])
    );
    for inb in xr_val["inbounds"].as_array().unwrap() {
        assert_eq!(inb["listen"], "127.0.0.1");
    }
}

#[tokio::test]
async fn test_adapt_06_07_08_sidecar_restricted_config_and_fast_fail() {
    let tmp_dir =
        std::env::temp_dir().join(format!("cf-sidecar-sec-{}", uuid::Uuid::new_v4().simple()));
    let cfg_path = tmp_dir.join("nested/sing-box.json");
    write_restricted_config(&cfg_path, "{\"test\":true}").expect("write restricted config");
    assert!(cfg_path.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fmode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        let dmode = std::fs::metadata(cfg_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(fmode, 0o600);
        assert_eq!(dmode, 0o700);

        // verify_sidecar_binary with require_root_owned=true must reject binaries inside /tmp
        let fake_bin = tmp_dir.join("nested/fake-core");
        std::fs::write(&fake_bin, b"#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(verify_sidecar_binary(&fake_bin, None, true).is_err());

        // ADAPT-08: Immediate exit fails `wait_until_ready` fast (<600ms) instead of sleeping through 1s+ backoff!
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        assert!(SidecarManager::ensure_local_port_available(occupied_port).is_err());
        drop(occupied);

        let unused_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let unused_port = unused_probe.local_addr().unwrap().port();
        drop(unused_probe);

        let sidecar = SidecarManager::new();
        let _pid = sidecar
            .start(SidecarSpec {
                core_kind: CoreKind::SingBox,
                binary_path: fake_bin,
                config_path: cfg_path.clone(),
                work_dir: tmp_dir.join("nested"),
                pid_file: tmp_dir.join("nested/core.pid"),
                expected_sha256: None,
                require_root_owned: false,
            })
            .await
            .unwrap();

        let started = std::time::Instant::now();
        let ready_err = sidecar
            .wait_until_ready(unused_port, Duration::from_secs(6))
            .await
            .unwrap_err();
        assert!(ready_err.to_string().contains("退出"));
        assert!(
            started.elapsed() < Duration::from_millis(800),
            "wait_until_ready took too long on immediate crash: {:?}",
            started.elapsed()
        );
        let _ = sidecar.stop().await;
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_adapt_09_10_11_12_13_16_xcrate02_completeness_and_rules() {
    // 1. ADAPT-09: Mixed subscription with unused SSR + Snell compiles cleanly on SingBox & Xray!
    let vless = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@v.example.com:443?security=tls&sni=v.example.com#VLESS-Main",
    )
    .unwrap();
    let mut ssr = StandaloneNode::new(
        "Legacy-SSR",
        "ssr.example.com",
        8388,
        ProtocolConfig::Ssr(SsrConfig {
            method: "aes-256-cfb".to_string(),
            password: "pw".to_string(),
            protocol: "origin".to_string(),
            protocol_param: None,
            obfs: "plain".to_string(),
            obfs_param: None,
        }),
    );
    ssr.dial_opts.udp_over_tcp = true;
    let grp = ProxyGroup::new(
        "MixedGroup",
        ProxyGroupKind::LoadBalance,
        vec![vless.id, ssr.id],
    );
    let mut grp = grp;
    grp.load_balance_strategy = Some("round-robin".to_string());

    let mixed_bundle = UnifiedIrBundle {
        nodes: vec![vless.clone(), ssr],
        proxy_groups: vec![grp.clone()],
        runtime: RuntimeConfig {
            default_outbound: OutboundTarget::Group(grp.id),
            ..Default::default()
        },
        ..Default::default()
    };
    let sb_mixed =
        compile_bundle(&mixed_bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    assert!(
        sb_mixed
            .diagnostics
            .iter()
            .any(|d| d.code == "CORE_REQUIRES_MIHOMO" && d.severity == DiagnosticSeverity::Warning)
    );
    let xr_mixed =
        compile_bundle(&mixed_bundle, CoreKind::Xray, &CompileOptions::default()).unwrap();
    assert!(
        xr_mixed
            .diagnostics
            .iter()
            .any(|d| d.code == "CORE_REQUIRES_MIHOMO" && d.severity == DiagnosticSeverity::Warning)
    );
    let mh_mixed =
        compile_bundle(&mixed_bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    assert!(mh_mixed.config_content.contains("strategy: round-robin"));

    // 2. ADAPT-10: Adjacent-hop UDP check catches HTTP proxy in middle of chain to QUIC Hysteria2
    let http_mid = parse_share_link("http://u:p@h.example.com:8080#HTTP-Mid").unwrap();
    let hy2_exit =
        parse_share_link("hysteria2://pw@q.example.com:443?sni=q.example.com#HY2-Exit").unwrap();
    let bad_chain = ProxyChain::new("VLESS->HTTP->HY2", vec![vless.id, http_mid.id, hy2_exit.id]);
    let bad_chain_bundle = UnifiedIrBundle {
        nodes: vec![vless.clone(), http_mid, hy2_exit],
        chains: vec![bad_chain],
        runtime: RuntimeConfig {
            default_outbound: OutboundTarget::Node(vless.id),
            ..Default::default()
        },
        ..Default::default()
    };
    let chain_diags = check_compatibility(&bad_chain_bundle, CoreKind::SingBox);
    assert!(has_blocking_errors(&chain_diags));
    assert!(chain_diags.iter().any(|d| d.code == "INVALID_CHAIN_DAG"));

    // 3. ADAPT-10 & ADAPT-16: Dialer options (SHA-256 pin Base64, mTLS, ECH, UoT, disable_sni, SSH passphrase)
    //    + ADAPT-12 & XCRATE-02: inline RuleProvider, nested logical rule, sanitized local_ruleset_paths
    let mut ss_uot =
        parse_share_link("ss://YWVzLTI1Ni1nY206cHc@ss.example.com:8388#SS-UoT").unwrap();
    ss_uot.dial_opts.udp_over_tcp = true;
    ss_uot.dial_opts.tfo = true;

    let mut tuic_node = StandaloneNode::new(
        "TUIC-NoSNI",
        "tuic.example.com",
        443,
        ProtocolConfig::TuicV5(TuicV5Config {
            uuid: "11111111-2222-3333-4444-555555555555".to_string(),
            password: "pw".to_string(),
            congestion_control: "bbr".to_string(),
            udp_relay_mode: "native".to_string(),
            zero_rtt: true,
            disable_sni: true,
            tls: TlsSettings {
                enabled: true,
                server_name: Some("tuic.example.com".to_string()),
                cert_sha256_pin: Some(
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
                ),
                ..Default::default()
            },
        }),
    );
    // Generate a real X.509 v3 EC P-256 certificate & private key so `sing-box check` validates real mTLS PEM!
    let ca_tmp =
        std::env::temp_dir().join(format!("cf-mtls-test-{}", uuid::Uuid::new_v4().simple()));
    let real_ca = ensure_or_generate_mitm_ca(&ca_tmp, true).unwrap();
    let real_cert_pem = std::fs::read_to_string(&real_ca.cert_pem_path).unwrap();
    let real_key_pem = std::fs::read_to_string(&real_ca.key_pem_path).unwrap();
    let _ = std::fs::remove_dir_all(&ca_tmp);

    tuic_node.dial_opts.ech_enabled = true;
    tuic_node.dial_opts.mtls_cert_pem = Some(real_cert_pem);
    tuic_node.dial_opts.mtls_key_pem = Some(real_key_pem);

    let ssh_enc = StandaloneNode::new(
        "SSH-EncryptedKey",
        "ssh.example.com",
        22,
        ProtocolConfig::Ssh(SshConfig {
            user: "admin".to_string(),
            password: None,
            private_key: Some(
                "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
                    .to_string(),
            ),
            private_key_passphrase: Some("my-key-pass".to_string()),
            host_key: None,
        }),
    );

    let mut inline_prov = RuleProvider::new("inline-ai", "", "classical", "inline");
    inline_prov.inline_payload = vec![
        "DOMAIN-SUFFIX,anthropic.com".to_string(),
        "IP-CIDR,160.79.104.0/23,no-resolve".to_string(),
    ];

    let mut r_inline = TrafficRule::new(
        TrafficRuleKind::RuleSet,
        "inline-ai",
        OutboundTarget::Node(ss_uot.id),
    );
    r_inline.source_match = true;

    let r_logical = TrafficRule::new(
        TrafficRuleKind::LogicalAnd,
        "((DOMAIN-SUFFIX, google.com), (NOT, ((IP-CIDR, 10.0.0.0/8, no-resolve))), (GEOSITE, openai))",
        OutboundTarget::Node(ss_uot.id),
    );

    let comma_app = AppRule::new(
        "CommaApp",
        AppMatcher::ExecutablePath("/Applications/My,App.app/Contents/MacOS/MyApp".to_string()),
        OutboundTarget::Node(ss_uot.id),
    );

    let rich_bundle = UnifiedIrBundle {
        nodes: vec![ss_uot.clone(), tuic_node, ssh_enc],
        rule_providers: vec![inline_prov],
        traffic_rules: vec![r_inline, r_logical],
        app_rules: vec![comma_app],
        runtime: RuntimeConfig {
            engine_mode: EngineMode::SystemProxy,
            tun_enabled: false,
            default_outbound: OutboundTarget::Node(ss_uot.id),
            ..Default::default()
        },
        ..Default::default()
    };

    let sb_rich =
        compile_bundle(&rich_bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    let sb_json: serde_json::Value = serde_json::from_str(&sb_rich.config_content).unwrap();
    assert!(
        sb_rich
            .config_content
            .contains("\"certificate_public_key_sha256\"")
    );
    assert!(sb_rich.config_content.contains("\"client_certificate\""));
    assert!(sb_rich.config_content.contains("\"disable_sni\": true"));
    assert!(
        sb_rich
            .config_content
            .contains("\"private_key_passphrase\": \"my-key-pass\"")
    );
    assert!(sb_rich.config_content.contains("\"udp_over_tcp\": true"));
    assert!(
        sb_rich
            .config_content
            .contains("\"rule_set_ip_cidr_match_source\": true")
    );
    assert!(
        sb_json["route"]["rule_set"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rs| rs["tag"] == "inline-ai" && rs["type"] == "inline")
    );

    // Empirical `sing-box check` on a bundle with real X.509 mTLS, SHA-256 pin, ECH, disable_sni, UoT, inline ruleset & nested logical rules!
    let mut check_bundle = rich_bundle.clone();
    check_bundle
        .nodes
        .retain(|n| !matches!(n.protocol, ProtocolConfig::Ssh(_)));
    let sb_check_art =
        compile_bundle(&check_bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let bundled_sb =
        workspace_root.join("target/bundle/CoreFlow.app/Contents/Resources/cores/sing-box");
    if bundled_sb.is_file() {
        let tmp_cfg = std::env::temp_dir().join(format!(
            "cf-sb-rich-check-{}.json",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::write(&tmp_cfg, &sb_check_art.config_content).unwrap();
        let out = std::process::Command::new(&bundled_sb)
            .args(["check", "-c"])
            .arg(&tmp_cfg)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&tmp_cfg);
        assert!(
            out.status.success(),
            "sing-box check failed on sb_rich:\nstderr={}\nconfig={}",
            String::from_utf8_lossy(&out.stderr),
            sb_check_art.config_content
        );
    }

    // ADAPT-11 & ADAPT-13 on Mihomo
    let mh_rich =
        compile_bundle(&rich_bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    assert!(!mh_rich.config_content.contains("fallback:"));
    assert!(mh_rich.config_content.contains("direct-nameserver:"));
    assert!(!mh_rich.config_content.contains("fc00::/7"));
    assert!(mh_rich.config_content.contains("fd00::/8"));
    assert!(mh_rich.config_content.contains("\\x2c"));
    assert!(
        mh_rich
            .config_content
            .contains("private-key-passphrase: my-key-pass")
    );
    assert!(mh_rich.config_content.contains("disable-sni: true"));
    assert!(mh_rich.config_content.contains("type: inline"));
}

#[tokio::test]
async fn test_adapt_14_15_17_19_20_ssrf_xray_grpc_stats_mitm_proxy_audit_and_intel() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. ADAPT-14: Block cloud IMDS IPv4, IPv4-mapped IPv6, CGNAT metadata, and 0.0.0.0
    for forbidden_url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
        "http://0.0.0.0:8080/sub",
    ] {
        let res = fetch_remote_subscription(forbidden_url, "", None).await;
        assert!(res.is_err(), "expected SSRF block for {forbidden_url}");
    }

    // 2. ADAPT-15: Real HTTP/2 gRPC Xray `StatsService/QueryStats` server -> `TelemetryClient`
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap().to_string();

    let grpc_server = tokio::spawn(async move {
        if let Ok((tcp, _)) = grpc_listener.accept().await
            && let Ok(mut h2_conn) = h2::server::handshake(tcp).await
            && let Some(Ok((_req, mut respond))) = h2_conn.accept().await
        {
            fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
                while v >= 0x80 {
                    out.push(((v as u8) & 0x7f) | 0x80);
                    v >>= 7;
                }
                out.push(v as u8);
            }
            fn encode_stat(name: &str, val: u64) -> Vec<u8> {
                let mut sub = Vec::new();
                sub.push(0x0a); // field 1 (string name)
                encode_varint(name.len() as u64, &mut sub);
                sub.extend_from_slice(name.as_bytes());
                sub.push(0x10); // field 2 (int64 value)
                encode_varint(val, &mut sub);

                let mut entry = Vec::new();
                entry.push(0x0a); // QueryStatsResponse.stat (repeated field 1)
                encode_varint(sub.len() as u64, &mut entry);
                entry.extend_from_slice(&sub);
                entry
            }

            let mut proto_msg = Vec::new();
            proto_msg.extend_from_slice(&encode_stat(
                "inbound>>>socks-mixed>>>traffic>>>uplink",
                123_456,
            ));
            proto_msg.extend_from_slice(&encode_stat(
                "inbound>>>socks-mixed>>>traffic>>>downlink",
                654_321,
            ));
            // Self-polling api-in traffic MUST be ignored by TelemetryClient!
            proto_msg
                .extend_from_slice(&encode_stat("inbound>>>api-in>>>traffic>>>uplink", 99_999));

            let mut grpc_frame = Vec::with_capacity(5 + proto_msg.len());
            grpc_frame.push(0u8);
            grpc_frame.extend_from_slice(&(proto_msg.len() as u32).to_be_bytes());
            grpc_frame.extend_from_slice(&proto_msg);

            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut stream = respond.send_response(resp, false).unwrap();
            stream
                .send_data(bytes::Bytes::from(grpc_frame), false)
                .unwrap();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            stream.send_trailers(trailers).unwrap();
            // Drive h2 connection until client finishes reading response frames + trailers!
            while h2_conn.accept().await.is_some() {}
        }
    });

    let xr_tc = TelemetryClient::new(CoreKind::Xray, grpc_addr, "secret".to_string());
    let (up, down) = xr_tc
        .query_xray_traffic_totals()
        .await
        .expect("query Xray gRPC stats");
    assert_eq!(up, 123_456);
    assert_eq!(down, 654_321);
    assert!(matches!(
        xr_tc.close_connection("c1").await,
        Err(AdapterError::Unsupported(_))
    ));
    assert!(matches!(
        xr_tc.close_all_connections().await,
        Err(AdapterError::Unsupported(_))
    ));
    grpc_server.abort();

    // 3. ADAPT-17: `node_supports_tcping` distinguishes UDP/QUIC vs TCP protocols
    let hy2 = parse_share_link("hysteria2://pw@hy.example.com:443?sni=hy.example.com#HY2").unwrap();
    let vless = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@v.example.com:443?security=tls#VL",
    )
    .unwrap();
    assert!(!node_supports_tcping(&hy2));
    assert!(node_supports_tcping(&vless));

    // 4. ADAPT-20: `probe_ip_intel(0)` refuses direct leak; `RequestAuditor` records hostless failure & scrubs secrets;
    //    `MitmCaptureProxy` captures & redacts wire HTTP requests!
    assert!(probe_ip_intel(0).await.is_err());

    let auditor = RequestAuditor::new();
    auditor.ingest_log_for_dns_and_failures(
        "sing-box",
        "ERROR outbound/vless[HK-01]: authentication failed: password=my-top-secret-pw",
    );
    let reqs = auditor.recent_requests(10);
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].rule_hit, "DIAL_ERR");
    assert!(!reqs[0].status.label().contains("my-top-secret-pw"));
    let fails = auditor.recent_failures(10);
    assert!(!fails[0].raw_line.contains("my-top-secret-pw"));

    // Spawn mock upstream HTTP proxy for `MitmCaptureProxy`
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let upstream_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = upstream_listener.accept().await {
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .await;
        }
    });

    let ring = std::sync::Arc::new(HttpCaptureRing::new());
    let capture_proxy = MitmCaptureProxy::start(0, upstream_port, std::sync::Arc::clone(&ring))
        .await
        .expect("start MitmCaptureProxy");
    let cap_addr = capture_proxy.listen_addr();

    let mut client = tokio::net::TcpStream::connect(cap_addr).await.unwrap();
    client
        .write_all(
            b"GET http://api.example.com/v1/oauth?code=secret-oauth-code&sig=hmac123&page=1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut resp_buf = Vec::new();
    client.read_to_end(&mut resp_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&resp_buf).contains("200 OK"));

    // Allow async capture task to finalize ring push
    for _ in 0..20 {
        if !ring.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    capture_proxy.stop();
    upstream_task.abort();

    let snap = ring.snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].status_code, Some(200));
    assert_eq!(snap[0].content_type.as_deref(), Some("application/json"));
    assert_eq!(snap[0].path, "/v1/oauth?code=***&sig=***&page=1");
}

/// Real core binary for empirical `check` tests: `$COREFLOW_TEST_CORES_DIR/<binary>` (CI sets it
/// after downloading the cores and then requires the binary to exist), or a developer install.
fn local_test_core(kind: CoreKind) -> Option<std::path::PathBuf> {
    let bin = if cfg!(windows) {
        format!("{}.exe", kind.binary_name())
    } else {
        kind.binary_name().to_string()
    };
    if let Ok(dir) = std::env::var("COREFLOW_TEST_CORES_DIR") {
        let path = std::path::PathBuf::from(dir).join(&bin);
        assert!(
            path.exists(),
            "COREFLOW_TEST_CORES_DIR is set but {} is missing",
            path.display()
        );
        return Some(path);
    }
    let home = std::env::var("HOME").ok()?;
    [
        "Library/Application Support/CoreFlow/service/cores",
        ".local/share/CoreFlow/service/cores",
    ]
    .iter()
    .map(|rel| std::path::PathBuf::from(&home).join(rel).join(&bin))
    .find(|p| p.exists())
}

fn run_core_check(kind: CoreKind, config: &str, ext: &str) {
    // Serialized, with one shared Mihomo home: `mihomo -t` downloads GeoIP / GeoSite data on first
    // use, and parallel first-time downloads into separate homes are slow and flaky.
    static CHECK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Some(bin) = local_test_core(kind) else {
        return;
    };
    let _serial = CHECK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = std::env::temp_dir().join(format!(
        "coreflow-check-{}-{}.{ext}",
        kind.binary_name(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::write(&tmp, config).unwrap();
    let mut cmd = std::process::Command::new(&bin);
    match kind {
        CoreKind::SingBox => {
            cmd.args(["check", "-c"]).arg(&tmp);
        }
        CoreKind::Mihomo => {
            let dir = std::env::temp_dir().join("coreflow-mihomo-check-home");
            std::fs::create_dir_all(&dir).unwrap();
            cmd.arg("-t").arg("-d").arg(&dir).arg("-f").arg(&tmp);
        }
        CoreKind::Xray => {
            cmd.args(["run", "-test", "-c"]).arg(&tmp);
        }
    }
    let out = cmd.output().unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(
        out.status.success(),
        "{} rejected the compiled config: stdout={} stderr={}",
        kind.binary_name(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_relay_chains_dialer_proxy_and_smart_fallback_compile_on_all_cores() {
    let yaml = r#"
proxies:
  - { name: entry, type: socks5, server: 1.1.1.1, port: 1080 }
  - { name: exit, type: socks5, server: 2.2.2.2, port: 1080 }
  - { name: via-entry, type: socks5, server: 3.3.3.3, port: 1080, dialer-proxy: entry }
proxy-groups:
  - { name: Relay, type: relay, proxies: [entry, exit] }
  - { name: Smart, type: smart, proxies: [entry, exit] }
  - { name: Proxy, type: select, proxies: [Relay, Smart, via-entry, DIRECT] }
rules:
  - MATCH,Proxy
"#;
    let parsed = parse_subscription_full(yaml, "test", None).unwrap();
    let chain = parsed.chains[0].clone();
    let entry = parsed.nodes.iter().find(|n| n.name == "entry").unwrap().id;
    let via = parsed
        .nodes
        .iter()
        .find(|n| n.name == "via-entry")
        .unwrap()
        .id;
    let bundle = UnifiedIrBundle {
        nodes: parsed.nodes.clone(),
        proxy_groups: parsed.proxy_groups.clone(),
        chains: parsed.chains.clone(),
        traffic_rules: parsed.traffic_rules.clone(),
        runtime: RuntimeConfig {
            default_outbound: parsed.default_target.clone().unwrap(),
            ..Default::default()
        },
        ..Default::default()
    };
    let chain_exit_tag = chain_hop_tag(chain.id, chain.hops.len() - 1);

    let mh = compile_bundle(&bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    let doc: serde_yaml::Value = serde_yaml::from_str(&mh.config_content).unwrap();
    let proxies = doc["proxies"].as_sequence().unwrap();
    let via_proxy = proxies
        .iter()
        .find(|p| p["name"].as_str() == Some(node_tag(via).as_str()))
        .unwrap();
    assert_eq!(
        via_proxy["dialer-proxy"].as_str(),
        Some(node_tag(entry).as_str())
    );
    let groups = doc["proxy-groups"].as_sequence().unwrap();
    assert!(groups.iter().all(|g| g["type"].as_str() != Some("smart")));
    assert!(groups.iter().any(|g| {
        g["proxies"].as_sequence().is_some_and(|m| {
            m.iter()
                .any(|v| v.as_str() == Some(chain_exit_tag.as_str()))
        })
    }));
    run_core_check(CoreKind::Mihomo, &mh.config_content, "yaml");

    let smart_opts = CompileOptions {
        mihomo_smart_supported: true,
        ..Default::default()
    };
    let mh_smart = compile_bundle(&bundle, CoreKind::Mihomo, &smart_opts).unwrap();
    assert!(mh_smart.config_content.contains("type: smart"));

    let sb = compile_bundle(&bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    let sbv: serde_json::Value = serde_json::from_str(&sb.config_content).unwrap();
    let via_out = sbv["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == node_tag(via).as_str())
        .unwrap();
    assert_eq!(via_out["detour"], node_tag(entry).as_str());
    assert!(sbv["outbounds"].as_array().unwrap().iter().any(|o| {
        o["outbounds"]
            .as_array()
            .is_some_and(|m| m.iter().any(|v| v == chain_exit_tag.as_str()))
    }));
    run_core_check(CoreKind::SingBox, &sb.config_content, "json");

    let xr = compile_bundle(&bundle, CoreKind::Xray, &CompileOptions::default()).unwrap();
    let xrv: serde_json::Value = serde_json::from_str(&xr.config_content).unwrap();
    let via_x = xrv["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == node_tag(via).as_str())
        .unwrap();
    assert_eq!(
        via_x["streamSettings"]["sockopt"]["dialerProxy"],
        node_tag(entry).as_str()
    );
    run_core_check(CoreKind::Xray, &xr.config_content, "json");
}

#[test]
fn test_real_cores_accept_compiled_sample_bundle() {
    // Same topology as `sample_bundle`, with key material the real cores can parse.
    let relay = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@hk-relay.example.com:443?security=reality&sni=www.apple.com&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=12ab&flow=xtls-rprx-vision#HK-Relay",
    )
    .unwrap();
    let exit = parse_share_link("socks5://user:pass@jp-home.example.com:1080#JP-Home").unwrap();
    let chain = ProxyChain::new("HK->JP", vec![relay.id, exit.id]);
    let bundle = UnifiedIrBundle {
        app_rules: vec![AppRule::new(
            "Zed",
            AppMatcher::BundleId("dev.zed.Zed".to_string()),
            OutboundTarget::Chain(chain.id),
        )],
        runtime: RuntimeConfig {
            default_outbound: OutboundTarget::Node(relay.id),
            ..Default::default()
        },
        nodes: vec![relay, exit],
        chains: vec![chain],
        ..Default::default()
    };
    for (kind, ext) in [
        (CoreKind::SingBox, "json"),
        (CoreKind::Mihomo, "yaml"),
        (CoreKind::Xray, "json"),
    ] {
        for dynamic in [false, true] {
            let opts = CompileOptions {
                use_dynamic_inbound_mapping: dynamic || kind == CoreKind::Xray,
                dynamic_port_base: 27000,
                ..Default::default()
            };
            let artifact = compile_bundle(&bundle, kind, &opts).unwrap();
            run_core_check(kind, &artifact.config_content, ext);
        }
    }
}

#[test]
fn test_wave1_group_member_order_and_a1_rule_mode_default_node_across_all_cores() {
    let sub_yaml = r#"
proxies:
  - { name: "HK-Default", type: ss, server: hk.real-node.net, port: 8388, cipher: aes-256-gcm, password: pw }
  - { name: "JP-Picked", type: ss, server: jp.real-node.net, port: 8388, cipher: aes-256-gcm, password: pw }
  - { name: "US-Manual", type: ss, server: us.real-node.net, port: 8388, cipher: aes-256-gcm, password: pw }
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies: ["HK-Default", "JP-Picked", "US-Manual"]
  - name: "📲 电报消息"
    type: select
    proxies: ["🚀 节点选择", "HK-Default"]
  - name: "🍎 苹果服务"
    type: select
    proxies: ["DIRECT", "🚀 节点选择"]
  - name: "🛑 广告拦截"
    type: select
    proxies: ["REJECT", "DIRECT"]
rules:
  - DOMAIN-SUFFIX,t.me,📲 电报消息
  - DOMAIN-SUFFIX,apple.com,🍎 苹果服务
  - DOMAIN-SUFFIX,ads.example.net,🛑 广告拦截
  - MATCH,🚀 节点选择
"#;
    let raw_pipe = coreflow_ir::SubStorePipeline {
        enabled: false,
        ..Default::default()
    };
    let mut parsed =
        coreflow_ir::parse_subscription_full(sub_yaml, "MainSub", Some(&raw_pipe)).unwrap();
    let sub = SubscriptionProfile::new("MainSub", "https://sub.example.net/clash.yaml");
    for n in &mut parsed.nodes {
        n.source_sub_id = Some(sub.id);
    }
    for g in &mut parsed.proxy_groups {
        g.source_sub_id = Some(sub.id);
    }
    for r in &mut parsed.traffic_rules {
        r.source_sub_id = Some(sub.id);
    }

    let jp_id = parsed
        .nodes
        .iter()
        .find(|n| n.name == "JP-Picked")
        .unwrap()
        .id;
    let us_id = parsed
        .nodes
        .iter()
        .find(|n| n.name == "US-Manual")
        .unwrap()
        .id;
    let main_gid = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "🚀 节点选择")
        .unwrap()
        .id;
    let tg_gid = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "📲 电报消息")
        .unwrap()
        .id;
    let apple_gid = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "🍎 苹果服务")
        .unwrap()
        .id;
    let ad_gid = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "🛑 广告拦截")
        .unwrap()
        .id;

    // User custom rule (`source_sub_id: None`) explicitly targeting `🚀 节点选择` must NOT be overridden by A1!
    let mut custom_rule = coreflow_ir::TrafficRule::new(
        coreflow_ir::TrafficRuleKind::DomainSuffix,
        "custom-group.example.net",
        OutboundTarget::Group(main_gid),
    );
    custom_rule.priority = 1;
    parsed.traffic_rules.push(custom_rule);

    // Part A: `default_outbound = Group(main_gid)` preserves full multi-group topology AND exact member order!
    let group_bundle = UnifiedIrBundle {
        nodes: parsed.nodes.clone(),
        proxy_groups: parsed.proxy_groups.clone(),
        traffic_rules: parsed.traffic_rules.clone(),
        subscriptions: vec![sub.clone()],
        runtime: RuntimeConfig {
            routing_mode: RoutingMode::Rule,
            default_outbound: OutboundTarget::Group(main_gid),
            ..Default::default()
        },
        ..Default::default()
    };

    let sb_grp =
        compile_bundle(&group_bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    run_core_check(CoreKind::SingBox, &sb_grp.config_content, "json");
    let sb_grp_v: serde_json::Value = serde_json::from_str(&sb_grp.config_content).unwrap();
    let apple_sb = sb_grp_v["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == group_tag(apple_gid))
        .unwrap();
    assert_eq!(
        apple_sb["outbounds"][0], "direct",
        "[DIRECT, 🚀 节点选择] must keep direct first"
    );
    assert_eq!(apple_sb["default"], "direct");
    assert_eq!(apple_sb["interrupt_exist_connections"], true);
    let sb_rules = sb_grp_v["route"]["rules"].as_array().unwrap();
    assert!(
        sb_rules
            .iter()
            .any(|r| r["domain_suffix"][0] == "ads.example.net" && r["action"] == "reject"),
        "[REJECT, DIRECT] group must be recognized as reject-first in SingBox"
    );
    assert!(
        sb_rules
            .iter()
            .any(|r| r["domain_suffix"][0] == "t.me" && r["outbound"] == group_tag(tg_gid))
    );

    let mh_grp =
        compile_bundle(&group_bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    run_core_check(CoreKind::Mihomo, &mh_grp.config_content, "yaml");
    let mh_grp_v: serde_yaml::Value = serde_yaml::from_str(&mh_grp.config_content).unwrap();
    let mh_groups = mh_grp_v["proxy-groups"].as_sequence().unwrap();
    let apple_mh = mh_groups
        .iter()
        .find(|g| g["name"].as_str() == Some(group_tag(apple_gid).as_str()))
        .unwrap();
    assert_eq!(apple_mh["proxies"][0].as_str(), Some("DIRECT"));
    let ad_mh = mh_groups
        .iter()
        .find(|g| g["name"].as_str() == Some(group_tag(ad_gid).as_str()))
        .unwrap();
    assert_eq!(ad_mh["proxies"][0].as_str(), Some("REJECT"));

    let xr_grp = compile_bundle(&group_bundle, CoreKind::Xray, &CompileOptions::default()).unwrap();
    run_core_check(CoreKind::Xray, &xr_grp.config_content, "json");
    let xr_grp_v: serde_json::Value = serde_json::from_str(&xr_grp.config_content).unwrap();
    let xr_outs = xr_grp_v["outbounds"].as_array().unwrap();
    assert_eq!(
        xr_outs
            .iter()
            .find(|o| o["tag"] == group_tag(apple_gid))
            .unwrap()["protocol"],
        "freedom"
    );
    assert_eq!(
        xr_outs
            .iter()
            .find(|o| o["tag"] == group_tag(ad_gid))
            .unwrap()["protocol"],
        "blackhole"
    );

    // Part B (A1): `default_outbound = Node(jp_id)` in `RoutingMode::Rule` redirects subscription
    // proxy-group rules (`t.me -> 📲 电报消息`) to `cf-default` / `node-<jp_id>`, while keeping
    // `🍎 苹果服务` (`Direct`), `🛑 广告拦截` (`Block`), and user custom rules intact!
    let mut node_bundle = group_bundle.clone();
    node_bundle.runtime.default_outbound = OutboundTarget::Node(jp_id);
    let _ = us_id;

    let sb_node =
        compile_bundle(&node_bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    run_core_check(CoreKind::SingBox, &sb_node.config_content, "json");
    let sb_node_v: serde_json::Value = serde_json::from_str(&sb_node.config_content).unwrap();
    let sb_n_rules = sb_node_v["route"]["rules"].as_array().unwrap();
    assert!(
        sb_n_rules
            .iter()
            .any(|r| r["domain_suffix"][0] == "t.me" && r["outbound"] == SINGBOX_DEFAULT_SELECTOR),
        "A1: subscription proxy-group rule must route to cf-default when default_outbound is Node"
    );
    assert!(
        sb_n_rules
            .iter()
            .any(|r| r["domain_suffix"][0] == "apple.com" && r["outbound"] == group_tag(apple_gid)),
        "A1: Direct-default Apple group rule must stay intact"
    );
    assert!(
        sb_n_rules
            .iter()
            .any(|r| r["domain_suffix"][0] == "ads.example.net" && r["action"] == "reject"),
        "A1: Block-default AdBlock group rule must stay reject"
    );
    assert!(
        sb_n_rules.iter().any(|r| {
            r["domain_suffix"][0] == "custom-group.example.net"
                && r["outbound"] == group_tag(main_gid)
        }),
        "A1: user custom rule (source_sub_id == None) must keep explicit group target"
    );

    let mh_node =
        compile_bundle(&node_bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    run_core_check(CoreKind::Mihomo, &mh_node.config_content, "yaml");
    assert!(
        mh_node
            .config_content
            .contains(&format!("DOMAIN-SUFFIX,t.me,{}", node_tag(jp_id)))
    );
    assert!(
        mh_node
            .config_content
            .contains(&format!("DOMAIN-SUFFIX,apple.com,{}", group_tag(apple_gid)))
    );
    assert!(mh_node.config_content.contains(&format!(
        "DOMAIN-SUFFIX,custom-group.example.net,{}",
        group_tag(main_gid)
    )));

    let xr_node = compile_bundle(&node_bundle, CoreKind::Xray, &CompileOptions::default()).unwrap();
    run_core_check(CoreKind::Xray, &xr_node.config_content, "json");
    let xr_n_v: serde_json::Value = serde_json::from_str(&xr_node.config_content).unwrap();
    let xr_n_rules = xr_n_v["routing"]["rules"].as_array().unwrap();
    assert!(
        xr_n_rules
            .iter()
            .any(|r| { r["domain"][0] == "domain:t.me" && r["outboundTag"] == node_tag(jp_id) })
    );
    assert!(xr_n_rules.iter().any(|r| {
        r["domain"][0] == "domain:apple.com" && r["outboundTag"] == group_tag(apple_gid)
    }));
    assert!(xr_n_rules.iter().any(|r| {
        r["domain"][0] == "domain:custom-group.example.net"
            && r["outboundTag"] == group_tag(main_gid)
    }));
}

#[test]
fn test_wave1_relay_subgroups_dialer_dns_and_runtime_selections_all_cores() {
    let yaml = r#"
proxies:
  - { name: "Entry-1", type: socks5, server: 1.1.1.1, port: 1080 }
  - { name: "Entry-2", type: socks5, server: 2.2.2.2, port: 1080 }
  - { name: "Exit-Domain", type: socks5, server: exit-hop.real-node.net, port: 1080 }
  - { name: "Via-Entry-Domain", type: socks5, server: detoured.real-node.net, port: 1080, dialer-proxy: "Entry-1" }
proxy-groups:
  - name: "EntryGroup"
    type: select
    proxies: ["Entry-1", "Entry-2"]
  - name: "RelayWithGroup"
    type: relay
    proxies: ["EntryGroup", "Exit-Domain"]
  - name: "RelayExitGroup"
    type: relay
    proxies: ["Entry-1", "EntryGroup"]
  - name: "MainSelect"
    type: select
    proxies: ["RelayWithGroup", "RelayExitGroup", "Via-Entry-Domain", "DIRECT"]
rules:
  - MATCH,MainSelect
"#;
    let raw_pipe = coreflow_ir::SubStorePipeline {
        enabled: false,
        ..Default::default()
    };
    let parsed = coreflow_ir::parse_subscription_full(yaml, "RelaySub", Some(&raw_pipe)).unwrap();
    assert_eq!(parsed.chains.len(), 2);

    let via_id = parsed
        .nodes
        .iter()
        .find(|n| n.name == "Via-Entry-Domain")
        .unwrap()
        .id;
    let entry1_id = parsed
        .nodes
        .iter()
        .find(|n| n.name == "Entry-1")
        .unwrap()
        .id;
    let entry_gid = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "EntryGroup")
        .unwrap()
        .id;
    let main_gid = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "MainSelect")
        .unwrap()
        .id;
    let chain0_id = parsed.chains[0].id;

    let mut rt = RuntimeConfig {
        routing_mode: RoutingMode::Rule,
        default_outbound: OutboundTarget::Group(main_gid),
        engine_mode: EngineMode::UtunSplit,
        tun_enabled: true,
        ..Default::default()
    };
    rt.dns.domestic_dns = "https://doh.pub/dns-query".to_string();
    let bundle = UnifiedIrBundle {
        nodes: parsed.nodes,
        proxy_groups: parsed.proxy_groups,
        chains: parsed.chains,
        runtime: rt,
        ..Default::default()
    };

    // 1. SingBox: `dialer-proxy` domain node resolves via remote DNS detoured through `Entry-1` (NO domestic-dns leak!),
    //    and `singbox_runtime_selections` includes EVERY selector even when `selected == None`!
    let sb = compile_bundle(&bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
    run_core_check(CoreKind::SingBox, &sb.config_content, "json");
    let sb_v: serde_json::Value = serde_json::from_str(&sb.config_content).unwrap();
    let via_sb = sb_v["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == node_tag(via_id))
        .unwrap();
    let expected_dns_tag = format!("dns-via-{}", node_tag(entry1_id));
    assert_eq!(via_sb["detour"], node_tag(entry1_id));
    assert_eq!(
        via_sb["domain_resolver"], expected_dns_tag,
        "detoured node domain must resolve via proxy-detoured remote DNS, never domestic-dns"
    );
    assert!(
        sb_v["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["tag"] == expected_dns_tag && s["detour"] == node_tag(entry1_id))
    );
    let sb_sels = singbox_runtime_selections(&sb.config_content);
    assert!(
        sb_sels
            .selections
            .iter()
            .any(|(k, v)| k == &group_tag(entry_gid) && v == &node_tag(entry1_id)),
        "singbox_runtime_selections must reconcile selectors with selected == None"
    );
    assert!(
        sb_sels
            .selections
            .iter()
            .any(|(k, v)| k == &group_tag(main_gid) && v == &chain_hop_tag(chain0_id, 1))
    );

    // 2. Mihomo: `mihomo_runtime_selections`, `store-selected: false`, explicit `tun.device`, and synced `nameserver-policy`
    let mh = compile_bundle(&bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
    run_core_check(CoreKind::Mihomo, &mh.config_content, "yaml");
    assert!(mh.config_content.contains("store-selected: false"));
    #[cfg(target_os = "macos")]
    assert!(mh.config_content.contains("device: utun88"));
    #[cfg(not(target_os = "macos"))]
    assert!(mh.config_content.contains("device: CoreFlowTun"));
    assert!(mh.config_content.contains("https://doh.pub/dns-query"));
    assert!(!mh.config_content.contains("https://223.5.5.5/dns-query"));

    let mh_sels = mihomo_runtime_selections(&bundle, &mh.config_content);
    assert!(
        mh_sels
            .iter()
            .any(|(k, v)| k == "GLOBAL" && v == &group_tag(main_gid))
    );
    assert!(
        mh_sels
            .iter()
            .any(|(k, v)| k == &group_tag(entry_gid) && v == &node_tag(entry1_id))
    );

    // 3. Xray: resolves group hops in `[EntryGroup, Exit-Domain]` and `[Entry-1, EntryGroup]` cleanly
    let xr = compile_bundle(&bundle, CoreKind::Xray, &CompileOptions::default()).unwrap();
    run_core_check(CoreKind::Xray, &xr.config_content, "json");
}

#[test]
fn test_wave1_compat_scoping_disabled_subs_whitelist_dynamic_reuse_and_overrides() {
    let vless = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@v.real-node.net:443?security=reality&sni=www.apple.com&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=12ab#VLESS-OK",
    )
    .unwrap();
    let hy2 =
        parse_share_link("hysteria2://pw@hy2.real-node.net:443?sni=hy2.real-node.net#HY2-Pool")
            .unwrap();
    let hy2_chain = ProxyChain::new("Unused-HY2-Chain", vec![vless.id, hy2.id]);

    // 1. `Direct` mode emits 0 blocking errors even when incompatible nodes/chains exist
    let direct_bundle = UnifiedIrBundle {
        nodes: vec![hy2.clone()],
        runtime: RuntimeConfig {
            routing_mode: RoutingMode::Direct,
            default_outbound: OutboundTarget::Node(hy2.id),
            ..Default::default()
        },
        ..Default::default()
    };
    let direct_diags = check_compatibility(&direct_bundle, CoreKind::Xray);
    assert!(!has_blocking_errors(&direct_diags));
    compile_bundle(&direct_bundle, CoreKind::Xray, &CompileOptions::default()).unwrap();

    // 2. `Global` mode scopes blocking errors to `default_outbound` + transitive targets (ignoring unused chains/rules)
    let mut sub_chain = hy2_chain.clone();
    let enabled_sub = SubscriptionProfile::new("ActiveSub", "https://sub.example.net");
    sub_chain.source_sub_id = Some(enabled_sub.id);
    let global_bundle = UnifiedIrBundle {
        nodes: vec![vless.clone(), hy2.clone()],
        chains: vec![sub_chain],
        subscriptions: vec![enabled_sub],
        traffic_rules: vec![coreflow_ir::TrafficRule::new(
            coreflow_ir::TrafficRuleKind::DomainSuffix,
            "unused.example.com",
            OutboundTarget::Node(hy2.id),
        )],
        runtime: RuntimeConfig {
            routing_mode: RoutingMode::Global,
            default_outbound: OutboundTarget::Node(vless.id),
            ..Default::default()
        },
        ..Default::default()
    };
    let global_diags = check_compatibility(&global_bundle, CoreKind::Xray);
    assert!(
        !has_blocking_errors(&global_diags),
        "Global mode on compatible VLESS node must not be blocked by unused HY2 rule/chain: {global_diags:?}"
    );
    let xr_global =
        compile_bundle(&global_bundle, CoreKind::Xray, &CompileOptions::default()).unwrap();
    run_core_check(CoreKind::Xray, &xr_global.config_content, "json");

    // 3. Reachable node with incompatible/missing `dial_opts.dialer` or Xray WireGuard dialer blocks with `Error`
    let mut vless_bad_dialer = vless.clone();
    vless_bad_dialer.dial_opts.dialer = Some(OutboundTarget::Node(hy2.id));
    let bad_dialer_bundle = UnifiedIrBundle {
        nodes: vec![vless_bad_dialer.clone(), hy2.clone()],
        runtime: RuntimeConfig {
            routing_mode: RoutingMode::Global,
            default_outbound: OutboundTarget::Node(vless_bad_dialer.id),
            ..Default::default()
        },
        ..Default::default()
    };
    let bad_dial_diags = check_compatibility(&bad_dialer_bundle, CoreKind::Xray);
    assert!(has_blocking_errors(&bad_dial_diags));
    assert!(
        bad_dial_diags
            .iter()
            .any(|d| d.code == "DIALER_TARGET_INCOMPATIBLE"
                && d.severity == DiagnosticSeverity::Error)
    );

    // Dangling `default_outbound` emits blocking `Error`, while dangling per-rule `Node` / `Chain` / `Group` IDs emit `Warning`!
    let dangling_bundle = UnifiedIrBundle {
        nodes: vec![vless.clone()],
        app_rules: vec![AppRule::new(
            "DanglingChainApp",
            AppMatcher::ProcessName("curl".to_string()),
            OutboundTarget::Chain(uuid::Uuid::now_v7()),
        )],
        traffic_rules: vec![coreflow_ir::TrafficRule::new(
            coreflow_ir::TrafficRuleKind::DomainSuffix,
            "dangling-rule.example.com",
            OutboundTarget::Node(uuid::Uuid::now_v7()),
        )],
        runtime: RuntimeConfig {
            routing_mode: RoutingMode::Rule,
            default_outbound: OutboundTarget::Node(uuid::Uuid::now_v7()),
            ..Default::default()
        },
        ..Default::default()
    };
    let dangling_diags = check_compatibility(&dangling_bundle, CoreKind::SingBox);
    assert!(has_blocking_errors(&dangling_diags));
    assert!(
        dangling_diags.iter().any(|d| {
            d.code == "MISSING_TARGET_NODE" && d.severity == DiagnosticSeverity::Error
        })
    );
    assert!(
        dangling_diags.iter().any(|d| {
            d.code == "MISSING_TARGET_NODE" && d.severity == DiagnosticSeverity::Warning
        })
    );
    assert!(
        dangling_diags.iter().any(|d| {
            d.code == "MISSING_PROXY_CHAIN" && d.severity == DiagnosticSeverity::Warning
        })
    );
    assert!(
        compile_bundle(
            &dangling_bundle,
            CoreKind::SingBox,
            &CompileOptions::default()
        )
        .is_err(),
        "missing default_outbound must block compilation instead of silently falling back to Direct"
    );

    // 4. Disabled subscription (`enabled: false`):
    //    - excluded from `compat.rs` & compilers when active `default_outbound` is valid
    //    - emits blocking `Error` (`MISSING_*`) when `default_outbound` still points to the disabled subscription!
    let mut disabled_sub = SubscriptionProfile::new("DisabledSub", "https://disabled.example.net");
    disabled_sub.enabled = false;
    let mut disabled_hy2 = hy2.clone();
    disabled_hy2.source_sub_id = Some(disabled_sub.id);
    let mut disabled_vless = vless.clone();
    disabled_vless.id = uuid::Uuid::now_v7();
    disabled_vless.name = "Disabled-VLESS".to_string();
    disabled_vless.source_sub_id = Some(disabled_sub.id);
    let mut disabled_grp = ProxyGroup::new(
        "Disabled-Group",
        ProxyGroupKind::Select,
        vec![disabled_vless.id],
    );
    disabled_grp.source_sub_id = Some(disabled_sub.id);

    let disabled_bundle = UnifiedIrBundle {
        nodes: vec![vless.clone(), disabled_hy2.clone(), disabled_vless.clone()],
        proxy_groups: vec![disabled_grp.clone()],
        subscriptions: vec![disabled_sub],
        runtime: RuntimeConfig {
            routing_mode: RoutingMode::Rule,
            default_outbound: OutboundTarget::Node(vless.id),
            ..Default::default()
        },
        ..Default::default()
    };
    let dis_art = compile_bundle(
        &disabled_bundle,
        CoreKind::SingBox,
        &CompileOptions::default(),
    )
    .unwrap();
    assert!(!dis_art.config_content.contains(&node_tag(disabled_hy2.id)));

    for disabled_default in [
        OutboundTarget::Node(disabled_vless.id),
        OutboundTarget::Group(disabled_grp.id),
    ] {
        for mode in [RoutingMode::Global, RoutingMode::Rule] {
            let mut blocked = disabled_bundle.clone();
            blocked.runtime.routing_mode = mode;
            blocked.runtime.default_outbound = disabled_default.clone();
            let diags = check_compatibility(&blocked, CoreKind::SingBox);
            assert!(
                has_blocking_errors(&diags),
                "default_outbound referencing disabled subscription must block in {mode:?}: {diags:?}"
            );
            assert!(
                compile_bundle(&blocked, CoreKind::SingBox, &CompileOptions::default()).is_err()
            );
        }
    }

    // 5. `app_whitelist_only: true` + `use_dynamic == true` routes `DefaultOutbound` to the real proxy
    //    outbound (NOT falling through to `direct`), + `reuse_dynamic_inbounds` + `local_dns_listen_port`!
    let occupied_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let reused_port = occupied_listener.local_addr().unwrap().port();
    let wl_bundle = UnifiedIrBundle {
        nodes: vec![vless.clone()],
        app_rules: vec![AppRule::new(
            "Telegram",
            AppMatcher::ProcessName("Telegram".to_string()),
            OutboundTarget::DefaultOutbound,
        )],
        runtime: RuntimeConfig {
            routing_mode: RoutingMode::Rule,
            app_whitelist_only: true,
            default_outbound: OutboundTarget::Node(vless.id),
            ..Default::default()
        },
        ..Default::default()
    };
    let reuse_spec = DynamicInboundSpec {
        target: OutboundTarget::DefaultOutbound,
        inbound_tag: format!("cf-in-00-{reused_port}"),
        listen_addr: "127.0.0.1".to_string(),
        listen_port: reused_port,
        socks_user: "cf0".to_string(),
        socks_pass: "0123456789abcdef".to_string(),
        target_outbound_tag: "stale-tag".to_string(),
    };
    let dyn_opts = CompileOptions {
        use_dynamic_inbound_mapping: true,
        reuse_dynamic_inbounds: vec![reuse_spec.clone()],
        local_dns_listen_port: Some(23954),
        ..Default::default()
    };

    for (core, ext) in [
        (CoreKind::SingBox, "json"),
        (CoreKind::Mihomo, "yaml"),
        (CoreKind::Xray, "json"),
    ] {
        let art = compile_bundle(&wl_bundle, core, &dyn_opts).unwrap();
        assert_eq!(art.dynamic_inbounds.len(), 1);
        assert_eq!(art.dynamic_inbounds[0].listen_port, reused_port);
        assert_eq!(art.dynamic_inbounds[0].socks_pass, "0123456789abcdef");
        assert_eq!(
            art.dynamic_inbounds[0].target_outbound_tag,
            node_tag(vless.id)
        );
        match core {
            CoreKind::SingBox => {
                let v: serde_json::Value = serde_json::from_str(&art.config_content).unwrap();
                assert!(
                    v["inbounds"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|i| { i["tag"] == "dns-local-in" && i["listen_port"] == 23954 })
                );
                assert!(v["route"]["rules"].as_array().unwrap().iter().any(|r| {
                    r["inbound"][0] == reuse_spec.inbound_tag && r["outbound"] == node_tag(vless.id)
                }));
            }
            CoreKind::Mihomo => {
                assert!(art.config_content.contains("listen: 127.0.0.1:23954"));
                assert!(art.config_content.contains(&format!(
                    "IN-NAME,{},{}",
                    reuse_spec.inbound_tag,
                    node_tag(vless.id)
                )));
            }
            CoreKind::Xray => {
                let v: serde_json::Value = serde_json::from_str(&art.config_content).unwrap();
                assert!(v["routing"]["rules"].as_array().unwrap().iter().any(|r| {
                    r["inboundTag"][0] == reuse_spec.inbound_tag
                        && r["outboundTag"] == node_tag(vless.id)
                }));
            }
        }
        run_core_check(core, &art.config_content, ext);
    }
    drop(occupied_listener);

    // Also verify `default_outbound == OutboundTarget::Block` with dynamic inbounds!
    let mut block_bundle = wl_bundle.clone();
    block_bundle.runtime.default_outbound = OutboundTarget::Block;
    let block_sb = compile_bundle(
        &block_bundle,
        CoreKind::SingBox,
        &CompileOptions {
            use_dynamic_inbound_mapping: true,
            dynamic_port_base: 28100,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(block_sb.dynamic_inbounds.len(), 1);
    assert_eq!(block_sb.dynamic_inbounds[0].target_outbound_tag, "block");
    run_core_check(CoreKind::SingBox, &block_sb.config_content, "json");

    // 6. `DOMAIN-REGEX` with `{m,n}` commas + cross-core `json_patch` guarding
    let grp = ProxyGroup::new("RegexGroup", ProxyGroupKind::Select, vec![vless.id]);
    let mut regex_rt = RuntimeConfig {
        routing_mode: RoutingMode::Global,
        default_outbound: OutboundTarget::Group(grp.id),
        ..Default::default()
    };
    regex_rt.config_override.enabled = true;
    regex_rt.config_override.yaml_append = "keep-alive-interval: 45\n".to_string();
    regex_rt.config_override.json_patch = r#"{
        "experimental": { "cache_file": { "enabled": true, "store_fakeip": true } },
        "observatory": { "subjectSelector": ["node-"], "probeInterval": "30s" }
    }"#
    .to_string();
    let mut regex_rule_bundle = UnifiedIrBundle {
        nodes: vec![vless.clone()],
        proxy_groups: vec![grp.clone()],
        traffic_rules: vec![coreflow_ir::TrafficRule::new(
            coreflow_ir::TrafficRuleKind::DomainRegex,
            r"^cdn[0-9]{1,3}\.example\.com$",
            OutboundTarget::Group(grp.id),
        )],
        runtime: regex_rt,
        ..Default::default()
    };
    let mh_global = compile_bundle(
        &regex_rule_bundle,
        CoreKind::Mihomo,
        &CompileOptions::default(),
    )
    .unwrap();
    assert!(
        !mh_global.config_content.contains("nameserver-policy:"),
        "Global mode must not emit CN nameserver-policy"
    );

    regex_rule_bundle.runtime.routing_mode = RoutingMode::Rule;
    regex_rule_bundle.runtime.geo_routing.bypass_cn = false;
    let mh_regex = compile_bundle(
        &regex_rule_bundle,
        CoreKind::Mihomo,
        &CompileOptions::default(),
    )
    .unwrap();
    run_core_check(CoreKind::Mihomo, &mh_regex.config_content, "yaml");
    assert!(
        mh_regex.config_content.contains(&format!(
            r"DOMAIN-REGEX,^cdn[0-9]{{1,3}}\.example\.com$,{}",
            group_tag(grp.id)
        )),
        "DOMAIN-REGEX with {{1,3}} comma must remap back to internal group-<uuid> tag: {}",
        mh_regex.config_content
    );
    assert!(
        !mh_regex.config_content.contains("geosite:cn"),
        "bypass_cn=false must omit CN nameserver-policy"
    );

    let sb_patched = compile_bundle(
        &regex_rule_bundle,
        CoreKind::SingBox,
        &CompileOptions::default(),
    )
    .unwrap();
    assert!(!sb_patched.config_content.contains("observatory"));
    run_core_check(CoreKind::SingBox, &sb_patched.config_content, "json");

    let xr_patched = compile_bundle(
        &regex_rule_bundle,
        CoreKind::Xray,
        &CompileOptions::default(),
    )
    .unwrap();
    assert!(!xr_patched.config_content.contains("experimental"));
    assert!(xr_patched.config_content.contains("observatory"));
    run_core_check(CoreKind::Xray, &xr_patched.config_content, "json");

    // 7. Multi-subscription `traffic_rules` scoping: when `Sub 1` (lower priority numbers 10..20)
    //    and `Sub 2` (higher priority numbers 2010..2020) are BOTH enabled and the user selects
    //    `Sub 2`'s policy group (or node), `Sub 1`'s foreign `traffic_rules` are skipped across
    //    `compat.rs` and all 3 compilers while user custom rules (`source_sub_id == None`) and
    //    `Sub 2`'s rules stay intact!
    let sub1 = SubscriptionProfile::new("Sub1", "https://sub1.example.net/clash.yaml");
    let sub2 = SubscriptionProfile::new("Sub2", "https://sub2.example.net/clash.yaml");

    let mut sub1_hy2 = hy2.clone();
    sub1_hy2.id = uuid::Uuid::now_v7();
    sub1_hy2.source_sub_id = Some(sub1.id);
    let mut sub1_grp = ProxyGroup::new("Sub1-Proxy", ProxyGroupKind::Select, vec![sub1_hy2.id]);
    sub1_grp.source_sub_id = Some(sub1.id);
    let mut sub1_rule = coreflow_ir::TrafficRule::new(
        coreflow_ir::TrafficRuleKind::DomainSuffix,
        "google.com",
        OutboundTarget::Group(sub1_grp.id),
    );
    sub1_rule.priority = 10;
    sub1_rule.source_sub_id = Some(sub1.id);

    let mut sub2_vless = vless.clone();
    sub2_vless.id = uuid::Uuid::now_v7();
    sub2_vless.name = "Sub2-VLESS".to_string();
    sub2_vless.source_sub_id = Some(sub2.id);
    let mut sub2_grp = ProxyGroup::new("Sub2-Proxy", ProxyGroupKind::Select, vec![sub2_vless.id]);
    sub2_grp.source_sub_id = Some(sub2.id);
    let mut sub2_rule = coreflow_ir::TrafficRule::new(
        coreflow_ir::TrafficRuleKind::DomainSuffix,
        "google.com",
        OutboundTarget::Group(sub2_grp.id),
    );
    sub2_rule.priority = 2010;
    sub2_rule.source_sub_id = Some(sub2.id);

    let mut user_custom_rule = coreflow_ir::TrafficRule::new(
        coreflow_ir::TrafficRuleKind::DomainSuffix,
        "corp.internal",
        OutboundTarget::Direct,
    );
    user_custom_rule.priority = 5;

    let multi_sub_bundle = UnifiedIrBundle {
        nodes: vec![sub1_hy2.clone(), sub2_vless.clone()],
        proxy_groups: vec![sub1_grp.clone(), sub2_grp.clone()],
        traffic_rules: vec![sub1_rule, sub2_rule, user_custom_rule],
        subscriptions: vec![sub1, sub2],
        runtime: RuntimeConfig {
            routing_mode: RoutingMode::Rule,
            default_outbound: OutboundTarget::Group(sub2_grp.id),
            ..Default::default()
        },
        ..Default::default()
    };

    // Even on Xray (where Sub1's HY2 group has 0 compatible nodes!), selecting Sub2's VLESS group
    // skips Sub1's foreign rules in `compat.rs` AND routes `google.com` exclusively to `sub2_grp`!
    let multi_xr_diags = check_compatibility(&multi_sub_bundle, CoreKind::Xray);
    assert!(
        !has_blocking_errors(&multi_xr_diags),
        "Sub1's foreign HY2 rules must not block Xray when Sub2's group is selected: {multi_xr_diags:?}"
    );

    let sb_multi = compile_bundle(
        &multi_sub_bundle,
        CoreKind::SingBox,
        &CompileOptions::default(),
    )
    .unwrap();
    run_core_check(CoreKind::SingBox, &sb_multi.config_content, "json");
    let sb_mv: serde_json::Value = serde_json::from_str(&sb_multi.config_content).unwrap();
    let sb_mrules: Vec<_> = sb_mv["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["domain_suffix"][0] == "google.com")
        .collect();
    assert_eq!(
        sb_mrules.len(),
        1,
        "only Sub2's google.com rule may be emitted"
    );
    assert_eq!(sb_mrules[0]["outbound"], group_tag(sub2_grp.id));
    assert!(
        sb_mv["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["domain_suffix"][0] == "corp.internal" && r["outbound"] == "direct")
    );

    let mh_multi = compile_bundle(
        &multi_sub_bundle,
        CoreKind::Mihomo,
        &CompileOptions::default(),
    )
    .unwrap();
    run_core_check(CoreKind::Mihomo, &mh_multi.config_content, "yaml");
    assert!(!mh_multi.config_content.contains(&format!(
        "DOMAIN-SUFFIX,google.com,{}",
        group_tag(sub1_grp.id)
    )));
    assert!(mh_multi.config_content.contains(&format!(
        "DOMAIN-SUFFIX,google.com,{}",
        group_tag(sub2_grp.id)
    )));
    assert!(
        mh_multi
            .config_content
            .contains("DOMAIN-SUFFIX,corp.internal,DIRECT")
    );

    let xr_multi = compile_bundle(
        &multi_sub_bundle,
        CoreKind::Xray,
        &CompileOptions::default(),
    )
    .unwrap();
    run_core_check(CoreKind::Xray, &xr_multi.config_content, "json");
    let xr_mv: serde_json::Value = serde_json::from_str(&xr_multi.config_content).unwrap();
    let xr_mrules: Vec<_> = xr_mv["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["domain"][0] == "domain:google.com")
        .collect();
    assert_eq!(xr_mrules.len(), 1);
    assert_eq!(xr_mrules[0]["outboundTag"], group_tag(sub2_grp.id));
}

#[test]
fn test_disable_ipv6_and_ikuuu_catchall_wechat_sniffer_and_tcp_only_udp_false_across_all_cores() {
    // 1. Parse realistic `ikuuu`-style Clash YAML with `udp: false` TCP-only nodes,
    //    `GEOIP,CN,DIRECT` + `DOMAIN-KEYWORD,.,Proxy` catch-all wildcard, and specific rules.
    let ikuuu_yaml = r#"
proxies:
  - { name: "JP-TCP-Only", type: ss, server: jp.ikuuu.example, port: 8388, cipher: aes-256-gcm, password: pw, udp: false, udp-over-tcp: true }
  - { name: "SG-Dual", type: vless, server: sg.ikuuu.example, port: 443, uuid: "11111111-2222-3333-4444-555555555555", tls: true, servername: sg.ikuuu.example, udp: true }
  - { name: "HK-AnyTLS-NoUDP", type: anytls, server: hk.ikuuu.example, port: 443, password: pw, sni: hk.ikuuu.example, udp: false }
  - { name: "US-HY2-NoUDP", type: hysteria2, server: us.ikuuu.example, port: 443, password: pw, sni: us.ikuuu.example, udp: false }
  - { name: "DE-HTTP-NoUDP", type: http, server: de.ikuuu.example, port: 8080, udp: false }
proxy-groups:
  - { name: "Proxy", type: select, proxies: ["JP-TCP-Only", "SG-Dual", "HK-AnyTLS-NoUDP", "US-HY2-NoUDP", "DE-HTTP-NoUDP", "DIRECT"] }
rules:
  - DOMAIN-SUFFIX,google.com,Proxy
  - GEOIP,CN,DIRECT
  - DOMAIN-KEYWORD,.,Proxy
  - MATCH,Proxy
"#;
    let parsed = parse_subscription_full(ikuuu_yaml, "Ikuuu", None).unwrap();
    let jp_id = parsed
        .nodes
        .iter()
        .find(|n| n.name == "JP-TCP-Only")
        .unwrap()
        .id;
    let sg_id = parsed
        .nodes
        .iter()
        .find(|n| n.name == "SG-Dual")
        .unwrap()
        .id;
    let anytls_id = parsed
        .nodes
        .iter()
        .find(|n| n.name == "HK-AnyTLS-NoUDP")
        .unwrap()
        .id;
    let hy2_id = parsed
        .nodes
        .iter()
        .find(|n| n.name == "US-HY2-NoUDP")
        .unwrap()
        .id;
    let proxy_gid = parsed.proxy_groups[0].id;

    // Simulate a pre-existing saved RuntimeConfig with minimal legacy `fake_ip_filter` & `skip_domains`
    let mut rt = RuntimeConfig {
        routing_mode: RoutingMode::Rule,
        engine_mode: EngineMode::UtunSplit,
        tun_enabled: true,
        default_outbound: OutboundTarget::Group(proxy_gid),
        ..Default::default()
    };
    rt.geo_routing.bypass_cn = true;
    rt.geo_routing.block_ads = true;
    rt.dns.fake_ip_filter = vec!["*.lan".to_string()];
    rt.sniffer.skip_domains = vec!["Mijia Cloud".to_string()];

    let bundle = UnifiedIrBundle {
        nodes: parsed.nodes.clone(),
        proxy_groups: parsed.proxy_groups.clone(),
        traffic_rules: parsed.traffic_rules.clone(),
        runtime: rt,
        ..Default::default()
    };

    let v4_opts = CompileOptions {
        control_api_secret: "cf-v4-test".to_string(),
        outbound_interface: Some("en0".to_string()),
        disable_ipv6: true,
        ..Default::default()
    };

    // ---- A. SingBox (`disable_ipv6: true`, WeChat DNS/route protection, FakeIP resolve, sniff skip, `network: "tcp"`) ----
    let sb = compile_bundle(&bundle, CoreKind::SingBox, &v4_opts).unwrap();
    run_core_check(CoreKind::SingBox, &sb.config_content, "json");
    let sb_v: serde_json::Value = serde_json::from_str(&sb.config_content).unwrap();

    // TUN must install IPv4-only address & exclude CIDRs (zero IPv6 routes on utun88)
    let tun_in = sb_v["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["type"] == "tun")
        .unwrap();
    assert_eq!(tun_in["address"], serde_json::json!(["172.19.0.1/30"]));
    let excludes = tun_in["route_exclude_address"].as_array().unwrap();
    assert!(
        excludes.iter().all(|c| !c.as_str().unwrap().contains(':')),
        "disable_ipv6 must omit all IPv6 route_exclude_address CIDRs"
    );

    // DNS: strategy=ipv4_only, reverse_mapping=true, fakeip omits inet6_range, top rule suppresses AAAA & HTTPS(SVCB)
    assert_eq!(sb_v["dns"]["strategy"], "ipv4_only");
    assert_eq!(sb_v["dns"]["reverse_mapping"], true);
    assert_eq!(
        sb_v["route"]["default_domain_resolver"],
        serde_json::json!({ "server": "domestic-dns", "strategy": "ipv4_only" })
    );
    let fip_srv = sb_v["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == "fakeip")
        .unwrap();
    assert!(fip_srv.get("inet6_range").is_none());

    let dns_rules = sb_v["dns"]["rules"].as_array().unwrap();
    assert_eq!(
        dns_rules[0],
        serde_json::json!({
            "query_type": ["AAAA", "HTTPS"],
            "action": "predefined",
            "rcode": "NOERROR"
        })
    );
    let dom_dns_idx = dns_rules
        .iter()
        .position(|r| {
            r["server"] == "domestic-dns"
                && r["domain_suffix"].as_array().is_some_and(|a| {
                    a.iter().any(|x| x == "weixin.qq.com")
                        && a.iter().any(|x| x == "wechat.com")
                        && a.iter().any(|x| x == "qq.com")
                        && a.iter().any(|x| x == "push.apple.com")
                })
        })
        .expect(
            "essential WeChat/QQ/APNs suffixes must route to domestic-dns even on legacy DnsConfig",
        );
    for (idx, r) in dns_rules.iter().enumerate() {
        if r["server"] == "fakeip" {
            assert_eq!(r["query_type"], serde_json::json!(["A"]));
            assert!(
                dom_dns_idx < idx,
                "essential WeChat/QQ/APNs domestic-dns rule must precede fakeip"
            );
        }
    }

    // Sniffer: logical inverted rule skipping port 5223 & WeChat / APNs domains (no unsupported `override_destination`)
    let route_rules = sb_v["route"]["rules"].as_array().unwrap();
    let sniff_rule = route_rules
        .iter()
        .find(|r| r["action"] == "sniff")
        .expect("sniff rule");
    assert_eq!(sniff_rule["type"], "logical");
    assert_eq!(sniff_rule["mode"], "or");
    assert_eq!(sniff_rule["invert"], true);
    assert!(sniff_rule.get("override_destination").is_none());
    let sniff_subs = sniff_rule["rules"].as_array().unwrap();
    assert!(
        sniff_subs
            .iter()
            .any(|s| s["port"] == serde_json::json!([5223]))
    );
    assert!(sniff_subs.iter().any(|s| {
        s["domain_suffix"].as_array().is_some_and(|a| {
            a.iter().any(|x| x == "wechat.com")
                && a.iter().any(|x| x == "weixin.qq.com")
                && a.iter().any(|x| x == "push.apple.com")
        })
    }));

    // Ordering: google.com -> Proxy BEFORE geosite-cn/geoip-cn, and geosite-cn/geoip-cn/block_ads/resolve BEFORE `DOMAIN-KEYWORD,.`!
    let google_idx = route_rules
        .iter()
        .position(|r| r["domain_suffix"][0] == "google.com")
        .unwrap();
    let ads_idx = route_rules
        .iter()
        .position(|r| r["rule_set"][0] == "geosite-category-ads-all" && r["action"] == "reject")
        .unwrap();
    let geosite_cn_idx = route_rules
        .iter()
        .position(|r| r["rule_set"][0] == "geosite-cn" && r["outbound"] == "direct")
        .unwrap();
    let resolve_idx = route_rules
        .iter()
        .position(|r| {
            r["action"] == "resolve"
                && r["ip_cidr"] == serde_json::json!(["198.18.0.0/15"])
                && r["strategy"] == "ipv4_only"
        })
        .expect("Fake-IP resolve rule must be emitted with IPv4-only CIDR & strategy");
    let catchall_idx = route_rules
        .iter()
        .position(|r| r["domain_keyword"][0] == ".")
        .unwrap();
    assert!(google_idx < geosite_cn_idx);
    assert!(ads_idx < catchall_idx);
    assert!(geosite_cn_idx < catchall_idx);
    assert!(resolve_idx < catchall_idx);

    // Outbounds: `udp: false` emits `"network": "tcp"` on SS & HY2, omits `"network"` on AnyTLS & HTTP, and omits on `udp: true` VLESS
    let sb_outs = sb_v["outbounds"].as_array().unwrap();
    let jp_out = sb_outs
        .iter()
        .find(|o| o["tag"] == node_tag(jp_id))
        .unwrap();
    assert_eq!(jp_out["network"], "tcp");
    assert!(
        jp_out.get("udp_over_tcp").is_none(),
        "udp_over_tcp must not be set when udp is disabled"
    );
    let hy2_out = sb_outs
        .iter()
        .find(|o| o["tag"] == node_tag(hy2_id))
        .unwrap();
    assert_eq!(hy2_out["network"], "tcp");
    let anytls_out = sb_outs
        .iter()
        .find(|o| o["tag"] == node_tag(anytls_id))
        .unwrap();
    assert!(anytls_out.get("network").is_none());
    let sg_out = sb_outs
        .iter()
        .find(|o| o["tag"] == node_tag(sg_id))
        .unwrap();
    assert!(sg_out.get("network").is_none());

    // Zero-restart hot-switch still works between Rule and Global when `disable_ipv6: true`,
    // while toggling `disable_ipv6` forces a full restart (`None`).
    let mut global_bundle = bundle.clone();
    global_bundle.runtime.routing_mode = RoutingMode::Global;
    let sb_global = compile_bundle(&global_bundle, CoreKind::SingBox, &v4_opts).unwrap();
    let plan = singbox_hot_switch_plan_for_bundle(
        &sb.config_content,
        &sb_global.config_content,
        &global_bundle,
        &v4_opts,
    )
    .expect("Rule -> Global must still hot-switch with disable_ipv6=true");
    assert_eq!(plan.mode.as_deref(), Some("Global"));

    let mut dual_opts = v4_opts.clone();
    dual_opts.disable_ipv6 = false;
    let sb_dual = compile_bundle(&bundle, CoreKind::SingBox, &dual_opts).unwrap();
    run_core_check(CoreKind::SingBox, &sb_dual.config_content, "json");
    assert!(
        singbox_hot_switch_plan_for_bundle(
            &sb.config_content,
            &sb_dual.config_content,
            &bundle,
            &dual_opts,
        )
        .is_none(),
        "changing disable_ipv6 must force core restart so TUN IPv6 routes update"
    );

    // ---- B. Mihomo (`ipv6: false`, `dns.ipv6: false`, WeChat DNS/skip-domain, `udp: false`, catch-all ordering) ----
    let mh = compile_bundle(&bundle, CoreKind::Mihomo, &v4_opts).unwrap();
    run_core_check(CoreKind::Mihomo, &mh.config_content, "yaml");
    let mh_v: serde_yaml::Value = serde_yaml::from_str(&mh.config_content).unwrap();
    assert_eq!(mh_v["ipv6"].as_bool(), Some(false));
    assert_eq!(mh_v["dns"]["ipv6"].as_bool(), Some(false));
    assert!(mh_v["dns"].get("fake-ip-range6").is_none());

    let mh_fip_filter = mh_v["dns"]["fake-ip-filter"].as_sequence().unwrap();
    assert!(
        mh_fip_filter
            .iter()
            .any(|v| v.as_str() == Some("+.weixin.qq.com"))
    );
    assert!(
        mh_fip_filter
            .iter()
            .any(|v| v.as_str() == Some("+.push.apple.com"))
    );

    let mh_skip = mh_v["sniffer"]["skip-domain"].as_sequence().unwrap();
    assert!(
        mh_skip
            .iter()
            .any(|v| v.as_str() == Some("+.weixin.qq.com"))
    );
    assert!(mh_skip.iter().any(|v| v.as_str() == Some("+.wechat.com")));
    assert!(
        mh_skip
            .iter()
            .any(|v| v.as_str() == Some("+.push.apple.com"))
    );

    let mh_proxies = mh_v["proxies"].as_sequence().unwrap();
    let mh_jp = mh_proxies
        .iter()
        .find(|p| p["name"].as_str() == Some(node_tag(jp_id).as_str()))
        .unwrap();
    assert_eq!(mh_jp["udp"].as_bool(), Some(false));
    let mh_sg = mh_proxies
        .iter()
        .find(|p| p["name"].as_str() == Some(node_tag(sg_id).as_str()))
        .unwrap();
    assert_eq!(mh_sg["udp"].as_bool(), Some(true));

    let mh_rules: Vec<&str> = mh_v["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|r| r.as_str())
        .collect();
    let mh_google_pos = mh_rules
        .iter()
        .position(|r| r.starts_with("DOMAIN-SUFFIX,google.com,"))
        .unwrap();
    let mh_geosite_cn_pos = mh_rules
        .iter()
        .position(|r| r.eq_ignore_ascii_case("GEOSITE,cn,DIRECT"))
        .unwrap();
    let mh_catchall_pos = mh_rules
        .iter()
        .position(|r| r.starts_with("DOMAIN-KEYWORD,.,"))
        .unwrap();
    assert!(mh_google_pos < mh_geosite_cn_pos);
    assert!(
        mh_geosite_cn_pos < mh_catchall_pos,
        "GEOSITE,cn,DIRECT must be placed BEFORE catch-all DOMAIN-KEYWORD,."
    );

    // ---- C. Xray (`dns.queryStrategy = "UseIPv4"`, WeChat DNS/route, catch-all ordering, TCP-only UDP block) ----
    let mut xr_bundle = bundle.clone();
    xr_bundle.nodes.retain(|n| {
        !matches!(
            n.protocol,
            ProtocolConfig::AnyTls(_) | ProtocolConfig::Hysteria2(_)
        )
    });
    for g in &mut xr_bundle.proxy_groups {
        g.members.retain(|id| *id != anytls_id && *id != hy2_id);
        g.ordered_entries.retain(
            |e| !matches!(e, OutboundTarget::Node(id) if *id == anytls_id || *id == hy2_id),
        );
    }
    let xr = compile_bundle(&xr_bundle, CoreKind::Xray, &v4_opts).unwrap();
    run_core_check(CoreKind::Xray, &xr.config_content, "json");
    let xr_v: serde_json::Value = serde_json::from_str(&xr.config_content).unwrap();
    assert_eq!(xr_v["dns"]["queryStrategy"], "UseIPv4");

    let xr_rules = xr_v["routing"]["rules"].as_array().unwrap();
    let xr_geosite_cn_pos = xr_rules
        .iter()
        .position(|r| r["domain"][0] == "geosite:cn" && r["outboundTag"] == "direct")
        .unwrap();
    let xr_catchall_pos = xr_rules.iter().position(|r| r["domain"][0] == ".").unwrap();
    assert!(
        xr_geosite_cn_pos < xr_catchall_pos,
        "Xray geosite:cn -> direct must precede catch-all DOMAIN-KEYWORD,."
    );
    // Group resolves to JP-TCP-Only (`udp: false`), so UDP to that target must be rejected (`block`)
    assert!(
        xr_rules
            .iter()
            .any(|r| { r["network"] == "udp" && r["outboundTag"] == "block" })
    );

    // ---- D. Verify all other catch-all wildcard patterns (`DomainSuffix(".")`, `DomainWildcard("*")`, `DomainRegex(".*" / "^.+$")`)
    //         and `override_destination = false` across Mihomo & Xray ----
    for (kind, payload) in [
        (TrafficRuleKind::DomainSuffix, "."),
        (TrafficRuleKind::DomainWildcard, "*"),
        (TrafficRuleKind::DomainRegex, ".*"),
        (TrafficRuleKind::DomainRegex, "^.+$"),
    ] {
        let mut wc_bundle = xr_bundle.clone();
        wc_bundle.runtime.sniffer.override_destination = false;
        wc_bundle.traffic_rules = vec![TrafficRule::new(
            kind,
            payload,
            OutboundTarget::Group(proxy_gid),
        )];
        let sb_wc = compile_bundle(&wc_bundle, CoreKind::SingBox, &v4_opts).unwrap();
        run_core_check(CoreKind::SingBox, &sb_wc.config_content, "json");
        let sb_wc_v: serde_json::Value = serde_json::from_str(&sb_wc.config_content).unwrap();
        let rr = sb_wc_v["route"]["rules"].as_array().unwrap();
        let cn_pos = rr
            .iter()
            .position(|r| r["rule_set"][0] == "geosite-cn" && r["outbound"] == "direct")
            .unwrap();
        let wc_pos = rr
            .iter()
            .position(|r| r["outbound"] == group_tag(proxy_gid))
            .unwrap();
        assert!(
            cn_pos < wc_pos,
            "geosite-cn must precede catch-all {kind:?}({payload})"
        );

        let mh_wc = compile_bundle(&wc_bundle, CoreKind::Mihomo, &v4_opts).unwrap();
        run_core_check(CoreKind::Mihomo, &mh_wc.config_content, "yaml");
        let mh_wc_v: serde_yaml::Value = serde_yaml::from_str(&mh_wc.config_content).unwrap();
        assert_eq!(
            mh_wc_v["sniffer"]["override-destination"].as_bool(),
            Some(false)
        );

        let xr_wc = compile_bundle(&wc_bundle, CoreKind::Xray, &v4_opts).unwrap();
        run_core_check(CoreKind::Xray, &xr_wc.config_content, "json");
        let xr_wc_v: serde_json::Value = serde_json::from_str(&xr_wc.config_content).unwrap();
        assert_eq!(xr_wc_v["inbounds"][0]["sniffing"]["routeOnly"], true);
    }
}
