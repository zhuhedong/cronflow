use std::collections::HashMap;

use coreflow_ir::*;
use rusqlite::Connection;
use tempfile::tempdir;

#[test]
fn test_all_seven_protocols_share_link_roundtrip() {
    let links = [
        "vless://11111111-2222-3333-4444-555555555555@jp.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=pubKeyTest123&sid=abcd&type=tcp#JP-Reality",
        "hysteria2://supersecret@hk.example.com:8443?sni=hk.example.com&obfs=salamander&obfs-password=obfspw&mport=20000-30000#HK-HY2",
        "tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:tuicpass@sg.example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=sg.example.com#SG-TUIC",
        "anytls://anytls-super-pass@sg-any.example.com:443/?sni=sg-any.example.com&fp=chrome&idle_session_timeout=30&min_idle_session=2#SG-AnyTLS",
        "ss://2022-blake3-aes-128-gcm:c2VjcmV0a2V5MTIzNDU2@us.example.com:8388#US-SS2022",
        "wireguard://privKeyBase64@de.example.com:51820?publickey=peerPubKeyBase64&address=10.0.0.2/32&mtu=1280&reserved=1,2,3#DE-WG",
        "trojan://trojanpass@uk.example.com:443?sni=uk.example.com&type=ws&path=/ws#UK-Trojan",
        "socks5://alice:bobpass@10.20.30.40:1080#Home-Socks5",
    ];

    for link in links {
        let mut parsed = parse_share_link(link).expect("should parse share link");
        parsed.reverse_hints.reality_private_key = Some("TOP_SECRET_SERVER_PRIVKEY".to_string());
        let exported = to_share_link(&parsed).expect("should export share link");
        assert!(
            !exported.contains("TOP_SECRET_SERVER_PRIVKEY"),
            "reverse_hints must never leak into share links"
        );
        let reparsed = parse_share_link(&exported).expect("should reparse exported link");
        assert_eq!(parsed.protocol_kind(), reparsed.protocol_kind());
        assert_eq!(parsed.server, reparsed.server);
        assert_eq!(parsed.port, reparsed.port);
    }
}

#[test]
fn test_wireguard_conf_import() {
    let conf = r#"
[Interface]
PrivateKey = CLIENT_PRIV_KEY_ABC
Address = 10.66.66.2/32, fd42:42:42::2/128
MTU = 1360

[Peer]
PublicKey = SERVER_PUB_KEY_XYZ
PresharedKey = PSK_123
Endpoint = 203.0.113.10:51820
"#;
    let node = parse_share_link(conf).expect("parse wg conf");
    assert_eq!(node.protocol_kind(), ProtocolKind::WireGuard);
    assert_eq!(node.server, "203.0.113.10");
    assert_eq!(node.port, 51820);
    if let ProtocolConfig::WireGuard(wg) = node.protocol {
        assert_eq!(wg.private_key, "CLIENT_PRIV_KEY_ABC");
        assert_eq!(wg.peer_public_key, "SERVER_PUB_KEY_XYZ");
        assert_eq!(wg.mtu, 1360);
        assert_eq!(wg.local_addresses.len(), 2);
    } else {
        panic!("expected wireguard");
    }
}

#[test]
fn test_chain_dag_validation() {
    let n1 = parse_share_link("trojan://p1@relay.example.com:443#Relay").unwrap();
    let n2 = parse_share_link("socks5://u:p@exit.example.com:1080#Exit").unwrap();
    let mut map = HashMap::new();
    map.insert(n1.id, n1.clone());
    map.insert(n2.id, n2.clone());

    let valid = ProxyChain::new("中转落地链", vec![n1.id, n2.id]);
    assert!(valid.validate(&map).is_ok());

    let single = ProxyChain::new("单跳非法", vec![n1.id]);
    assert!(single.validate(&map).is_err());

    let cycle = ProxyChain::new("环路非法", vec![n1.id, n2.id, n1.id]);
    assert!(cycle.validate(&map).is_err());
}

#[test]
fn test_sqlite_encrypted_storage_and_backup() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("coreflow.db");
    let provider = InMemoryKeyProvider::random();
    let vault = SecretVault::from_provider(&provider).unwrap();
    let store = CoreFlowStore::open_with_vault(&db_path, vault).unwrap();

    let mut node = parse_share_link(
        "vless://99999999-aaaa-bbbb-cccc-dddddddddddd@secret-vps.example.com:443?security=reality&pbk=REALITY_PUB_KEY_SECRET&sid=ff01#SecretVPS",
    )
    .unwrap();
    node.reverse_hints.reality_private_key = Some("SERVER_PRIV_KEY_NEVER_PLAINTEXT".to_string());
    store.upsert_node(&node).unwrap();

    // Verify raw SQLite column contains ZERO plaintext secrets!
    let raw_conn = Connection::open(&db_path).unwrap();
    let public_json: String = raw_conn
        .query_row("SELECT public_json FROM nodes LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert!(!public_json.contains("99999999-aaaa-bbbb-cccc-dddddddddddd"));
    assert!(!public_json.contains("REALITY_PUB_KEY_SECRET"));
    assert!(!public_json.contains("SERVER_PRIV_KEY_NEVER_PLAINTEXT"));

    // Verify full decrypted round-trip through store
    let loaded = store.list_nodes().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(
        loaded[0].reverse_hints.reality_private_key.as_deref(),
        Some("SERVER_PRIV_KEY_NEVER_PLAINTEXT")
    );

    // Verify Argon2id encrypted `.cfbak` cross-machine backup
    let bundle = store.load_bundle().unwrap();
    let backup = EncryptedBackupFile::seal(&bundle, "strong-pass-2026").unwrap();
    assert!(backup.open("wrong-pass").is_err());
    let restored = backup.open("strong-pass-2026").unwrap();
    assert_eq!(restored.nodes.len(), 1);
    assert_eq!(restored.nodes[0].id, node.id);
}

#[test]
fn test_vps_reverse_export_and_sanitization() {
    let hy2 = parse_share_link(
        "hysteria2://my-hy2-pass@vps.example.com:443?sni=vps.example.com&mport=30000-40000#VPS-HY2",
    )
    .unwrap();
    let exported = export_vps_server_config(&hy2, ServerExportTarget::Hysteria2Yaml).unwrap();
    assert!(exported.server_config.contains("my-hy2-pass"));
    assert!(
        exported
            .firewall_commands
            .iter()
            .any(|cmd| cmd.contains("30000:40000"))
    );

    let vless = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?security=reality&sni=www.apple.com&pbk=pub#RealityVPS",
    )
    .unwrap();
    let sb = export_vps_server_config(&vless, ServerExportTarget::SingBoxJson).unwrap();
    assert!(sb.generated_reality_keypair.is_some());
    assert!(sb.server_config.contains("\"reality\""));

    let anytls =
        parse_share_link("anytls://my-anytls-pass@any.example.com:443/?sni=any.example.com#AnyTLS")
            .unwrap();
    let any_sb = export_vps_server_config(&anytls, ServerExportTarget::SingBoxJson).unwrap();
    assert!(any_sb.server_config.contains("\"type\": \"anytls\""));
    assert!(any_sb.server_config.contains("my-anytls-pass"));

    let dirty =
        "dial 203.0.113.88:443 uuid=11111111-2222-3333-4444-555555555555 password=supersecret";
    let clean = sanitize_log_line(dirty);
    assert!(!clean.contains("203.0.113.88"));
    assert!(!clean.contains("11111111-2222-3333-4444-555555555555"));
    assert!(!clean.contains("supersecret"));
    assert_eq!(mask_host("203.0.113.88"), "203.*.*.***");
}

#[test]
fn test_vmess_http_ssh_roundtrip_and_reverse_export() {
    assert_eq!(ProtocolKind::all().len(), 15);

    // 1. VMess URL-style -> export standard Base64 JSON -> reparse
    let vmess_url = "vmess://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@vmess.example.com:443?aid=0&scy=chacha20-poly1305&type=ws&host=cdn.example.com&path=%2Fws-path&tls=1&sni=cdn.example.com&alpn=h2,http/1.1&fp=chrome#Tokyo-VMess";
    let vm1 = parse_share_link(vmess_url).expect("parse vmess url-style");
    assert_eq!(vm1.protocol_kind(), ProtocolKind::Vmess);
    assert_eq!(vm1.name, "Tokyo-VMess");
    assert_eq!(vm1.server, "vmess.example.com");
    assert_eq!(vm1.port, 443);

    let vm_b64_link = to_share_link(&vm1).expect("export vmess b64 json");
    assert!(vm_b64_link.starts_with("vmess://"));
    let vm2 = parse_share_link(&vm_b64_link).expect("reparse vmess b64 json");
    assert_eq!(vm2.name, "Tokyo-VMess");
    assert_eq!(vm2.server, "vmess.example.com");
    assert_eq!(vm2.port, 443);
    if let ProtocolConfig::Vmess(cfg) = &vm2.protocol {
        assert_eq!(cfg.uuid, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        assert_eq!(cfg.alter_id, 0);
        assert_eq!(cfg.security, "chacha20-poly1305");
        assert!(cfg.tls.enabled);
        assert_eq!(cfg.tls.server_name.as_deref(), Some("cdn.example.com"));
        assert_eq!(cfg.tls.fingerprint.as_deref(), Some("chrome"));
        assert_eq!(
            cfg.transport,
            TransportSettings::Ws {
                path: "/ws-path".to_string(),
                host: Some("cdn.example.com".to_string()),
            }
        );
    } else {
        panic!("expected Vmess");
    }

    // Reverse export for VMess (sing-box + xray)
    let vm_sb = export_vps_server_config(&vm2, ServerExportTarget::SingBoxJson).unwrap();
    assert!(vm_sb.server_config.contains("\"type\": \"vmess\""));
    let vm_xr = export_vps_server_config(&vm2, ServerExportTarget::XrayJson).unwrap();
    assert!(vm_xr.server_config.contains("\"protocol\": \"vmess\""));

    // 2. HTTP & HTTPS proxy links roundtrip + reverse export
    let http_link = "http://proxyuser:proxypass@192.0.2.55:8080#Corp-HTTP";
    let h1 = parse_share_link(http_link).expect("parse http proxy");
    assert_eq!(h1.protocol_kind(), ProtocolKind::HttpProxy);
    assert_eq!(h1.port, 8080);
    let h1_out = to_share_link(&h1).unwrap();
    let h1_re = parse_share_link(&h1_out).unwrap();
    assert_eq!(h1.protocol, h1_re.protocol);

    let https_link =
        "https://secuser:secpass@proxy.example.com:8443?sni=proxy.example.com#Corp-HTTPS";
    let h2 = parse_share_link(https_link).expect("parse https proxy");
    if let ProtocolConfig::HttpProxy(cfg) = &h2.protocol {
        assert!(cfg.tls.enabled);
        assert_eq!(cfg.username.as_deref(), Some("secuser"));
        assert_eq!(cfg.password.as_deref(), Some("secpass"));
    } else {
        panic!("expected HttpProxy");
    }
    let h2_re = parse_share_link(&to_share_link(&h2).unwrap()).unwrap();
    assert_eq!(h2.protocol, h2_re.protocol);
    assert!(export_vps_server_config(&h2, ServerExportTarget::SingBoxJson).is_ok());
    assert!(export_vps_server_config(&h2, ServerExportTarget::XrayJson).is_ok());

    // 3. SSH proxy link roundtrip + reverse export unsupported error
    let ssh_link =
        "ssh://ubuntu:s3cr3t@bastion.example.com:2222?host_key=ssh-ed25519+AAAA#Bastion-SSH";
    let s1 = parse_share_link(ssh_link).expect("parse ssh link");
    assert_eq!(s1.protocol_kind(), ProtocolKind::Ssh);
    assert_eq!(s1.port, 2222);
    let s1_re = parse_share_link(&to_share_link(&s1).unwrap()).unwrap();
    assert_eq!(s1.protocol, s1_re.protocol);
    assert!(matches!(
        export_vps_server_config(&s1, ServerExportTarget::SingBoxJson),
        Err(IrError::Unsupported(_))
    ));
    assert!(matches!(
        export_vps_server_config(&s1, ServerExportTarget::XrayJson),
        Err(IrError::Unsupported(_))
    ));
}

#[test]
fn test_deep_links_and_subscription_parsing() {
    // Deep links
    let dl1 = "clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fapi%2Fv1%3Ftoken%3Dxyz&name=Demo";
    let dl2 = "clashmeta://install-config?url=https://meta.example.com/sub.yaml";
    let dl3 = "flclash://install-config/?url=https%3A%2F%2Ffl.example.com%2Fclash";
    assert_eq!(
        extract_subscription_deep_link(dl1).as_deref(),
        Some("https://sub.example.com/api/v1?token=xyz")
    );
    assert_eq!(
        extract_subscription_deep_link(dl2).as_deref(),
        Some("https://meta.example.com/sub.yaml")
    );
    assert_eq!(
        extract_subscription_deep_link(dl3).as_deref(),
        Some("https://fl.example.com/clash")
    );
    assert!(extract_subscription_deep_link("https://example.com").is_none());

    // Subscription-Userinfo
    let (up, down, total, expire) = parse_subscription_userinfo(
        "upload=1048576; download=2097152; total=10737418240; expire=1893456000",
    );
    assert_eq!(up, 1_048_576);
    assert_eq!(down, 2_097_152);
    assert_eq!(total, Some(10_737_418_240));
    assert_eq!(expire, Some(1_893_456_000));

    // Base64 share-link subscription
    use base64::{Engine, engine::general_purpose};
    let raw_links = "trojan://pass1@hk1.example.com:443#HK-1\nsocks5://u:p@10.0.0.1:1080#Socks-1\nssh://root:pw@10.0.0.2:22#SSH-1\n";
    let b64_payload = general_purpose::STANDARD.encode(raw_links);
    let b64_nodes = parse_subscription_payload(&b64_payload, "Base64机场").unwrap();
    assert_eq!(b64_nodes.len(), 3);
    assert!(b64_nodes.iter().all(|n| n.group == "Base64机场"));

    // Clash/Mihomo YAML subscription covering all 11 protocol types
    let clash_yaml = r#"
proxies:
  - name: "VLESS-Reality"
    type: vless
    server: vless.example.com
    port: 443
    uuid: "11111111-2222-3333-4444-555555555555"
    tls: true
    servername: www.apple.com
    client-fingerprint: chrome
    reality-opts:
      public-key: "pbk123"
      short-id: "01ab"
  - name: "VMess-WS"
    type: vmess
    server: vmess.example.com
    port: 443
    uuid: "22222222-3333-4444-5555-666666666666"
    alterId: 0
    cipher: auto
    tls: true
    servername: vmess.example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: vmess.example.com
  - name: "Trojan-Node"
    type: trojan
    server: trojan.example.com
    port: 443
    password: "t-pass"
  - name: "SS-Node"
    type: ss
    server: ss.example.com
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: "ss-pass"
  - name: "HY2-Node"
    type: hysteria2
    server: hy2.example.com
    port: 443
    password: "hy2-pass"
    up: "100 Mbps"
    down: "500 Mbps"
    ports: "20000-30000"
  - name: "TUIC-Node"
    type: tuic
    server: tuic.example.com
    port: 443
    uuid: "33333333-4444-5555-6666-777777777777"
    password: "tuic-pass"
  - name: "AnyTLS-Node"
    type: anytls
    server: anytls.example.com
    port: 443
    password: "any-pass"
  - name: "WG-Node"
    type: wireguard
    server: wg.example.com
    port: 51820
    ip: 10.0.0.5
    private-key: "wg-priv"
    public-key: "wg-pub"
    reserved: [1, 2, 3]
  - name: "Socks5-Node"
    type: socks5
    server: socks.example.com
    port: 1080
    username: u1
    password: p1
  - name: "HTTP-Node"
    type: http
    server: http.example.com
    port: 8443
    username: u2
    password: p2
    tls: true
  - name: "SSH-Node"
    type: ssh
    server: ssh.example.com
    port: 22
    username: root
    password: rootpw
"#;
    let yaml_nodes = parse_subscription_payload(clash_yaml, "Clash订阅").unwrap();
    assert_eq!(yaml_nodes.len(), 11);
    assert!(yaml_nodes.iter().all(|n| n.group == "Clash订阅"));

    // sing-box JSON subscription
    let sb_json = r#"{
      "outbounds": [
        { "type": "direct", "tag": "direct" },
        { "type": "vmess", "tag": "SB-VMess", "server": "sb.example.com", "server_port": 443, "uuid": "aaaa-bbbb", "alter_id": 0, "security": "auto" },
        { "type": "ssh", "tag": "SB-SSH", "server": "ssh.example.com", "server_port": 22, "user": "admin", "password": "pw" }
      ]
    }"#;
    let sb_nodes = parse_subscription_payload(sb_json, "SingBox订阅").unwrap();
    assert_eq!(sb_nodes.len(), 2);
    assert_eq!(sb_nodes[0].protocol_kind(), ProtocolKind::Vmess);
    assert_eq!(sb_nodes[1].protocol_kind(), ProtocolKind::Ssh);
}

#[test]
fn test_new_sqlite_tables_vault_webdav_and_restore_bundle() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("coreflow_v2.db");
    let provider = InMemoryKeyProvider::random();
    let vault = SecretVault::from_provider(&provider).unwrap();
    let store = CoreFlowStore::open_with_vault(&db_path, vault).unwrap();

    let n1 = parse_share_link("http://u:secrethttp@10.1.1.1:8080#HTTP-1").unwrap();
    let n2 = parse_share_link("ssh://root:secretssh@10.1.1.2:22#SSH-1").unwrap();
    store.upsert_node(&n1).unwrap();
    store.upsert_node(&n2).unwrap();

    let mut sub = SubscriptionProfile::new("主力订阅", "https://sub.example.com/clash");
    sub.upload_bytes = 100;
    sub.download_bytes = 200;
    sub.total_bytes = Some(1000);
    sub.node_ids = vec![n1.id, n2.id];
    store.upsert_subscription(&sub).unwrap();

    let grp = ProxyGroup::new("自动选优", ProxyGroupKind::UrlTest, vec![n1.id, n2.id]);
    store.upsert_proxy_group(&grp).unwrap();

    let tr = TrafficRule::new(
        TrafficRuleKind::DomainSuffix,
        "openai.com",
        OutboundTarget::Group(grp.id),
    );
    store.upsert_traffic_rule(&tr).unwrap();

    let rp = RuleProvider::new(
        "reject-list",
        "https://rules.example.com/reject.mrs",
        "domain",
        "mrs",
    );
    store.upsert_rule_provider(&rp).unwrap();

    let od = OnDemandRule::new(
        "办公室 Wi-Fi 直连",
        OnDemandNetworkType::WifiSsid("Corp-WiFi".to_string()),
        OnDemandAction::SwitchMode(RoutingMode::Direct),
    );
    store.upsert_on_demand_rule(&od).unwrap();

    let mut rt = RuntimeConfig {
        routing_mode: RoutingMode::Global,
        ..Default::default()
    };
    rt.webdav.url = "https://dav.example.com/dav".to_string();
    rt.webdav.username = "davuser".to_string();
    rt.webdav.password = "WEBDAV_TOP_SECRET_PW".to_string();
    rt.config_override.enabled = true;
    rt.config_override.ntp_enabled = true;
    store.save_runtime_config(&rt).unwrap();

    // Verify raw SQLite runtime_settings & nodes have ZERO plaintext secrets
    let raw_conn = Connection::open(&db_path).unwrap();
    let raw_rt_json: String = raw_conn
        .query_row(
            "SELECT value_json FROM runtime_settings WHERE key = 'runtime_config'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!raw_rt_json.contains("WEBDAV_TOP_SECRET_PW"));

    let snapshot = store.load_bundle().unwrap();
    assert_eq!(snapshot.nodes.len(), 2);
    assert_eq!(snapshot.subscriptions.len(), 1);
    assert_eq!(snapshot.proxy_groups.len(), 1);
    assert_eq!(snapshot.traffic_rules.len(), 1);
    assert_eq!(snapshot.rule_providers.len(), 1);
    assert_eq!(snapshot.on_demand_rules.len(), 1);
    assert_eq!(snapshot.runtime.routing_mode, RoutingMode::Global);
    assert_eq!(snapshot.runtime.webdav.password, "WEBDAV_TOP_SECRET_PW");

    // Verify delete CRUD methods then full restore_bundle from .cfbak
    let sealed = EncryptedBackupFile::seal(&snapshot, "backup-secret-123").unwrap();
    store.delete_subscription(sub.id).unwrap();
    store.delete_proxy_group(grp.id).unwrap();
    store.delete_traffic_rule(tr.id).unwrap();
    store.delete_rule_provider(&rp.name).unwrap();
    store.delete_on_demand_rule(od.id).unwrap();
    assert!(store.load_bundle().unwrap().subscriptions.is_empty());

    // Add a dummy node that should be wiped by restore_bundle
    let extra = parse_share_link("socks5://127.0.0.1:1080#Temp").unwrap();
    store.upsert_node(&extra).unwrap();
    assert_eq!(store.list_nodes().unwrap().len(), 3);

    let unsealed = sealed.open("backup-secret-123").unwrap();
    store.restore_bundle(&unsealed).unwrap();

    let after_restore = store.load_bundle().unwrap();
    assert_eq!(after_restore.nodes.len(), 2);
    assert_eq!(after_restore.subscriptions.len(), 1);
    assert_eq!(after_restore.proxy_groups.len(), 1);
    assert_eq!(after_restore.traffic_rules.len(), 1);
    assert_eq!(after_restore.rule_providers.len(), 1);
    assert_eq!(after_restore.on_demand_rules.len(), 1);
    assert_eq!(
        after_restore.runtime.webdav.password,
        "WEBDAV_TOP_SECRET_PW"
    );

    // Verify backwards compatibility deserializing legacy UnifiedIrBundle JSON
    let legacy_json = r#"{"nodes":[],"chains":[],"app_rules":[],"runtime":{}}"#;
    let legacy_bundle: UnifiedIrBundle = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(legacy_bundle.runtime.routing_mode, RoutingMode::Rule);
    assert_eq!(
        legacy_bundle.runtime.webdav.remote_path,
        "/coreflow-backup.cfbak"
    );
    assert_eq!(legacy_bundle.runtime.config_override.ui_language, "zh-CN");
}

#[test]
fn test_ipc_new_requests_and_responses_roundtrip() {
    let reqs = vec![
        IpcRequest::IpIntelCheck { mixed_port: 7897 },
        IpcRequest::SubscriptionFetch {
            url: "https://sub.example.com".to_string(),
            user_agent: "CoreFlow/0.2".to_string(),
            group_name: "Sub".to_string(),
            import_mode: SubscriptionImportMode::FullTopology,
            pipeline: SubStorePipeline::default(),
        },
        IpcRequest::WebDavSync {
            direction: WebDavSyncDirection::Upload,
            config: WebDavConfig::default(),
            payload_json: Some("{}".to_string()),
        },
        IpcRequest::PreviewCompiledConfig {
            bundle: UnifiedIrBundle::default(),
            target_core: CoreKind::SingBox,
        },
        IpcRequest::RequestAuditSnapshot,
        IpcRequest::MitmStatusOrGenerateCa { regenerate: false },
        IpcRequest::RefreshRuleProviders {
            providers: vec![RuleProvider::new(
                "ads",
                "https://example.com/ads.yaml",
                "domain",
                "yaml",
            )],
            mirror_prefix: Some("https://ghfast.top/".to_string()),
        },
        IpcRequest::CheckAppUpdate {
            current_version: "0.1.0".to_string(),
            mirror_prefix: None,
        },
    ];

    for req in reqs {
        let json = serde_json::to_string(&req).unwrap();
        let _: IpcRequest = serde_json::from_str(&json).unwrap();
    }

    let resps = vec![
        IpcResponseData::IpIntelReport(IpIntelReport {
            exit_ipv4: Some("1.1.1.1".to_string()),
            services: vec![ServiceUnlockItem {
                name: "OpenAI".to_string(),
                status: ServiceUnlockStatus::Unlocked,
                region: Some("US".to_string()),
                latency_ms: Some(120),
            }],
            ..Default::default()
        }),
        IpcResponseData::FetchedSubscription(FetchedSubscription::default()),
        IpcResponseData::WebDavSyncResult(WebDavSyncResult {
            payload_json: None,
            message: "ok".to_string(),
        }),
        IpcResponseData::CompiledConfigPreview(CompiledConfigPreview {
            filename: "sing-box.json".to_string(),
            content: "{}".to_string(),
        }),
        IpcResponseData::AuditSnapshot(AuditSnapshot::default()),
        IpcResponseData::MitmCaInfo(MitmCaInfo::default()),
        IpcResponseData::UpdatedProviders(Vec::new()),
        IpcResponseData::AppUpdateInfo(AppUpdateStatus::default()),
    ];

    for resp in resps {
        let json = serde_json::to_string(&resp).unwrap();
        let _: IpcResponseData = serde_json::from_str(&json).unwrap();
    }
}

#[test]
fn test_lossless_clash_topology_and_substore_pipeline() {
    let clash_yaml = r#"
proxies:
  - name: "香港 IEPL 01"
    type: snell
    server: hk.example.com
    port: 9001
    psk: "snell-secret-psk"
    version: 4
  - name: "Tokyo Gaming"
    type: ssr
    server: jp.example.com
    port: 8388
    cipher: chacha20-ietf
    password: "ssr-password"
    protocol: auth_aes128_md5
    obfs: tls1.2_ticket_auth
  - name: "剩余流量: 999 GB"
    type: ss
    server: 127.0.0.1
    port: 8888
    cipher: aes-128-gcm
    password: "info"

proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - "🧠 智能优选"
      - "香港 IEPL 01"
      - DIRECT
  - name: "🧠 智能优选"
    type: smart
    uselightgbm: true
    include-all: true
    filter: "(?i)香港|Tokyo|🇯🇵|🇭🇰"

rule-providers:
  openai:
    type: http
    behavior: domain
    format: mrs
    url: "https://example.com/openai.mrs"

rules:
  - AND,((NETWORK,udp),(DST-PORT,443)),REJECT
  - RULE-SET,openai,🚀 节点选择
  - IP-ASN,13335,🧠 智能优选,no-resolve
  - MATCH,🚀 节点选择
"#;

    let pipe = SubStorePipeline {
        enabled: true,
        auto_region_flag: true,
        rename_pattern: "IEPL".to_string(),
        rename_replacement: "专线".to_string(),
        ..Default::default()
    };

    let parsed = parse_subscription_full(clash_yaml, "主力订阅", Some(&pipe)).expect("parse full");
    // "剩余流量: 999 GB" filtered out by Sub-Store exclude regex!
    assert_eq!(parsed.nodes.len(), 2);
    assert_eq!(parsed.nodes[0].name, "🇭🇰 香港 专线 01");
    assert_eq!(parsed.nodes[1].name, "🇯🇵 Tokyo Gaming");

    // Nested proxy groups + Smart group preserved!
    assert_eq!(parsed.proxy_groups.len(), 2);
    assert_eq!(parsed.proxy_groups[0].sub_groups.len(), 1);
    assert!(parsed.proxy_groups[0].include_direct);
    assert_eq!(parsed.proxy_groups[1].kind, ProxyGroupKind::Smart);
    assert!(parsed.proxy_groups[1].smart_lightgbm);
    assert!(parsed.proxy_groups[1].include_all_nodes);

    // Rule providers & compound rules preserved!
    assert_eq!(parsed.rule_providers.len(), 1);
    assert_eq!(parsed.traffic_rules.len(), 3);
    assert_eq!(parsed.traffic_rules[0].kind, TrafficRuleKind::LogicalAnd);
    assert_eq!(parsed.traffic_rules[2].kind, TrafficRuleKind::IpAsn);
    assert_eq!(
        parsed.default_target,
        Some(OutboundTarget::Group(parsed.proxy_groups[0].id))
    );

    // Extended share links roundtrip (`ssr://`, `snell://`, `hysteria://`, `mieru://`)
    for extra_link in [
        "snell://mypsk@snell.example.com:9443?version=4&obfs=tls&obfs-host=bing.com#HK-Snell",
        "hysteria://hy1.example.com:8443?protocol=udp&auth=hy1auth&peer=hy1.example.com&upmbps=50&downmbps=200#JP-HY1",
        "mieru://alice:secret@mieru.example.com:2012?transport=TCP&multiplexing=MULTIPLEXING_HIGH#US-Mieru",
    ] {
        let n = parse_share_link(extra_link).expect("parse extra link");
        let out = to_share_link(&n).expect("export extra link");
        let n2 = parse_share_link(&out).expect("reparse extra link");
        assert_eq!(n.protocol_kind(), n2.protocol_kind());
        assert_eq!(n.server, n2.server);
    }
    let ssr_out = to_share_link(&parsed.nodes[1]).expect("export ssr");
    let ssr_back = parse_share_link(&ssr_out).expect("reparse ssr");
    assert_eq!(ssr_back.protocol_kind(), ProtocolKind::Ssr);

    // YAML anchor & merge-key (`<<: *anchor`) + informational fake node skipping
    let anchored_yaml = r#"
p_base: &base_ss
  type: ss
  port: 8388
  cipher: aes-256-gcm
  password: "anchor-secret"

proxies:
  - name: "剩余流量：88 GB"
    type: ss
    server: 127.0.0.1
    port: 1
    cipher: aes-128-gcm
    password: "x"
  - <<: *base_ss
    name: "新加坡 IEPL"
    server: sg-anchor.example.com
"#;
    let raw_pipe = SubStorePipeline {
        enabled: false,
        ..Default::default()
    };
    let anchored_parsed = parse_subscription_full(anchored_yaml, "锚点订阅", Some(&raw_pipe))
        .expect("parse merge key");
    assert_eq!(anchored_parsed.nodes.len(), 2);
    // Default target must skip the bogus "剩余流量" placeholder and select the real Singapore node!
    assert_eq!(
        anchored_parsed.default_target,
        Some(OutboundTarget::Node(anchored_parsed.nodes[1].id))
    );
}

#[test]
fn test_batch_sqlite_transactions_and_probe_updates() {
    let tmp = tempdir().unwrap();
    let provider = InMemoryKeyProvider::random();
    let vault = SecretVault::from_provider(&provider).unwrap();
    let store = CoreFlowStore::open_with_vault(tmp.path().join("batch.db"), vault).unwrap();

    let mut nodes: Vec<StandaloneNode> = (0..50)
        .map(|i| {
            parse_share_link(&format!(
                "ss://YWVzLTI1Ni1nY206c2VjcmV0LXB3@node-{i}.example.com:8388#Node-{i}"
            ))
            .unwrap()
        })
        .collect();
    store.upsert_nodes_batch(&nodes).unwrap();
    assert_eq!(store.list_nodes().unwrap().len(), 50);

    // Batch probe update preserves encrypted secrets without re-encrypting
    let now = chrono::Utc::now();
    for (i, n) in nodes.iter_mut().enumerate() {
        n.probe_cache.tcping_ms = Some(20 + i as u32);
        n.probe_cache.http204_ms = Some(60 + i as u32);
        n.probe_cache.checked_at = Some(now);
    }
    let refs: Vec<(&StandaloneNode, chrono::DateTime<chrono::Utc>)> =
        nodes.iter().map(|n| (n, now)).collect();
    store.record_probe_results_batch(&refs).unwrap();

    let loaded = store.list_nodes().unwrap();
    assert_eq!(loaded.len(), 50);
    assert_eq!(loaded[0].probe_cache.tcping_ms, Some(20));
    assert_eq!(loaded[49].probe_cache.http204_ms, Some(109));
    // Verify decrypted password survived intact!
    let exported = to_share_link(&loaded[7]).unwrap();
    let reparsed = parse_share_link(&exported).unwrap();
    assert_eq!(reparsed.server, "node-7.example.com");

    // Batch traffic rules & delete
    let rules: Vec<TrafficRule> = (0..100)
        .map(|i| {
            TrafficRule::new(
                TrafficRuleKind::DomainSuffix,
                format!("d{i}.com"),
                OutboundTarget::Direct,
            )
        })
        .collect();
    store.upsert_traffic_rules_batch(&rules).unwrap();
    assert_eq!(store.list_traffic_rules().unwrap().len(), 100);

    let del_rule_ids: Vec<_> = rules[0..40].iter().map(|r| r.id).collect();
    store.delete_traffic_rules_batch(&del_rule_ids).unwrap();
    assert_eq!(store.list_traffic_rules().unwrap().len(), 60);

    let del_node_ids: Vec<_> = nodes[0..20].iter().map(|n| n.id).collect();
    store.delete_nodes_batch(&del_node_ids).unwrap();
    assert_eq!(store.list_nodes().unwrap().len(), 30);
}

#[test]
fn test_security_remediation_crypto_uri_yaml_and_reverse() {
    // 1. URI percent_encode/decode must preserve `+`, `&`, spaces, and `:` in Trojan password
    let trojan = parse_share_link(
        "trojan://user:p%2Ba%26s%20s@example.com:443?sni=example.com#Node+1%26Two",
    )
    .expect("parse trojan");
    assert_eq!(trojan.name, "Node+1&Two");
    if let ProtocolConfig::Trojan(cfg) = &trojan.protocol {
        assert_eq!(cfg.password, "user:p+a&s s");
    } else {
        panic!("expected Trojan");
    }
    let re_trojan = parse_share_link(&to_share_link(&trojan).unwrap()).unwrap();
    assert_eq!(re_trojan.name, "Node+1&Two");
    assert_eq!(re_trojan.protocol, trojan.protocol);

    // 2. Hysteria2 pinSHA256 stored separately from uTLS fingerprint
    let hy2 = parse_share_link(
        "hysteria2://pw@hy2.example.com:443?sni=hy2.example.com&fp=chrome&pinSHA256=AB:CD:EF&upmbps=80&downmbps=300#HY2",
    )
    .unwrap();
    if let ProtocolConfig::Hysteria2(cfg) = &hy2.protocol {
        assert_eq!(cfg.tls.fingerprint.as_deref(), Some("chrome"));
        assert_eq!(cfg.tls.cert_sha256_pin.as_deref(), Some("AB:CD:EF"));
        assert_eq!(cfg.up_mbps, Some(80));
        assert_eq!(cfg.down_mbps, Some(300));
    } else {
        panic!("expected Hysteria2");
    }
    let hy2_re = parse_share_link(&to_share_link(&hy2).unwrap()).unwrap();
    assert_eq!(hy2.protocol, hy2_re.protocol);

    // 3. Deep link rejects non-http(s) URLs
    assert!(
        extract_subscription_deep_link("clash://install-config?url=file:///etc/passwd").is_none()
    );
    assert!(
        extract_subscription_deep_link("coreflow://install-config?url=https://sub.example.com/a")
            .is_some()
    );

    // 4. WireGuard conf with IPv6 endpoint and multiple [Peer] sections only uses first peer
    let wg_conf = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.66.66.2/32

[Peer]
PublicKey = FIRST_PEER_PUB
Endpoint = [2001:db8::1]:51820

[Peer]
PublicKey = SECOND_PEER_SHOULD_NOT_OVERWRITE
Endpoint = 1.2.3.4:51820
"#;
    let wg_node = parse_share_link(wg_conf).unwrap();
    assert_eq!(wg_node.server, "2001:db8::1");
    assert_eq!(wg_node.port, 51820);
    if let ProtocolConfig::WireGuard(wg) = &wg_node.protocol {
        assert_eq!(wg.peer_public_key, "FIRST_PEER_PUB");
    }
    let wg_sb = export_vps_server_config(&wg_node, ServerExportTarget::SingBoxJson).unwrap();
    assert!(!wg_sb.server_config.contains("<CLIENT_DERIVED_PUBLIC_KEY>"));
    assert!(wg_sb.server_config.contains("10.66.66.1/24"));

    // 5. YAML bomb rejected before full expansion
    let yaml_bomb = r#"
a: &a ["lol", "lol"]
b: &b [*a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d]
proxies: []
"#;
    assert!(parse_subscription_full(yaml_bomb, "Bomb", None).is_err());

    // 6. Clash YAML: DOMAIN-REGEX with commas, PASS != Block, partial cycle breaking, CDN dedup
    let clash = r#"
proxies:
  - name: "CDN-A"
    type: vless
    server: cdn.example.com
    port: 443
    uuid: "11111111-1111-1111-1111-111111111111"
    network: ws
    ws-opts:
      path: /a
  - name: "CDN-B"
    type: vless
    server: cdn.example.com
    port: 443
    uuid: "22222222-2222-2222-2222-222222222222"
    network: ws
    ws-opts:
      path: /b
proxy-groups:
  - name: "Root"
    type: select
    proxies: ["GoodChild", "CDN-A", PASS]
  - name: "GoodChild"
    type: select
    proxies: ["CDN-B"]
  - name: "CycA"
    type: select
    proxies: ["CycB"]
  - name: "CycB"
    type: select
    proxies: ["CycA"]
rules:
  - DOMAIN-REGEX,^foo{1,3}\.bar$,Root
  - AND,((NETWORK,udp),(DST-PORT,443)),REJECT,no-resolve
  - MATCH,Root
"#;
    let pipe = SubStorePipeline {
        enabled: true,
        deduplicate: true,
        ..Default::default()
    };
    let parsed = parse_subscription_full(clash, "Sub", Some(&pipe)).unwrap();
    assert_eq!(
        parsed.nodes.len(),
        2,
        "distinct CDN nodes must not be deduplicated"
    );
    assert!(ProxyGroup::validate_dag(&parsed.proxy_groups).is_ok());
    let root_grp = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "Root")
        .unwrap();
    assert_eq!(
        root_grp.sub_groups.len(),
        1,
        "non-cyclic GoodChild edge must be preserved"
    );
    assert!(!root_grp.include_reject, "PASS must not map to REJECT");
    assert_eq!(parsed.traffic_rules[0].kind, TrafficRuleKind::DomainRegex);
    assert_eq!(parsed.traffic_rules[0].payload, r"^foo{1,3}\.bar$");
    assert!(parsed.traffic_rules[1].no_resolve);

    // 7. Hysteria2 YAML reverse export resists YAML injection and switches to static TLS for IP
    let mut hy2_ip = parse_share_link("hysteria2://ok@198.51.100.10:443#IPHY2").unwrap();
    if let ProtocolConfig::Hysteria2(ref mut cfg) = hy2_ip.protocol {
        cfg.password = "evil: true\nauth:\n  type: none #comment".to_string();
    }
    let hy2_exp = export_vps_server_config(&hy2_ip, ServerExportTarget::Hysteria2Yaml).unwrap();
    let parsed_yaml: serde_yaml::Value = serde_yaml::from_str(&hy2_exp.server_config).unwrap();
    assert!(parsed_yaml.get("acme").is_none());
    assert!(parsed_yaml.get("tls").is_some());
    assert_eq!(
        parsed_yaml["auth"]["password"].as_str(),
        Some("evil: true\nauth:\n  type: none #comment")
    );

    // 8. Storage encrypts subscription URLs, scrubs IPC bundle, and rejects weak backup passwords
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("sec.db");
    let vault = SecretVault::from_provider(&InMemoryKeyProvider::random()).unwrap();
    let store = CoreFlowStore::open_with_vault(&db_path, vault).unwrap();
    let sub = SubscriptionProfile::new(
        "Private",
        "https://sub.example.com/api?token=SUPER_TOKEN_XYZ",
    );
    store.upsert_subscription(&sub).unwrap();
    let raw_conn = Connection::open(&db_path).unwrap();
    let raw_sub_json: String = raw_conn
        .query_row("SELECT sub_json FROM subscriptions LIMIT 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(!raw_sub_json.contains("SUPER_TOKEN_XYZ"));
    let bundle = store.load_bundle().unwrap();
    assert_eq!(
        bundle.subscriptions[0].url,
        "https://sub.example.com/api?token=SUPER_TOKEN_XYZ"
    );
    let scrubbed = bundle.scrubbed_for_ipc();
    assert!(scrubbed.subscriptions[0].url.is_empty());
    assert!(EncryptedBackupFile::seal(&bundle, "12345").is_err());

    // 9. Log sanitizer redacts JSON secrets, Bearer tokens, URI userinfo, and IPv6
    let dirty = r#"{"password":"topsecret","token":"abc"} Authorization: Bearer tok123 https://u:pw@host.com/x [2001:db8::1234]:443"#;
    let clean = sanitize_log_line(dirty);
    assert!(!clean.contains("topsecret"));
    assert!(!clean.contains("tok123"));
    assert!(!clean.contains("u:pw@"));
    assert!(!clean.contains("2001:db8::1234"));

    // 10. ExecutablePath boundary matching
    let matcher = AppMatcher::ExecutablePath("/Applications/Go*".to_string());
    assert!(matcher.matches_process(None, "go", "/Applications/Go/bin/go"));
    assert!(!matcher.matches_process(
        None,
        "Google Chrome",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    ));
}

#[test]
fn test_ir01_yaml_indentless_bomb_anchor_chars_and_post_budget() {
    // 1. YAML 1.2 indentless block sequence nested alias bomb (indent == parent key indent)
    let indentless_bomb = r#"
a: &a
- "seed"
b: &b
- *a
- *a
proxies: []
"#;
    assert!(
        parse_subscription_full(indentless_bomb, "IndentlessBomb", None).is_err(),
        "indentless sequence nested alias must be rejected pre-parse"
    );

    // 2. Anchor names with YAML 1.2 ns-anchor-char punctuation (`.` and `/`)
    let punct_anchor_bomb = r#"
a: &.root ["x", "y"]
b: &/child [*.root, *.root]
proxies: []
"#;
    assert!(
        parse_subscription_full(punct_anchor_bomb, "PunctAnchorBomb", None).is_err(),
        "nested anchor with '.' or '/' in name must be tracked and rejected"
    );

    // 3. Excessive nested flow depth (> 64)
    let deep_flow = format!("proxies: {}1{}\n", "[".repeat(80), "]".repeat(80));
    assert!(
        parse_subscription_full(&deep_flow, "DeepFlow", None).is_err(),
        "excessive YAML flow nesting depth must be rejected"
    );

    // 4. Legitimate single-level Clash merge key (`<<: *base`) must continue to work!
    let valid_merge = r#"
common: &base
  type: trojan
  server: edge.example.com
  port: 443
  password: "secret-trojan-password"
  sni: edge.example.com
proxies:
  - name: "Merged-Trojan-01"
    <<: *base
  - name: "Merged-Trojan-02"
    <<: *base
    port: 8443
"#;
    let parsed = parse_subscription_full(valid_merge, "ValidMerge", None)
        .expect("single-level Clash YAML anchor merge must succeed");
    assert_eq!(parsed.nodes.len(), 2);
    assert_eq!(parsed.nodes[0].name, "Merged-Trojan-01");
    assert_eq!(parsed.nodes[1].port, 8443);
}

#[test]
fn test_ir02_uri_base64_plus_and_slash_roundtrip() {
    // 1. WireGuard share link with literal `+` and `/` in userinfo and query parameters
    let wg_uri = "wireguard://abc+def/ghi=@203.0.113.10:51820?publickey=PUB+KEY/123=&presharedkey=PSK+KEY/456=&address=10.0.0.2/32#WG-PlusSlash";
    let wg_node = parse_share_link(wg_uri).expect("parse wireguard URI with + and /");
    if let ProtocolConfig::WireGuard(ref wg) = wg_node.protocol {
        assert_eq!(wg.private_key, "abc+def/ghi=");
        assert_eq!(wg.peer_public_key, "PUB+KEY/123=");
        assert_eq!(wg.preshared_key.as_deref(), Some("PSK+KEY/456="));
    } else {
        panic!("expected WireGuard config");
    }
    let wg_exported = to_share_link(&wg_node).expect("export wireguard URI");
    let wg_reparsed = parse_share_link(&wg_exported).expect("reparse wireguard URI");
    assert_eq!(wg_node.protocol, wg_reparsed.protocol);

    // 2. Shadowsocks-2022 raw userinfo with `+` and `/` in Base64 PSK
    let ss2022_uri = "ss://2022-blake3-aes-256-gcm:YWJj+ZGVm/Z2hpamtsbW5vcHFyc3R1dnd4eXo=@198.51.100.20:8388#SS2022-Slash";
    let ss_node = parse_share_link(ss2022_uri).expect("parse ss2022 with + and / in key");
    if let ProtocolConfig::Shadowsocks(ref ss) = ss_node.protocol {
        assert_eq!(ss.password, "YWJj+ZGVm/Z2hpamtsbW5vcHFyc3R1dnd4eXo=");
    } else {
        panic!("expected Shadowsocks config");
    }
    let ss_exported = to_share_link(&ss_node).expect("export ss2022");
    let ss_reparsed = parse_share_link(&ss_exported).expect("reparse ss2022");
    assert_eq!(ss_node.protocol, ss_reparsed.protocol);

    // 3. SIP002 Base64 userinfo whose encoded form contains `/` and `+` (`aes-128-gcm:aa?bb>`)
    use base64::Engine as _;
    let raw_userinfo = "aes-128-gcm:aa?bb>";
    let b64_userinfo = base64::engine::general_purpose::STANDARD.encode(raw_userinfo);
    assert!(
        b64_userinfo.contains('/') && b64_userinfo.contains('+'),
        "test vector must contain '/' and '+' in base64"
    );
    let sip002_uri = format!("ss://{}@198.51.100.21:8388#SIP002-Slash", b64_userinfo);
    let sip_node = parse_share_link(&sip002_uri).expect("parse SIP002 with '/' in base64 userinfo");
    if let ProtocolConfig::Shadowsocks(ref ss) = sip_node.protocol {
        assert_eq!(ss.password, "aa?bb>");
    } else {
        panic!("expected Shadowsocks");
    }

    // 4. Deep link extraction preserves `+` inside percent-encoded subscription URL
    let deep = "clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fapi%3Ftoken%3Da%2Bb%26flag%3D1&name=PlusSub";
    let url = extract_subscription_deep_link(deep).expect("extract deep link");
    assert_eq!(url, "https://sub.example.com/api?token=a+b&flag=1");
}

#[test]
fn test_ir03_ir05_ir09_vault_passphrase_permissions_and_backup_caps() {
    let dir = tempdir().unwrap();

    // 1. Passphrase-wrapped vault (.vault.enc) round-trip and wrong-passphrase rejection
    assert!(
        SecretVault::open_with_passphrase(dir.path(), "short77").is_err(),
        "passphrase shorter than 8 chars must be rejected"
    );
    let vault1 = SecretVault::open_with_passphrase(dir.path(), "strong-vault-passphrase")
        .expect("create passphrase-wrapped vault");
    assert!(dir.path().join(".vault.enc").exists());
    let ct = vault1
        .encrypt_json("aad-node-1", &"node-secret-payload".to_string())
        .expect("encrypt with passphrase vault");
    assert!(
        SecretVault::open_with_passphrase(dir.path(), "wrong-vault-passphrase").is_err(),
        "wrong passphrase must fail authentication"
    );
    let vault2 = SecretVault::open_with_passphrase(dir.path(), "strong-vault-passphrase")
        .expect("reopen passphrase-wrapped vault");
    let pt: String = vault2
        .decrypt_json("aad-node-1", &ct)
        .expect("decrypt after reopen");
    assert_eq!(pt, "node-secret-payload");

    // 2. FileKeyProvider 0600 permissions & symlink rejection on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_path = dir.path().join("raw.vault.key");
        let fkp = FileKeyProvider::new(&key_path);
        let _k = fkp.load_or_create_key().expect("create file key");
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "vault key file must be chmod 0600");

        let symlink_path = dir.path().join("symlink.vault.key");
        std::os::unix::fs::symlink(&key_path, &symlink_path).unwrap();
        let sym_provider = FileKeyProvider::new(&symlink_path);
        assert!(
            sym_provider.load_or_create_key().is_err(),
            "FileKeyProvider must refuse symlinks"
        );
    }

    // 3. EncryptedBackupFile min 8-char password & oversized ciphertext DoS cap
    let empty_bundle = UnifiedIrBundle::default();
    assert!(EncryptedBackupFile::seal(&empty_bundle, "1234567").is_err());
    let mut backup = EncryptedBackupFile::seal(&empty_bundle, "12345678")
        .expect("8-char backup password should succeed");
    backup.ciphertext_hex = "aa".repeat(32 * 1024 * 1024 + 8); // > 64 MiB hex string
    assert!(
        backup.open("12345678").is_err(),
        "oversized ciphertext_hex must be rejected before allocation"
    );
}

#[test]
fn test_ir04_debug_redaction_and_log_sanitizer() {
    let mut vless = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@jp.example.com:443?security=reality&pbk=SUPER_SECRET_PBK&sid=deadbeef#JP",
    )
    .unwrap();
    vless.reverse_hints.reality_private_key = Some("SUPER_SECRET_PRIV_KEY".to_string());
    vless.dial_opts.mtls_key_pem = Some("SUPER_SECRET_MTLS_KEY".to_string());
    vless.dial_opts.ech_config = Some("SUPER_SECRET_ECH_CFG".to_string());

    let node_dbg = format!("{:?}", vless);
    assert!(!node_dbg.contains("11111111-2222-3333-4444-555555555555"));
    assert!(!node_dbg.contains("SUPER_SECRET_PBK"));
    assert!(!node_dbg.contains("deadbeef"));
    assert!(!node_dbg.contains("SUPER_SECRET_PRIV_KEY"));
    assert!(!node_dbg.contains("SUPER_SECRET_MTLS_KEY"));
    assert!(!node_dbg.contains("SUPER_SECRET_ECH_CFG"));

    let sub = SubscriptionProfile::new("MySub", "https://sub.example.com/secret_token_999");
    assert!(!format!("{:?}", sub).contains("secret_token_999"));

    let mut webdav = WebDavConfig::default();
    webdav.url = "https://user:webdav_pw@dav.example.com/sync?key=secret_q".to_string();
    webdav.password = "webdav_pw_2".to_string();
    let webdav_dbg = format!("{:?}", webdav);
    assert!(!webdav_dbg.contains("webdav_pw"));
    assert!(!webdav_dbg.contains("secret_q"));

    let kp = RealityKeypair {
        private_key: "REALITY_PRIV_SECRET_XYZ".to_string(),
        public_key: "REALITY_PUB_VISIBLE".to_string(),
    };
    assert!(!format!("{:?}", kp).contains("REALITY_PRIV_SECRET_XYZ"));

    let ipc_req = IpcRequest::AuthHello {
        protocol_version: 1,
        client_version: "0.1.2".to_string(),
        dev_token: Some("SECRET_DEV_TOKEN_ABC".to_string()),

        ui_language: None,
    };
    assert!(!format!("{:?}", ipc_req).contains("SECRET_DEV_TOKEN_ABC"));

    let ipc_sub = IpcRequest::SubscriptionFetch {
        url: "https://private-sub.example.com/tok_xyz".to_string(),
        user_agent: "CoreFlow".to_string(),
        group_name: "S".to_string(),
        import_mode: SubscriptionImportMode::FullTopology,
        pipeline: SubStorePipeline::default(),
    };
    assert!(!format!("{:?}", ipc_sub).contains("tok_xyz"));

    // Log sanitizer: Rust Debug `Some("...")`, new secret keys, compressed/mapped IPv6, loopback preservation
    let raw_log = r#"cfg { password: Some("rust_dbg_secret"), mtls_key_pem: "PEM_SECRET_1" } dial [2001:db8::]:443 from ::ffff:198.51.100.99 via 2606:4700::6810:85e5 local [::1]:1080 fe80::1"#;
    let sanitized = sanitize_log_line(raw_log);
    assert!(!sanitized.contains("rust_dbg_secret"));
    assert!(!sanitized.contains("PEM_SECRET_1"));
    assert!(!sanitized.contains("2001:db8::"));
    assert!(!sanitized.contains("198.51.100.99"));
    assert!(!sanitized.contains("2606:4700::6810:85e5"));
    assert!(
        sanitized.contains("[::1]:1080"),
        "IPv6 loopback must not be redacted"
    );
    assert!(
        sanitized.contains("fe80::1"),
        "link-local IPv6 must not be redacted"
    );
}

#[test]
fn test_ir06_ir13_ir17_clash_group_materialization_and_substore_safety() {
    let clash_yaml = r#"
proxies:
  - name: "香港 01"
    type: trojan
    server: hk1.example.com
    port: 443
    password: pw1
  - name: "新加坡 01"
    type: trojan
    server: sg1.example.com
    port: 443
    password: pw2
  - name: "新加坡 01"
    type: trojan
    server: sg2.example.com
    port: 443
    password: pw3
  - name: "新加坡 01 #2"
    type: trojan
    server: sg3.example.com
    port: 443
    password: pw4
  - name: "TFO-Test-A"
    type: socks5
    server: 198.51.100.50
    port: 1080
    tfo: false
  - name: "TFO-Test-B"
    type: socks5
    server: 198.51.100.50
    port: 1080
    tfo: true

proxy-groups:
  - name: "HK-Auto"
    type: url-test
    include-all: true
    filter: "^香港"
  - name: "Static-Only"
    type: select
    proxies: ["新加坡 01"]
    filter: ".*"
  - name: "Empty-Mars"
    type: select
    include-all: true
    filter: "^火星"
"#;
    let pipe = SubStorePipeline {
        enabled: true,
        auto_region_flag: true,
        deduplicate: true,
        ..Default::default()
    };
    let parsed = parse_subscription_full(clash_yaml, "RegionSub", Some(&pipe))
        .expect("parse clash with Sub-Store auto_region_flag");

    // 1. TFO-Test-A and TFO-Test-B have distinct dial_opts (tfo=false vs tfo=true), so neither is deduped away
    assert_eq!(
        parsed
            .nodes
            .iter()
            .filter(|n| n.server == "198.51.100.50")
            .count(),
        2,
        "deduplication must preserve nodes with distinct NodeDialOptions"
    );

    // 2. Duplicate disambiguation produces zero duplicate node names even when `#2` already existed
    let mut unique_names = std::collections::HashSet::new();
    for n in &parsed.nodes {
        assert!(
            unique_names.insert(n.name.clone()),
            "duplicate node name after Sub-Store pipeline: {}",
            n.name
        );
    }

    // 3. `HK-Auto` (`^香港`) still resolves the renamed `"🇭🇰 香港 01"` node!
    let hk_node = parsed
        .nodes
        .iter()
        .find(|n| n.server == "hk1.example.com")
        .unwrap();
    assert!(hk_node.name.starts_with("🇭🇰 "));
    let hk_group = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "HK-Auto")
        .expect("HK-Auto must survive");
    let hk_resolved = hk_group.resolve_matching_nodes(&parsed.nodes);
    assert_eq!(hk_resolved, vec![hk_node.id]);

    // 4. `Static-Only` (`!include_all_nodes`) only matches its explicit member, NOT global `all_nodes`
    let static_group = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "Static-Only")
        .unwrap();
    let static_resolved = static_group.resolve_matching_nodes(&parsed.nodes);
    assert_eq!(static_resolved.len(), 1);

    // 5. `Empty-Mars` matched zero nodes and had zero sub-groups, so it was pruned
    assert!(
        parsed.proxy_groups.iter().all(|g| g.name != "Empty-Mars"),
        "empty dynamic proxy group must be pruned"
    );

    // 6. Invalid PCRE lookaround in SubStorePipeline.include_regex is rejected & fails closed
    let bad_pipe = SubStorePipeline {
        enabled: true,
        include_regex: "(?<=hk)01".to_string(),
        ..Default::default()
    };
    assert!(bad_pipe.validate_regexes().is_err());
    assert!(parse_subscription_full(clash_yaml, "BadPipe", Some(&bad_pipe)).is_err());
    assert!(
        apply_substore_pipeline(parsed.nodes.clone(), &bad_pipe).is_empty(),
        "apply_substore_pipeline must fail closed on invalid include_regex"
    );
}

#[test]
fn test_ir07_ir15_reverse_export_completeness() {
    // 1. Sing-box Reality split `reality_handshake_dest = "handshake.example.com:8443"` while keeping SNI
    let mut vless = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.5:443?security=reality&sni=sni.example.com&pbk=pub#RealitySplit",
    )
    .unwrap();
    vless.reverse_hints.reality_handshake_dest = Some("handshake.example.com:8443".to_string());
    let sb_vless = export_vps_server_config(&vless, ServerExportTarget::SingBoxJson).unwrap();
    let sb_json: serde_json::Value = serde_json::from_str(&sb_vless.server_config).unwrap();
    assert_eq!(
        sb_json["inbounds"][0]["tls"]["server_name"],
        "sni.example.com"
    );
    assert_eq!(
        sb_json["inbounds"][0]["tls"]["reality"]["handshake"]["server"],
        "handshake.example.com"
    );
    assert_eq!(
        sb_json["inbounds"][0]["tls"]["reality"]["handshake"]["server_port"],
        8443
    );

    // 2. Custom TLS cert/key paths dynamically mounted in docker_compose + Xray XHTTP warning on SingBox
    let mut trojan_xhttp = parse_share_link(
        "trojan://pw@trojan.example.com:443?security=tls&type=xhttp&path=/xh#TrojanXhttp",
    )
    .unwrap();
    trojan_xhttp.reverse_hints.tls_cert_path = Some("/srv/custom-certs/fullchain.pem".to_string());
    trojan_xhttp.reverse_hints.tls_key_path = Some("/srv/custom-certs/privkey.pem".to_string());
    let sb_trojan =
        export_vps_server_config(&trojan_xhttp, ServerExportTarget::SingBoxJson).unwrap();
    assert!(
        sb_trojan
            .docker_compose
            .contains("/srv/custom-certs:/srv/custom-certs:ro"),
        "custom TLS directory must be volume-mounted in docker-compose.yml"
    );
    assert!(
        sb_trojan
            .warnings
            .iter()
            .any(|w| w.contains("XHTTP") || w.contains("xhttp")),
        "sing-box reverse export must warn when degrading XHTTP transport"
    );

    // 3. SOCKS5 over TLS exported in XrayJson + explicit warning in SingBoxJson
    let mut socks_tls = parse_share_link("socks5://u:p@socks.example.com:1080#SocksTLS").unwrap();
    if let ProtocolConfig::Socks5(ref mut cfg) = socks_tls.protocol {
        cfg.tls = Some(TlsSettings {
            enabled: true,
            server_name: Some("socks.example.com".to_string()),
            ..Default::default()
        });
    }
    let xray_socks = export_vps_server_config(&socks_tls, ServerExportTarget::XrayJson).unwrap();
    let xray_socks_json: serde_json::Value =
        serde_json::from_str(&xray_socks.server_config).unwrap();
    assert_eq!(
        xray_socks_json["inbounds"][0]["streamSettings"]["security"],
        "tls"
    );
    let sb_socks = export_vps_server_config(&socks_tls, ServerExportTarget::SingBoxJson).unwrap();
    assert!(!sb_socks.warnings.is_empty());

    // 4. WireGuard reverse export to XrayJson
    let wg = parse_share_link(
        "wireguard://cHJpdktleTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=@203.0.113.8:51820?publickey=cHViS2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=&address=10.0.0.2/32#WG-Xray",
    )
    .unwrap();
    let xray_wg = export_vps_server_config(&wg, ServerExportTarget::XrayJson).unwrap();
    let xray_wg_json: serde_json::Value = serde_json::from_str(&xray_wg.server_config).unwrap();
    assert_eq!(xray_wg_json["inbounds"][0]["protocol"], "wireguard");

    // 5. Hysteria2 bandwidth caps & TUIC zero_rtt_handshake
    let mut hy2 = parse_share_link("hysteria2://pw@hy2.example.com:443#HY2-BW").unwrap();
    if let ProtocolConfig::Hysteria2(ref mut cfg) = hy2.protocol {
        cfg.up_mbps = Some(120);
        cfg.down_mbps = Some(600);
    }
    let hy2_yaml = export_vps_server_config(&hy2, ServerExportTarget::Hysteria2Yaml).unwrap();
    assert!(hy2_yaml.server_config.contains("120 mbps"));
    assert!(hy2_yaml.server_config.contains("600 mbps"));
    let hy2_sb = export_vps_server_config(&hy2, ServerExportTarget::SingBoxJson).unwrap();
    assert!(hy2_sb.server_config.contains("\"up_mbps\": 120"));
    assert!(hy2_sb.server_config.contains("\"down_mbps\": 600"));

    let mut tuic = parse_share_link(
        "tuic://11111111-2222-3333-4444-555555555555:pw@tuic.example.com:443#TUIC-0RTT",
    )
    .unwrap();
    if let ProtocolConfig::TuicV5(ref mut cfg) = tuic.protocol {
        cfg.zero_rtt = true;
    }
    let tuic_sb = export_vps_server_config(&tuic, ServerExportTarget::SingBoxJson).unwrap();
    assert!(
        tuic_sb
            .server_config
            .contains("\"zero_rtt_handshake\": true")
    );
}

#[test]
fn test_ir08_ir12_storage_cascades_chain_transport_and_wal_concurrency() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("cascade.db");
    let vault = SecretVault::from_provider(&InMemoryKeyProvider::random()).unwrap();
    let store = CoreFlowStore::open_with_vault(&db_path, vault).unwrap();

    let http_relay = parse_share_link("http://u:p@relay.example.com:8080#HttpRelay").unwrap();
    let hy2_exit = parse_share_link("hysteria2://pw@hy2.example.com:443#Hy2Exit").unwrap();
    let trojan_relay = parse_share_link("trojan://pw@tr.example.com:443#TrojanRelay").unwrap();
    let vless_exit = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@vl.example.com:443#VlessExit",
    )
    .unwrap();
    let standalone_extra = parse_share_link("socks5://u:p@extra.example.com:1080#Extra").unwrap();

    store
        .upsert_nodes_batch(&[
            http_relay.clone(),
            hy2_exit.clone(),
            trojan_relay.clone(),
            vless_exit.clone(),
            standalone_extra.clone(),
        ])
        .unwrap();

    // 1. Reject TCP-only HTTP proxy relay dialing QUIC Hysteria2 exit
    let bad_chain = ProxyChain::new("Bad-HTTP-Over-QUIC", vec![http_relay.id, hy2_exit.id]);
    assert!(
        store.upsert_chain(&bad_chain).is_err(),
        "UDP/QUIC hop behind TCP-only HTTP proxy must be rejected"
    );

    // 2. Valid multi-hop chain + group + app_rules + traffic_rules -> test cascade cleanups
    let good_chain = ProxyChain::new("Good-Chain", vec![trojan_relay.id, vless_exit.id]);
    store.upsert_chain(&good_chain).unwrap();

    let mut group = ProxyGroup::new(
        "Cascade-Group",
        ProxyGroupKind::Select,
        vec![trojan_relay.id, standalone_extra.id],
    );
    group.selected = Some(OutboundTarget::Chain(good_chain.id));
    store.upsert_proxy_group(&group).unwrap();

    let app_node_rule = AppRule::new(
        "NodePolicy",
        AppMatcher::ProcessName("curl".to_string()),
        OutboundTarget::Node(standalone_extra.id),
    );
    let app_chain_rule = AppRule::new(
        "ChainPolicy",
        AppMatcher::ProcessName("git".to_string()),
        OutboundTarget::Chain(good_chain.id),
    );
    let app_group_rule = AppRule::new(
        "GroupPolicy",
        AppMatcher::ProcessName("brew".to_string()),
        OutboundTarget::Group(group.id),
    );
    store.upsert_app_rule(&app_node_rule).unwrap();
    store.upsert_app_rule(&app_chain_rule).unwrap();
    store.upsert_app_rule(&app_group_rule).unwrap();

    let tr_chain = TrafficRule::new(
        TrafficRuleKind::DomainSuffix,
        "chain.internal",
        OutboundTarget::Chain(good_chain.id),
    );
    let tr_group = TrafficRule::new(
        TrafficRuleKind::DomainSuffix,
        "group.internal",
        OutboundTarget::Group(group.id),
    );
    store
        .upsert_traffic_rules_batch(&[tr_chain.clone(), tr_group.clone()])
        .unwrap();

    let mut rt_cfg = store.load_runtime_config().unwrap();
    rt_cfg.webdav.url = "https://dav.example.com/private-backup-folder".to_string();
    rt_cfg.default_outbound = OutboundTarget::Group(group.id);
    store.save_runtime_config(&rt_cfg).unwrap();

    // Verify WebDAV URL without `@` or `?` is still encrypted at rest in SQLite
    let raw_conn = Connection::open(&db_path).unwrap();
    let raw_rt_json: String = raw_conn
        .query_row(
            "SELECT value_json FROM runtime_settings WHERE key = 'runtime_config'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!raw_rt_json.contains("private-backup-folder"));
    assert_eq!(
        store.load_runtime_config().unwrap().webdav.url,
        "https://dav.example.com/private-backup-folder"
    );

    // Batch delete `[trojan_relay.id, standalone_extra.id]`:
    // `trojan_relay.id` is protected by `good_chain`, while `standalone_extra.id` is deleted & cascaded!
    let skipped = store
        .delete_nodes_batch(&[trojan_relay.id, standalone_extra.id])
        .unwrap();
    assert_eq!(skipped, vec![trojan_relay.id]);
    let g_after_node_del = store
        .list_proxy_groups()
        .unwrap()
        .into_iter()
        .find(|g| g.id == group.id)
        .unwrap();
    assert_eq!(g_after_node_del.members, vec![trojan_relay.id]);
    let app_rules_after_node = store.list_app_rules().unwrap();
    assert_eq!(
        app_rules_after_node
            .iter()
            .find(|r| r.id == app_node_rule.id)
            .unwrap()
            .target,
        OutboundTarget::DefaultOutbound,
        "deleted node target in AppRule must reset to DefaultOutbound"
    );

    // Delete `good_chain` -> cascades out of `group.selected`, `AppRule`, and rewrites custom `TrafficRule` (`source_sub_id: None`) to `DefaultOutbound` without deleting it!
    store.delete_chain(good_chain.id).unwrap();
    let g_after_chain_del = store
        .list_proxy_groups()
        .unwrap()
        .into_iter()
        .find(|g| g.id == group.id)
        .unwrap();
    assert!(g_after_chain_del.selected.is_none());
    assert_eq!(
        store
            .list_app_rules()
            .unwrap()
            .into_iter()
            .find(|r| r.id == app_chain_rule.id)
            .unwrap()
            .target,
        OutboundTarget::DefaultOutbound
    );
    let trs_after_chain_del = store.list_traffic_rules().unwrap();
    assert_eq!(trs_after_chain_del.len(), 2);
    assert_eq!(
        trs_after_chain_del
            .iter()
            .find(|r| r.id == tr_chain.id)
            .unwrap()
            .target,
        OutboundTarget::DefaultOutbound
    );

    // Delete `group` -> cascades out of `AppRule`, rewrites custom `TrafficRule` to `DefaultOutbound`, and resets `runtime.default_outbound`
    store.delete_proxy_group(group.id).unwrap();
    let trs_after_grp_del = store.list_traffic_rules().unwrap();
    assert_eq!(trs_after_grp_del.len(), 2);
    assert!(
        trs_after_grp_del
            .iter()
            .all(|r| r.target == OutboundTarget::DefaultOutbound)
    );
    assert_eq!(
        store.load_runtime_config().unwrap().default_outbound,
        OutboundTarget::Direct
    );

    // 3. `delete_subscription_with_children(sub_id, true)` cleans up child nodes, secrets, and groups
    let sub = SubscriptionProfile::new("ChildCleanupSub", "https://sub.example.com/v1?tok=123");
    store.upsert_subscription(&sub).unwrap();
    let mut sub_node = parse_share_link("trojan://subpw@subnode.example.com:443#SubNode").unwrap();
    sub_node.source_sub_id = Some(sub.id);
    store.upsert_node(&sub_node).unwrap();
    let mut sub_grp = ProxyGroup::new("SubGroup", ProxyGroupKind::Select, vec![sub_node.id]);
    sub_grp.source_sub_id = Some(sub.id);
    store.upsert_proxy_group(&sub_grp).unwrap();

    let skipped_sub_nodes = store
        .delete_subscription_with_children(sub.id, true)
        .unwrap();
    assert!(skipped_sub_nodes.is_empty());
    assert!(
        store
            .list_nodes()
            .unwrap()
            .iter()
            .all(|n| n.id != sub_node.id)
    );
    assert!(store.list_proxy_groups().unwrap().is_empty());
    assert!(store.list_subscriptions().unwrap().is_empty());

    // 4. `upsert_core_binary` resets `is_active` on sibling records of the same engine kind
    let bin1 = CoreBinary {
        id: uuid::Uuid::now_v7(),
        kind: CoreKind::SingBox,
        version: "1.10.0".to_string(),
        arch: CoreBinary::current_arch().to_string(),
        sha256: "aaa".to_string(),
        binary_path: "/tmp/sb-1.10".to_string(),
        is_active: true,
        installed_at: chrono::Utc::now(),
    };
    let bin2 = CoreBinary {
        id: uuid::Uuid::now_v7(),
        kind: CoreKind::SingBox,
        version: "1.11.0".to_string(),
        arch: CoreBinary::current_arch().to_string(),
        sha256: "bbb".to_string(),
        binary_path: "/tmp/sb-1.11".to_string(),
        is_active: true,
        installed_at: chrono::Utc::now(),
    };
    store.upsert_core_binary(&bin1).unwrap();
    store.upsert_core_binary(&bin2).unwrap();
    let active_bins: Vec<_> = store
        .list_core_binaries()
        .unwrap()
        .into_iter()
        .filter(|b| b.kind == CoreKind::SingBox && b.is_active)
        .collect();
    assert_eq!(active_bins.len(), 1);
    assert_eq!(active_bins[0].version, "1.11.0");

    // 5. `latency_history` pruning caps total rows at MAX_LATENCY_HISTORY_ROWS (5,000)
    let now = chrono::Utc::now();
    let batch: Vec<(&StandaloneNode, chrono::DateTime<chrono::Utc>)> =
        (0..5_050).map(|_| (&trojan_relay, now)).collect();
    store.record_probe_results_batch(&batch).unwrap();
    let hist_count: i64 = raw_conn
        .query_row("SELECT COUNT(*) FROM latency_history", [], |r| r.get(0))
        .unwrap();
    assert_eq!(hist_count, 5_000);
}

#[test]
fn test_ir10_ir11_ir14_ir16_protocols_dial_opts_rules_and_ipc_contracts() {
    // 1. URI round-trips: NodeDialOptions, TUIC disable_sni & fp, SSH passphrase, HY2 hop-interval,
    //    VMess pinSHA256, Hysteria1 alpn/fp/pinSHA256, Trojan security=none & reality, Snell version bounds
    let mut tuic = parse_share_link(
        "tuic://11111111-2222-3333-4444-555555555555:pw@tuic.example.com:443?disable_sni=1&fp=safari&tfo=1&uot=1&mux=1&mux_protocol=h2mux&mux_max_streams=8#TUIC-Full",
    )
    .unwrap();
    tuic.dial_opts.mtls_cert_pem = Some("CERT_PEM".to_string());
    tuic.dial_opts.mtls_key_pem = Some("KEY_PEM".to_string());
    tuic.dial_opts.ech_enabled = true;
    tuic.dial_opts.ech_config = Some("ECH_B64".to_string());
    if let ProtocolConfig::TuicV5(ref cfg) = tuic.protocol {
        assert!(cfg.disable_sni);
        assert_eq!(cfg.tls.fingerprint.as_deref(), Some("safari"));
    }
    let tuic_re = parse_share_link(&to_share_link(&tuic).unwrap()).unwrap();
    assert_eq!(tuic.protocol, tuic_re.protocol);
    assert_eq!(tuic.dial_opts, tuic_re.dial_opts);

    let ssh_uri = "ssh://root@203.0.113.77:2222?private_key=SSH_KEY_PEM&private_key_passphrase=KEY_PASS_99#SSH-Passphrase";
    let ssh_node = parse_share_link(ssh_uri).unwrap();
    let (scrubbed_ssh, ssh_secrets) = ssh_node.split_for_storage();
    if let ProtocolConfig::Ssh(ref cfg) = scrubbed_ssh.protocol {
        assert!(
            cfg.private_key_passphrase.is_none(),
            "SSH passphrase must be scrubbed from public JSON"
        );
    }
    let mut rehydrated_ssh = scrubbed_ssh;
    rehydrated_ssh.rehydrate_secrets(ssh_secrets);
    assert_eq!(ssh_node.protocol, rehydrated_ssh.protocol);
    let ssh_re = parse_share_link(&to_share_link(&ssh_node).unwrap()).unwrap();
    assert_eq!(ssh_node.protocol, ssh_re.protocol);

    let hy2_hop = parse_share_link(
        "hysteria2://pw@hy2.example.com:443?mport=20000-20500&hop-interval=45#HY2-Hop",
    )
    .unwrap();
    if let ProtocolConfig::Hysteria2(ref cfg) = hy2_hop.protocol {
        assert_eq!(cfg.port_hopping.as_ref().unwrap().hop_interval_secs, 45);
    }
    assert_eq!(
        hy2_hop.protocol,
        parse_share_link(&to_share_link(&hy2_hop).unwrap())
            .unwrap()
            .protocol
    );

    let trojan_plain =
        parse_share_link("trojan://pw@plain.example.com:80?security=none#TrojanPlain").unwrap();
    if let ProtocolConfig::Trojan(ref cfg) = trojan_plain.protocol {
        assert!(!cfg.tls.enabled);
    }
    assert_eq!(
        trojan_plain.protocol,
        parse_share_link(&to_share_link(&trojan_plain).unwrap())
            .unwrap()
            .protocol
    );

    assert!(parse_share_link("snell://psk@1.2.3.4:443?version=4#SnellV4").is_ok());
    assert!(parse_share_link("snell://psk@1.2.3.4:443?version=2#SnellV2").is_err());
    assert!(parse_share_link("snell://psk@1.2.3.4:443?version=6#SnellV6").is_err());

    // 2. Clash/Mihomo completeness: `.mrs?token=1`, inline/file rule-providers, PROCESS-NAME/PATH,
    //    DOMAIN-WILDCARD, IP-SUFFIX, `,src` source_match, `PASS` rule skip, malformed AND skip, load-balance strategy
    let mihomo_yaml = r#"
proxies:
  - name: "Mieru-UDP"
    type: mieru
    server: mieru.example.com
    port: 20000
    port-range: "20000-20050"
    transport: UDP
    username: u1
    password: p1
    tfo: true

proxy-groups:
  - name: "LB-Group"
    type: load-balance
    strategy: consistent-hashing
    proxies: ["Mieru-UDP"]

rule-providers:
  remote_mrs:
    type: http
    behavior: domain
    url: "https://rules.example.com/geosite-cn.mrs?token=abc123"
  inline_rules:
    type: inline
    behavior: classical
    payload:
      - "DOMAIN-SUFFIX,internal.corp"
  local_file:
    type: file
    behavior: ipcidr
    path: "./rules/private.yaml"

rules:
  - DOMAIN-WILDCARD,*.dev.example.*,LB-Group
  - IP-SUFFIX,8.8.8.8/24,LB-Group,no-resolve
  - PROCESS-NAME,curl,DIRECT
  - PROCESS-PATH,/usr/bin/ssh,DIRECT
  - GEOIP,CN,DIRECT,src,no-resolve
  - DST-PORT,22,PASS
  - AND,((NETWORK,tcp),(DST-PORT,443),BROKEN_UNCLOSED,LB-Group
  - MATCH,LB-Group
"#;
    let parsed = parse_subscription_full(mihomo_yaml, "MihomoFull", None).unwrap();
    assert_eq!(parsed.nodes.len(), 1);
    assert!(parsed.nodes[0].dial_opts.tfo);
    if let ProtocolConfig::Mieru(ref m) = parsed.nodes[0].protocol {
        assert_eq!(m.port_range.as_deref(), Some("20000-20050"));
    }
    assert_eq!(
        parsed.proxy_groups[0].load_balance_strategy.as_deref(),
        Some("consistent-hashing")
    );

    let mrs_rp = parsed
        .rule_providers
        .iter()
        .find(|p| p.name == "remote_mrs")
        .unwrap();
    assert_eq!(
        mrs_rp.format, "mrs",
        ".mrs URL with query string must infer mrs format"
    );

    let inline_rp = parsed
        .rule_providers
        .iter()
        .find(|p| p.name == "inline_rules")
        .unwrap();
    assert_eq!(inline_rp.format, "inline");
    assert_eq!(
        inline_rp.inline_payload,
        vec!["DOMAIN-SUFFIX,internal.corp"]
    );

    let file_rp = parsed
        .rule_providers
        .iter()
        .find(|p| p.name == "local_file")
        .unwrap();
    assert_eq!(file_rp.file_path.as_deref(), Some("./rules/private.yaml"));
    let stem = RuleProvider::new_inline("../evil/../../name", "domain", vec![]).sanitized_stem();
    assert!(
        !stem.contains('/')
            && !stem.contains("..")
            && stem.starts_with("evil")
            && stem.ends_with("name")
    );

    assert_eq!(
        parsed.traffic_rules.len(),
        5,
        "PASS and malformed AND must be skipped while MATCH maps to default_target"
    );
    assert_eq!(
        parsed.default_target,
        Some(OutboundTarget::Group(parsed.proxy_groups[0].id))
    );
    assert_eq!(
        parsed.traffic_rules[0].kind,
        TrafficRuleKind::DomainWildcard
    );
    assert_eq!(parsed.traffic_rules[1].kind, TrafficRuleKind::IpSuffix);
    assert_eq!(parsed.traffic_rules[2].kind, TrafficRuleKind::ProcessName);
    assert_eq!(parsed.traffic_rules[3].kind, TrafficRuleKind::ProcessPath);
    assert_eq!(parsed.traffic_rules[4].kind, TrafficRuleKind::GeoIp);
    assert!(parsed.traffic_rules[4].source_match);
    assert!(parsed.traffic_rules[4].no_resolve);

    // 3. Wave 2 / Wave 3 IPC contracts & backwards compatibility
    assert_eq!(MAX_IPC_FRAME_BYTES, 32 * 1024 * 1024);

    let select_req = IpcRequest::SelectProxyGroup {
        group_id: uuid::Uuid::now_v7(),
        target: OutboundTarget::Direct,
        bundle: None,
    };
    let select_json = serde_json::to_string(&select_req).unwrap();
    assert!(
        !select_json.contains("\"bundle\""),
        "None bundle must be omitted on wire for fast lightweight switching"
    );
    let select_back: IpcRequest = serde_json::from_str(&select_json).unwrap();
    assert!(matches!(
        select_back,
        IpcRequest::SelectProxyGroup { bundle: None, .. }
    ));

    // Legacy SubscribeTelemetry `{enable_logs: true}` defaults `enable_traffic` and `enable_connections` to `true`
    let legacy_sub: IpcRequest =
        serde_json::from_str(r#"{"method":"subscribe_telemetry","params":{"enable_logs":true}}"#)
            .unwrap();
    assert!(matches!(
        legacy_sub,
        IpcRequest::SubscribeTelemetry {
            enable_logs: true,
            enable_connections: true,
            enable_traffic: true,
        }
    ));

    let shutdown_json = serde_json::to_string(&IpcRequest::DaemonShutdown).unwrap();
    assert!(matches!(
        serde_json::from_str::<IpcRequest>(&shutdown_json).unwrap(),
        IpcRequest::DaemonShutdown
    ));

    let toggle_json =
        serde_json::to_string(&IpcRequest::MitmCaptureToggle { enabled: true }).unwrap();
    assert!(matches!(
        serde_json::from_str::<IpcRequest>(&toggle_json).unwrap(),
        IpcRequest::MitmCaptureToggle { enabled: true }
    ));

    let legacy_ca: MitmCaInfo = serde_json::from_str(
        r#"{"cert_path":"/tmp/ca.pem","fingerprint_sha256":"AA","trust_command":"trust"}"#,
    )
    .unwrap();
    assert_eq!(legacy_ca.untrust_command, "");
    assert!(!legacy_ca.system_trusted);
    assert!(!legacy_ca.capture_enabled);
}

#[test]
fn test_runtime_override_programs_are_sealed_and_tamper_resistant() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("coreflow.db");
    let provider = InMemoryKeyProvider::random();
    let vault = SecretVault::from_provider(&provider).unwrap();
    let store = CoreFlowStore::open_with_vault(&db_path, vault).unwrap();

    let mut cfg = RuntimeConfig::default();
    cfg.config_override.enabled = true;
    cfg.config_override.js_enabled = true;
    cfg.config_override.js_script =
        "function main(c){ c.marker = 'SEALED_JS'; return c; }".to_string();
    cfg.config_override.json_patch = r#"{"log":{"level":"warn"}}"#.to_string();
    store.save_runtime_config(&cfg).unwrap();

    let raw: String = Connection::open(&db_path)
        .unwrap()
        .query_row(
            "SELECT value_json FROM runtime_settings WHERE key = 'runtime_config'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!raw.contains("SEALED_JS"));
    assert!(!raw.contains("\"level\""));

    let loaded = store.load_runtime_config().unwrap();
    assert!(loaded.config_override.js_script.contains("SEALED_JS"));
    assert!(loaded.config_override.enabled && loaded.config_override.js_enabled);

    // Editing the plaintext row cannot inject a different override program.
    let mut tampered: serde_json::Value = serde_json::from_str(&raw).unwrap();
    tampered["config_override"]["js_enabled"] = serde_json::json!(true);
    tampered["config_override"]["js_script"] =
        serde_json::json!("function main(c){ return EVIL; }");
    Connection::open(&db_path)
        .unwrap()
        .execute(
            "UPDATE runtime_settings SET value_json = ?1 WHERE key = 'runtime_config'",
            [tampered.to_string()],
        )
        .unwrap();
    let reloaded = store.load_runtime_config().unwrap();
    assert!(reloaded.config_override.js_script.contains("SEALED_JS"));
    assert!(!reloaded.config_override.js_script.contains("EVIL"));
}

#[test]
fn test_clash_relay_dialer_proxy_and_proxy_providers_topology() {
    let yaml = r#"
proxies:
  - { name: entry, type: socks5, server: 1.1.1.1, port: 1080 }
  - { name: exit, type: socks5, server: 2.2.2.2, port: 1080 }
  - { name: via-entry, type: socks5, server: 3.3.3.3, port: 1080, dialer-proxy: entry }
  - { name: loop-a, type: socks5, server: 4.4.4.4, port: 1080, dialer-proxy: loop-b }
  - { name: loop-b, type: socks5, server: 5.5.5.5, port: 1080, dialer-proxy: loop-a }
proxy-providers:
  airport:
    type: http
    url: https://example.com/provider.yaml
    path: ./providers/airport.yaml
  local-only:
    type: file
    path: ./providers/local.yaml
proxy-groups:
  - { name: Relay, type: relay, proxies: [entry, exit] }
  - { name: Auto, type: url-test, use: [airport], proxies: [exit] }
  - { name: Proxy, type: select, proxies: [Relay, Auto, DIRECT] }
rules:
  - DOMAIN-SUFFIX,example.org,Relay
  - MATCH,Proxy
"#;
    let topo = parse_subscription_topology(yaml).unwrap();
    assert_eq!(topo.chains.len(), 1, "relay must become a chain");
    let chain = &topo.chains[0];
    let name_of = |id: &NodeId| {
        topo.nodes
            .iter()
            .find(|n| n.id == *id)
            .unwrap()
            .name
            .clone()
    };
    assert_eq!(
        chain.hops.iter().map(name_of).collect::<Vec<_>>(),
        vec!["entry", "exit"]
    );
    assert!(!topo.proxy_groups.iter().any(|g| g.name == "Relay"));
    let proxy = topo
        .proxy_groups
        .iter()
        .find(|g| g.name == "Proxy")
        .unwrap();
    assert_eq!(proxy.chains, vec![chain.id]);
    assert!(
        topo.traffic_rules
            .iter()
            .any(|r| r.target == OutboundTarget::Chain(chain.id))
    );
    assert_eq!(
        topo.proxy_providers,
        vec![(
            "airport".to_string(),
            "https://example.com/provider.yaml".to_string()
        )]
    );

    let entry_id = topo.nodes.iter().find(|n| n.name == "entry").unwrap().id;
    let via = topo.nodes.iter().find(|n| n.name == "via-entry").unwrap();
    assert_eq!(via.dial_opts.dialer, Some(OutboundTarget::Node(entry_id)));
    for looping in ["loop-a", "loop-b"] {
        let n = topo.nodes.iter().find(|n| n.name == looping).unwrap();
        assert!(n.dial_opts.dialer.is_none(), "dialer loop must be broken");
    }

    let provider_payload =
        "proxies:\n  - { name: p1, type: socks5, server: 9.9.9.9, port: 1080 }\n".to_string();
    let parsed = finalize_subscription(
        topo,
        &[("airport".to_string(), provider_payload)],
        "机场",
        None,
    )
    .unwrap();
    let p1 = parsed
        .nodes
        .iter()
        .find(|n| n.name == "p1")
        .expect("provider node merged");
    let auto = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "Auto")
        .unwrap();
    assert!(auto.members.contains(&p1.id));
    assert!(parsed.nodes.iter().all(|n| n.group == "机场"));
}

/// Deterministic mutation fuzzing of the untrusted-input parsers (share links, Clash / sing-box
/// subscriptions, Base64 payloads): any input must yield `Ok` or `Err`, never a panic or hang.
#[test]
fn test_parsers_survive_randomized_and_mutated_inputs() {
    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    let seeds: Vec<String> = vec![
        "vless://11111111-2222-3333-4444-555555555555@jp.example.com:443?encryption=none&security=reality&sni=a.com&pbk=k&sid=ab&type=grpc&serviceName=x#JP".into(),
        "vmess://eyJ2IjoiMiIsInBzIjoiSEsiLCJhZGQiOiJoay5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSIsIm5ldCI6IndzIn0=".into(),
        "ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388#SS".into(),
        "hysteria2://pw@[2001:db8::1]:443?sni=h.example.com&mport=2000-3000#H2".into(),
        "tuic://u:p@t.example.com:443?alpn=h3#T".into(),
        "wireguard://cHJpdg==@wg.example.com:51820?publickey=cHVi&address=10.0.0.2/32#WG".into(),
        "ssr://MS4yLjMuNDo4Mzg4Om9yaWdpbjphZXMtMjU2LWNmYjpwbGFpbjpjR0Z6Y3cvP3JlbWFya3M9VTFOUw".into(),
        "proxies:\n  - { name: a, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: p }\nproxy-groups:\n  - { name: G, type: relay, proxies: [a, a] }\nrules:\n  - MATCH,G\n".into(),
        r#"{"outbounds":[{"type":"vless","tag":"v","server":"v.example.com","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}]}"#.into(),
    ];
    let alphabet: &[u8] = b"abcXYZ019:/@?#&=%[]{}()<>,.;'\"\\ \n\t-_+*!~|`^$\x00\xff";
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);

    for round in 0..1500 {
        let mut input: Vec<u8> = seeds[round % seeds.len()].clone().into_bytes();
        for _ in 0..(1 + rng.below(6)) {
            match rng.below(4) {
                0 if !input.is_empty() => {
                    let at = rng.below(input.len());
                    input[at] = alphabet[rng.below(alphabet.len())];
                }
                1 => {
                    let at = rng.below(input.len() + 1);
                    input.insert(at, alphabet[rng.below(alphabet.len())]);
                }
                2 if !input.is_empty() => {
                    let at = rng.below(input.len());
                    let len = rng.below(input.len() - at + 1);
                    input.drain(at..at + len);
                }
                _ => {
                    let other = seeds[rng.below(seeds.len())].as_bytes();
                    let cut = rng.below(other.len() + 1);
                    input.extend_from_slice(&other[..cut]);
                }
            }
        }
        let text = String::from_utf8_lossy(&input).into_owned();
        let _ = parse_share_link(&text);
        let _ = parse_subscription_payload(&text, "fuzz");
        let _ = parse_subscription_full(&text, "fuzz", None);
        let _ = parse_subscription_topology(&text);
    }

    for _ in 0..300 {
        let len = rng.below(512);
        let bytes: Vec<u8> = (0..len).map(|_| (rng.next() & 0xff) as u8).collect();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let _ = parse_share_link(&text);
        let _ = parse_subscription_full(&text, "fuzz", None);
    }
}

#[test]
fn test_wave1_ordered_entries_legacy_migration_and_reject_first() {
    let yaml = r#"
proxies:
  - { name: "Node-B", type: ss, server: b.real-node.net, port: 8388, cipher: aes-256-gcm, password: pw }
  - { name: "Node-A", type: ss, server: a.real-node.net, port: 8388, cipher: aes-256-gcm, password: pw }
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies: ["Node-B", "Node-A"]
  - name: "🍎 苹果服务"
    type: select
    proxies: ["DIRECT", "🚀 节点选择"]
  - name: "🛑 广告拦截"
    type: select
    proxies: ["REJECT", "DIRECT"]
  - name: "🔀 混合顺序"
    type: select
    proxies: ["Node-B", "🚀 节点选择", "DIRECT", "Node-A"]
rules:
  - MATCH,🚀 节点选择
"#;
    let raw_pipe = SubStorePipeline {
        enabled: false,
        ..Default::default()
    };
    let parsed = parse_subscription_full(yaml, "OrderSub", Some(&raw_pipe)).unwrap();
    let node_b = parsed.nodes.iter().find(|n| n.name == "Node-B").unwrap().id;
    let node_a = parsed.nodes.iter().find(|n| n.name == "Node-A").unwrap().id;
    let main_grp = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "🚀 节点选择")
        .unwrap();
    let apple_grp = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "🍎 苹果服务")
        .unwrap();
    let ad_grp = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "🛑 广告拦截")
        .unwrap();
    let mix_grp = parsed
        .proxy_groups
        .iter()
        .find(|g| g.name == "🔀 混合顺序")
        .unwrap();

    assert_eq!(
        apple_grp.effective_ordered_entries(),
        vec![OutboundTarget::Direct, OutboundTarget::Group(main_grp.id)]
    );
    assert_eq!(
        ad_grp.effective_ordered_entries(),
        vec![OutboundTarget::Block, OutboundTarget::Direct]
    );
    assert_eq!(
        mix_grp.effective_ordered_entries(),
        vec![
            OutboundTarget::Node(node_b),
            OutboundTarget::Group(main_grp.id),
            OutboundTarget::Direct,
            OutboundTarget::Node(node_a),
        ]
    );

    // Legacy row without `ordered_entries`: `[include_reject && include_direct && empty members]` puts Block BEFORE Direct!
    let mut legacy_ad = ProxyGroup::new("LegacyAdBlock", ProxyGroupKind::Select, vec![]);
    legacy_ad.include_direct = true;
    legacy_ad.include_reject = true;
    assert!(legacy_ad.ordered_entries.is_empty());
    assert_eq!(
        legacy_ad.effective_ordered_entries(),
        vec![OutboundTarget::Block, OutboundTarget::Direct]
    );

    // Backward-compatible SQLite migration from pre-existing v3 table lacking `ordered_entries_json` / `hop_targets_json`
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("legacy_v3.db");
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO schema_meta (key, value) VALUES ('version', '3');
             CREATE TABLE proxy_groups (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 group_json TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );
             CREATE TABLE proxy_chains (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 chain_json TEXT NOT NULL,
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );",
        )
        .unwrap();
        let legacy_json = serde_json::to_string(&legacy_ad).unwrap();
        raw.execute(
            "INSERT INTO proxy_groups (id, name, group_json, updated_at) VALUES (?1, ?2, ?3, '2026-01-01T00:00:00Z')",
            rusqlite::params![legacy_ad.id.to_string(), legacy_ad.name, legacy_json],
        )
        .unwrap();
    }

    let provider = InMemoryKeyProvider::random();
    let vault = SecretVault::from_provider(&provider).unwrap();
    let store = CoreFlowStore::open_with_vault(&db_path, vault).unwrap();
    let loaded_legacy = store.list_proxy_groups().unwrap();
    assert_eq!(loaded_legacy.len(), 1);
    assert_eq!(
        loaded_legacy[0].effective_ordered_entries(),
        vec![OutboundTarget::Block, OutboundTarget::Direct]
    );

    store.upsert_proxy_group(mix_grp).unwrap();
    let reloaded = store
        .list_proxy_groups()
        .unwrap()
        .into_iter()
        .find(|g| g.id == mix_grp.id)
        .unwrap();
    assert_eq!(reloaded.ordered_entries, mix_grp.ordered_entries);
}

#[test]
fn test_wave1_placeholder_detection_reconcile_refresh_and_relay_subgroups() {
    // 1. Placeholder node filtering across keywords and bogus hosts on ANY port
    for (title, host, port, expect_placeholder) in [
        ("流量剩余: 120 GB", "real.carrier.net", 443, true),
        ("套餐有效期至 2027", "real.carrier.net", 443, true),
        ("每月1日重置", "real.carrier.net", 443, true),
        ("机场网址发布页", "real.carrier.net", 443, true),
        ("HK-Loopback", "127.0.0.1", 8388, true),
        ("HK-Zero", "0.0.0.0", 443, true),
        ("HK-V6Loop", "::1", 443, true),
        ("HK-Local", "localhost", 443, true),
        ("HK-Doc1", "example.com", 443, true),
        ("HK-Doc2", "example.org", 8443, true),
        ("HK-Invalid", "notice.invalid", 443, true),
        ("新加坡 IEPL", "sg-anchor.example.com", 443, false),
    ] {
        let mut n = parse_share_link("ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388#T").unwrap();
        n.name = title.to_string();
        n.server = host.to_string();
        n.port = port;
        assert_eq!(
            is_informational_placeholder_node(&n),
            expect_placeholder,
            "unexpected placeholder classification for ({title}, {host}:{port})"
        );
    }

    let mut fake1 = parse_share_link("ss://YWVzLTI1Ni1nY206cHc@example.org:443#FakeDoc").unwrap();
    fake1.name = "Node-1".to_string();
    let real_n =
        parse_share_link("ss://YWVzLTI1Ni1nY206cHc@hk1.real-edge.net:443#HK-Real").unwrap();
    assert_eq!(
        select_first_usable_node(&[fake1, real_n.clone()]),
        Some(OutboundTarget::Node(real_n.id))
    );

    // 2. Clash `relay` with sub-groups + `reconcile_refreshed_subscription` UUID & `selected` preservation
    let v1_yaml = r#"
proxies:
  - { name: "HK-01", type: ss, server: hk1.edge.net, port: 8388, cipher: aes-256-gcm, password: pw }
  - { name: "JP-01", type: ss, server: jp1.edge.net, port: 8388, cipher: aes-256-gcm, password: pw }
  - { name: "US-Exit", type: ss, server: us1.edge.net, port: 8388, cipher: aes-256-gcm, password: pw }
proxy-groups:
  - name: "前置组"
    type: select
    proxies: ["HK-01", "JP-01"]
  - name: "中转链"
    type: relay
    proxies: ["前置组", "US-Exit"]
  - name: "🚀 主选择"
    type: select
    proxies: ["HK-01", "JP-01", "中转链"]
rules:
  - DOMAIN-SUFFIX,google.com,🚀 主选择
  - MATCH,🚀 主选择
"#;
    let raw_pipe = SubStorePipeline {
        enabled: false,
        ..Default::default()
    };
    let mut parsed_v1 = parse_subscription_full(v1_yaml, "Sub1", Some(&raw_pipe)).unwrap();
    assert_eq!(
        parsed_v1.chains.len(),
        1,
        "relay [Group, Node] must become a ProxyChain"
    );
    assert_eq!(parsed_v1.chains[0].hop_len(), 2);
    assert!(parsed_v1.chains[0].hops.is_empty());
    assert_eq!(parsed_v1.chains[0].hop_targets.len(), 2);

    let hk_id_v1 = parsed_v1
        .nodes
        .iter()
        .find(|n| n.name == "HK-01")
        .unwrap()
        .id;
    let jp_id_v1 = parsed_v1
        .nodes
        .iter()
        .find(|n| n.name == "JP-01")
        .unwrap()
        .id;
    let us_id_v1 = parsed_v1
        .nodes
        .iter()
        .find(|n| n.name == "US-Exit")
        .unwrap()
        .id;
    let entry_gid_v1 = parsed_v1
        .proxy_groups
        .iter()
        .find(|g| g.name == "前置组")
        .unwrap()
        .id;
    let main_gid_v1 = parsed_v1
        .proxy_groups
        .iter()
        .find(|g| g.name == "🚀 主选择")
        .unwrap()
        .id;
    let chain_id_v1 = parsed_v1.chains[0].id;

    // User selects `JP-01` inside `🚀 主选择`
    parsed_v1
        .proxy_groups
        .iter_mut()
        .find(|g| g.id == main_gid_v1)
        .unwrap()
        .selected = Some(OutboundTarget::Node(jp_id_v1));

    // Refresh subscription:
    // - `HK-01` unchanged (Tier 1 exact match)
    // - `JP-01` changed server IP to `jp2.edge.net` (Tier 2 unique name match!)
    // - `US-Exit` renamed to `US-Residential` keeping `us1.edge.net:8388` (Tier 3 unique endpoint match!)
    let v2_yaml = r#"
proxies:
  - { name: "HK-01", type: ss, server: hk1.edge.net, port: 8388, cipher: aes-256-gcm, password: pw }
  - { name: "JP-01", type: ss, server: jp2.edge.net, port: 8388, cipher: aes-256-gcm, password: pw }
  - { name: "US-Residential", type: ss, server: us1.edge.net, port: 8388, cipher: aes-256-gcm, password: pw }
proxy-groups:
  - name: "前置组"
    type: select
    proxies: ["HK-01", "JP-01"]
  - name: "中转链"
    type: relay
    proxies: ["前置组", "US-Residential"]
  - name: "🚀 主选择"
    type: select
    proxies: ["HK-01", "JP-01", "中转链"]
rules:
  - DOMAIN-SUFFIX,google.com,🚀 主选择
  - MATCH,🚀 主选择
"#;
    let mut parsed_v2 = parse_subscription_full(v2_yaml, "Sub1", Some(&raw_pipe)).unwrap();
    let report = reconcile_refreshed_subscription(
        &mut parsed_v2,
        &parsed_v1.nodes,
        &parsed_v1.proxy_groups,
        &parsed_v1.chains,
    );

    assert_eq!(report.node_id_map.get(&hk_id_v1), Some(&hk_id_v1));
    assert_eq!(report.node_id_map.get(&jp_id_v1), Some(&jp_id_v1));
    assert_eq!(report.node_id_map.get(&us_id_v1), Some(&us_id_v1));
    assert_eq!(report.group_id_map.get(&main_gid_v1), Some(&main_gid_v1));
    assert_eq!(report.chain_id_map.get(&chain_id_v1), Some(&chain_id_v1));

    let main_v2 = parsed_v2
        .proxy_groups
        .iter()
        .find(|g| g.name == "🚀 主选择")
        .unwrap();
    assert_eq!(main_v2.id, main_gid_v1);
    assert_eq!(
        main_v2.selected,
        Some(OutboundTarget::Node(jp_id_v1)),
        "user selection inside refreshed group must survive subscription refresh!"
    );
    assert_eq!(
        parsed_v2.chains[0].hop_targets,
        vec![
            OutboundTarget::Group(entry_gid_v1),
            OutboundTarget::Node(us_id_v1)
        ]
    );
    assert_eq!(
        parsed_v2.default_target,
        Some(OutboundTarget::Group(main_gid_v1))
    );
}

#[test]
fn test_wave1_storage_dialer_scrub_sub_chains_provider_collision_and_disabled_subs() {
    let tmp = tempdir().unwrap();
    let provider = InMemoryKeyProvider::random();
    let vault = SecretVault::from_provider(&provider).unwrap();
    let store = CoreFlowStore::open_with_vault(tmp.path().join("wave1.db"), vault).unwrap();

    // 1. Dangling `node.dial_opts.dialer` scrubbed on target deletion
    let relay = parse_share_link("ss://YWVzLTI1Ni1nY206cHc@relay.edge.net:8388#Relay").unwrap();
    let mut exit = parse_share_link("ss://YWVzLTI1Ni1nY206cHc@exit.edge.net:8388#Exit").unwrap();
    exit.dial_opts.dialer = Some(OutboundTarget::Node(relay.id));
    store
        .upsert_nodes_batch(&[relay.clone(), exit.clone()])
        .unwrap();
    store.delete_node(relay.id).unwrap();
    let loaded_exit = store
        .list_nodes()
        .unwrap()
        .into_iter()
        .find(|n| n.id == exit.id)
        .unwrap();
    assert!(
        loaded_exit.dial_opts.dialer.is_none(),
        "deleting dialer target must scrub dangling dial_opts.dialer"
    );

    // 2. `delete_subscription_with_children(sub_id, true)` deletes `proxy_chains` owned by `sub_id`
    let sub_a = SubscriptionProfile::new("SubA", "https://sub-a.example.net/clash.yaml");
    let sub_b = SubscriptionProfile::new("SubB", "https://sub-b.example.net/clash.yaml");
    store.upsert_subscription(&sub_a).unwrap();
    store.upsert_subscription(&sub_b).unwrap();

    let mut na1 = parse_share_link("ss://YWVzLTI1Ni1nY206cHc@a1.edge.net:8388#A-HK").unwrap();
    na1.source_sub_id = Some(sub_a.id);
    let mut na2 = parse_share_link("ss://YWVzLTI1Ni1nY206cHc@a2.edge.net:8388#A-US").unwrap();
    na2.source_sub_id = Some(sub_a.id);
    store
        .upsert_nodes_batch(&[na1.clone(), na2.clone()])
        .unwrap();

    let mut sub_chain = ProxyChain::new("SubARelay", vec![na1.id, na2.id]);
    sub_chain.source_sub_id = Some(sub_a.id);
    store.upsert_chain(&sub_chain).unwrap();

    // 3. `rule_providers` collision disambiguation across SubA & SubB + RuleSet rewrite
    let mut rp_a = RuleProvider::new(
        "Apple",
        "https://rules-a.example.net/apple.yaml",
        "domain",
        "yaml",
    );
    rp_a.source_sub_id = Some(sub_a.id);
    let mut tr_a = TrafficRule::new(TrafficRuleKind::RuleSet, "Apple", OutboundTarget::Direct);
    tr_a.source_sub_id = Some(sub_a.id);

    let mut rp_b = RuleProvider::new(
        "Apple",
        "https://rules-b.example.net/apple.yaml",
        "domain",
        "yaml",
    );
    rp_b.source_sub_id = Some(sub_b.id);
    let mut tr_b = TrafficRule::new(TrafficRuleKind::RuleSet, "Apple", OutboundTarget::Direct);
    tr_b.source_sub_id = Some(sub_b.id);
    let mut tr_b_compound = TrafficRule::new(
        TrafficRuleKind::LogicalAnd,
        "((RULE-SET,Apple),(NETWORK,tcp))",
        OutboundTarget::Direct,
    );
    tr_b_compound.source_sub_id = Some(sub_b.id);

    store.upsert_rule_provider(&rp_a).unwrap();
    store.upsert_traffic_rule(&tr_a).unwrap();
    store.upsert_rule_provider(&rp_b).unwrap();
    store
        .upsert_traffic_rules_batch(&[tr_b.clone(), tr_b_compound.clone()])
        .unwrap();

    let all_provs = store.list_rule_providers().unwrap();
    assert_eq!(
        all_provs.len(),
        2,
        "colliding subscription providers must both survive"
    );
    let expected_b_name = scoped_rule_provider_name("Apple", sub_b.id);
    assert!(
        all_provs
            .iter()
            .any(|p| p.name == "Apple" && p.source_sub_id == Some(sub_a.id))
    );
    assert!(
        all_provs
            .iter()
            .any(|p| p.name == expected_b_name && p.source_sub_id == Some(sub_b.id))
    );

    let all_rules = store.list_traffic_rules().unwrap();
    assert_eq!(
        all_rules.iter().find(|r| r.id == tr_a.id).unwrap().payload,
        "Apple"
    );
    assert_eq!(
        all_rules.iter().find(|r| r.id == tr_b.id).unwrap().payload,
        expected_b_name
    );
    assert_eq!(
        all_rules
            .iter()
            .find(|r| r.id == tr_b_compound.id)
            .unwrap()
            .payload,
        format!("((RULE-SET,{expected_b_name}),(NETWORK,tcp))")
    );

    // Deleting SubA with children must delete `sub_chain` AND both `na1`/`na2` AND SubA's "Apple" without touching SubB!
    let skipped = store
        .delete_subscription_with_children(sub_a.id, true)
        .unwrap();
    assert!(
        skipped.is_empty(),
        "owned relay chain must be deleted before node check"
    );
    assert!(store.list_chains().unwrap().is_empty());
    assert!(
        store
            .list_rule_providers()
            .unwrap()
            .iter()
            .any(|p| p.name == expected_b_name)
    );

    // 4. `resolve_matching_nodes` scopes dynamic `include_all_nodes` / `filter_regex` to `group.source_sub_id`,
    //    and `without_disabled_subscriptions()` strips disabled subscription entities + `IpcRequest` / `ServiceStatus` helpers.
    let sub1 = SubscriptionProfile::new("S1", "https://s1.example.net");
    let mut sub2 = SubscriptionProfile::new("S2", "https://s2.example.net");
    sub2.enabled = false;
    let mut n_s1 = parse_share_link("ss://YWVzLTI1Ni1nY206cHc@hk1.edge.net:8388#HK-Sub1").unwrap();
    n_s1.source_sub_id = Some(sub1.id);
    let mut n_s2 = parse_share_link("ss://YWVzLTI1Ni1nY206cHc@hk2.edge.net:8388#HK-Sub2").unwrap();
    n_s2.source_sub_id = Some(sub2.id);
    let n_manual =
        parse_share_link("ss://YWVzLTI1Ni1nY206cHc@hk3.edge.net:8388#HK-Manual").unwrap();

    let mut grp_s1 = ProxyGroup::new("S1-Auto", ProxyGroupKind::UrlTest, vec![]);
    grp_s1.include_all_nodes = true;
    grp_s1.source_sub_id = Some(sub1.id);
    assert_eq!(
        grp_s1.resolve_matching_nodes(&[n_s1.clone(), n_s2.clone(), n_manual.clone()]),
        vec![n_s1.id],
        "subscription dynamic group must only match nodes from its own subscription"
    );

    let bundle = UnifiedIrBundle {
        nodes: vec![n_s1.clone(), n_s2.clone(), n_manual.clone()],
        subscriptions: vec![sub1, sub2],
        proxy_groups: vec![grp_s1],
        ..Default::default()
    };
    let active = bundle.without_disabled_subscriptions();
    assert_eq!(active.nodes.len(), 2);
    assert!(active.nodes.iter().all(|n| n.id != n_s2.id));

    let st = ServiceStatus::default();
    assert_eq!(st.config_revision, 0);
    assert!(st.routing_mode.is_none());
    assert!(st.default_outbound.is_none());
    assert!(
        IpcRequest::RefreshRuleProviders {
            providers: vec![],
            mirror_prefix: None,
        }
        .is_client_only()
    );
}

#[test]
fn test_node_dial_options_udp_toggle_clash_singbox_uri_storage_and_wechat_defaults() {
    // 1. Default `NodeDialOptions::udp` is `true` and omitted in public JSON when default
    let default_opts = NodeDialOptions::default();
    assert!(
        default_opts.udp,
        "NodeDialOptions::udp must default to true"
    );
    let vless_default = parse_share_link(
        "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?security=tls&sni=vless.example.com#VLESS-Default",
    )
    .unwrap();
    assert!(vless_default.dial_opts.udp);
    let default_json = serde_json::to_string(&vless_default).unwrap();
    assert!(
        !default_json.contains("\"dial_opts\""),
        "default dial_opts (udp=true) must stay skipped in serialized JSON"
    );

    // 2. Essential WeChat / QQ / Apple Push domains in `DnsConfig::default()` and `SnifferConfig::default()`
    let dns_default = DnsConfig::default();
    for dom in ESSENTIAL_DOMESTIC_FAKE_IP_FILTER {
        assert!(
            dns_default.fake_ip_filter.iter().any(|d| d == dom),
            "DnsConfig::default().fake_ip_filter missing {dom}"
        );
    }
    let sniffer_default = SnifferConfig::default();
    for dom in ESSENTIAL_SNIFF_SKIP_DOMAINS {
        assert!(
            sniffer_default.skip_domains.iter().any(|d| d == dom),
            "SnifferConfig::default().skip_domains missing {dom}"
        );
    }

    // 3. Clash YAML `udp: false` / `udp: true` / omitted + Sub-Store deduplication preservation
    let clash_yaml = r#"
proxies:
  - { name: "SS-TCP-Only", type: ss, server: edge.ikuuu.example, port: 8388, cipher: aes-256-gcm, password: pw, udp: false }
  - { name: "SS-UDP-Enabled", type: ss, server: edge.ikuuu.example, port: 8388, cipher: aes-256-gcm, password: pw, udp: true }
  - { name: "Trojan-Default-UDP", type: trojan, server: tr.ikuuu.example, port: 443, password: pw, skip-cert-verify: true }
proxy-groups:
  - { name: "Proxy", type: select, proxies: ["SS-TCP-Only", "SS-UDP-Enabled", "Trojan-Default-UDP"] }
rules:
  - GEOIP,CN,DIRECT
  - DOMAIN-KEYWORD,.,Proxy
  - MATCH,Proxy
"#;
    let pipe = SubStorePipeline {
        enabled: true,
        deduplicate: true,
        ..Default::default()
    };
    let parsed = parse_subscription_full(clash_yaml, "IkuuuTest", Some(&pipe)).unwrap();
    assert_eq!(
        parsed.nodes.len(),
        3,
        "Sub-Store dedup must keep both udp:false and udp:true nodes on identical endpoint"
    );
    let tcp_only = parsed
        .nodes
        .iter()
        .find(|n| n.name == "SS-TCP-Only")
        .unwrap();
    let udp_on = parsed
        .nodes
        .iter()
        .find(|n| n.name == "SS-UDP-Enabled")
        .unwrap();
    let tr_def = parsed
        .nodes
        .iter()
        .find(|n| n.name == "Trojan-Default-UDP")
        .unwrap();
    assert!(!tcp_only.dial_opts.udp);
    assert!(udp_on.dial_opts.udp);
    assert!(tr_def.dial_opts.udp);

    // 4. sing-box JSON `"network": "tcp"` and `["tcp"]` import into `dial_opts.udp = false`
    let sb_json = r#"{
      "outbounds": [
        { "type": "shadowsocks", "tag": "SB-TCP-Str", "server": "1.1.1.1", "server_port": 8388, "method": "aes-256-gcm", "password": "pw", "network": "tcp" },
        { "type": "vless", "tag": "SB-TCP-Arr", "server": "2.2.2.2", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "network": ["tcp"] },
        { "type": "vless", "tag": "SB-Dual", "server": "3.3.3.3", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555" }
      ]
    }"#;
    let sb_nodes = parse_subscription_payload(sb_json, "SBImport").unwrap();
    assert_eq!(sb_nodes.len(), 3);
    assert!(!sb_nodes[0].dial_opts.udp);
    assert!(!sb_nodes[1].dial_opts.udp);
    assert!(sb_nodes[2].dial_opts.udp);

    // 5. URI share-link + SQLite storage round-trip for `udp = false` (and clean URI when `udp = true`)
    let clean_uri = to_share_link(&vless_default).unwrap();
    assert!(!clean_uri.contains("udp="));

    let mut ss_no_udp = tcp_only.clone();
    ss_no_udp.dial_opts.udp = false;
    let ss_uri = to_share_link(&ss_no_udp).unwrap();
    assert!(ss_uri.contains("udp=0"));
    let ss_reparsed = parse_share_link(&ss_uri).unwrap();
    assert!(!ss_reparsed.dial_opts.udp);

    let mut vm_cfg = VmessConfig::default();
    vm_cfg.uuid = "11111111-2222-3333-4444-555555555555".to_string();
    let mut vmess_no_udp = StandaloneNode::new(
        "VMess-TCP-Only",
        "vm.example.com",
        443,
        ProtocolConfig::Vmess(vm_cfg),
    );
    vmess_no_udp.dial_opts.udp = false;
    let vmess_uri = to_share_link(&vmess_no_udp).unwrap();
    let vmess_reparsed = parse_share_link(&vmess_uri).unwrap();
    assert!(!vmess_reparsed.dial_opts.udp);

    let tmp = tempdir().unwrap();
    let provider = InMemoryKeyProvider::random();
    let vault = SecretVault::from_provider(&provider).unwrap();
    let store = CoreFlowStore::open_with_vault(tmp.path().join("udp.db"), vault).unwrap();
    store.upsert_node(&ss_no_udp).unwrap();
    let loaded = store.list_nodes().unwrap();
    assert_eq!(loaded.len(), 1);
    assert!(!loaded[0].dial_opts.udp);
}
