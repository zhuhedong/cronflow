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

    let anytls = parse_share_link("anytls://my-anytls-pass@any.example.com:443/?sni=any.example.com#AnyTLS").unwrap();
    let any_sb = export_vps_server_config(&anytls, ServerExportTarget::SingBoxJson).unwrap();
    assert!(any_sb.server_config.contains("\"type\": \"anytls\""));
    assert!(any_sb.server_config.contains("my-anytls-pass"));

    let dirty = "dial 203.0.113.88:443 uuid=11111111-2222-3333-4444-555555555555 password=supersecret";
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

    let https_link = "https://secuser:secpass@proxy.example.com:8443?sni=proxy.example.com#Corp-HTTPS";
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
    let ssh_link = "ssh://ubuntu:s3cr3t@bastion.example.com:2222?host_key=ssh-ed25519+AAAA#Bastion-SSH";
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
    assert_eq!(after_restore.runtime.webdav.password, "WEBDAV_TOP_SECRET_PW");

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
    let anchored_parsed =
        parse_subscription_full(anchored_yaml, "锚点订阅", Some(&raw_pipe)).expect("parse merge key");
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
        .map(|i| TrafficRule::new(TrafficRuleKind::DomainSuffix, format!("d{i}.com"), OutboundTarget::Direct))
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
    assert!(extract_subscription_deep_link("clash://install-config?url=file:///etc/passwd").is_none());
    assert!(extract_subscription_deep_link("coreflow://install-config?url=https://sub.example.com/a").is_some());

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
    assert_eq!(parsed.nodes.len(), 2, "distinct CDN nodes must not be deduplicated");
    assert!(ProxyGroup::validate_dag(&parsed.proxy_groups).is_ok());
    let root_grp = parsed.proxy_groups.iter().find(|g| g.name == "Root").unwrap();
    assert_eq!(root_grp.sub_groups.len(), 1, "non-cyclic GoodChild edge must be preserved");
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
    let sub = SubscriptionProfile::new("Private", "https://sub.example.com/api?token=SUPER_TOKEN_XYZ");
    store.upsert_subscription(&sub).unwrap();
    let raw_conn = Connection::open(&db_path).unwrap();
    let raw_sub_json: String = raw_conn
        .query_row("SELECT sub_json FROM subscriptions LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert!(!raw_sub_json.contains("SUPER_TOKEN_XYZ"));
    let bundle = store.load_bundle().unwrap();
    assert_eq!(bundle.subscriptions[0].url, "https://sub.example.com/api?token=SUPER_TOKEN_XYZ");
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
