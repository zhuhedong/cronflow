use std::net::IpAddr;
use std::path::Path;

use base64::{Engine, engine::general_purpose};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::uri::decode_base64_flex;
use crate::{IrError, ProtocolConfig, Result, StandaloneNode, TransportSettings};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerExportTarget {
    SingBoxJson,
    XrayJson,
    Hysteria2Yaml,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityKeypair {
    pub private_key: String,
    pub public_key: String,
}

impl std::fmt::Debug for RealityKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityKeypair")
            .field(
                "private_key",
                &if self.private_key.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("public_key", &self.public_key)
            .finish()
    }
}

impl Drop for RealityKeypair {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerExportBundle {
    pub target: ServerExportTarget,
    pub filename: String,
    pub server_config: String,
    pub docker_compose: String,
    pub systemd_unit: String,
    pub firewall_commands: Vec<String>,
    pub warnings: Vec<String>,
    pub generated_reality_keypair: Option<RealityKeypair>,
}

/// Generates a Curve25519 Reality keypair encoded as unpadded URL-safe Base64 (matching sing-box & xray).
pub fn generate_reality_keypair() -> RealityKeypair {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    RealityKeypair {
        private_key: general_purpose::URL_SAFE_NO_PAD.encode(secret.to_bytes()),
        public_key: general_purpose::URL_SAFE_NO_PAD.encode(public.as_bytes()),
    }
}

fn split_reality_dest(raw: &str, default_port: u16) -> (String, u16) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((host, port_str)) = rest.split_once("]:")
        && let Ok(port) = port_str.trim().parse::<u16>()
        && port > 0
    {
        return (host.trim().to_string(), port);
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_str.trim().parse::<u16>()
        && port > 0
    {
        return (host.trim().to_string(), port);
    }
    (
        trimmed.trim_matches(|c| c == '[' || c == ']').to_string(),
        default_port,
    )
}

fn resolve_tls_cert_and_key_paths(node: &StandaloneNode) -> (String, String) {
    let cert = node
        .reverse_hints
        .tls_cert_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/etc/ssl/certs/fullchain.pem")
        .to_string();
    let key = node
        .reverse_hints
        .tls_key_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/etc/ssl/private/privkey.pem")
        .to_string();
    (cert, key)
}

fn tls_volume_mounts(node: &StandaloneNode, uses_tls_files: bool) -> String {
    if !uses_tls_files {
        return String::new();
    }
    let (cert, key) = resolve_tls_cert_and_key_paths(node);
    let mut dirs: Vec<String> = Vec::new();
    for file_path in [&cert, &key] {
        let dir = Path::new(file_path)
            .parent()
            .and_then(|p| p.to_str())
            .filter(|s| !s.is_empty() && *s != "/")
            .unwrap_or(file_path)
            .to_string();
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    let mut out = String::new();
    for d in dirs {
        out.push_str(&format!("\n      - {d}:{d}:ro"));
    }
    out
}

/// Reverse-generates ready-to-deploy VPS server configuration, Docker Compose, systemd unit, and firewall rules
/// from a standalone client node (plus optional encrypted `ServerReverseHints`).
pub fn export_vps_server_config(
    node: &StandaloneNode,
    target: ServerExportTarget,
) -> Result<ServerExportBundle> {
    let listen_port = node.reverse_hints.listen_port.unwrap_or(node.port);
    let mut warnings = Vec::new();
    let mut generated_reality_keypair = None;
    let mut firewall_commands = Vec::new();

    match target {
        ServerExportTarget::SingBoxJson => {
            let (entry, is_endpoint, is_udp_primary, uses_tls_files) = build_singbox_inbound(
                node,
                listen_port,
                &mut warnings,
                &mut generated_reality_keypair,
                &mut firewall_commands,
            )?;
            let doc = if is_endpoint {
                json!({
                    "log": { "level": "info", "timestamp": true },
                    "endpoints": [entry],
                    "outbounds": [{ "type": "direct", "tag": "direct" }]
                })
            } else {
                json!({
                    "log": { "level": "info", "timestamp": true },
                    "inbounds": [entry],
                    "outbounds": [{ "type": "direct", "tag": "direct" }]
                })
            };
            let server_config = serde_json::to_string_pretty(&doc)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            if is_udp_primary {
                firewall_commands.insert(0, format!("ufw allow {listen_port}/udp"));
            } else {
                firewall_commands.insert(0, format!("ufw allow {listen_port}/tcp"));
            }
            Ok(ServerExportBundle {
                target,
                filename: "sing-box-server.json".to_string(),
                server_config,
                docker_compose: singbox_docker_compose(node, uses_tls_files),
                systemd_unit: singbox_systemd_unit(),
                firewall_commands,
                warnings,
                generated_reality_keypair,
            })
        }
        ServerExportTarget::XrayJson => {
            let (inbound, uses_tls_files, tcp_listen, also_udp) = build_xray_inbound(
                node,
                listen_port,
                &mut warnings,
                &mut generated_reality_keypair,
            )?;
            let doc = json!({
                "log": { "loglevel": "warning" },
                "inbounds": [inbound],
                "outbounds": [{ "protocol": "freedom", "tag": "direct" }]
            });
            let server_config = serde_json::to_string_pretty(&doc)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            if tcp_listen {
                firewall_commands.push(format!("ufw allow {listen_port}/tcp"));
            }
            if also_udp {
                firewall_commands.push(format!("ufw allow {listen_port}/udp"));
            }
            Ok(ServerExportBundle {
                target,
                filename: "xray-server.json".to_string(),
                server_config,
                docker_compose: xray_docker_compose(node, uses_tls_files),
                systemd_unit: xray_systemd_unit(),
                firewall_commands,
                warnings,
                generated_reality_keypair,
            })
        }
        ServerExportTarget::Hysteria2Yaml => match &node.protocol {
            ProtocolConfig::Hysteria2(cfg) => {
                let domain = node
                    .reverse_hints
                    .acme_domain
                    .clone()
                    .or_else(|| cfg.tls.server_name.clone())
                    .unwrap_or_else(|| node.server.clone());
                let domain_is_ip = domain.parse::<IpAddr>().is_ok() || domain.trim().is_empty();

                let mut root = serde_yaml::Mapping::new();
                root.insert(
                    serde_yaml::Value::String("listen".to_string()),
                    serde_yaml::Value::String(format!(":{listen_port}")),
                );

                let uses_tls_files = if domain_is_ip {
                    warnings.push(
                        crate::i18n::tr("当前 Hysteria2 节点未配置有效域名（为 IP 地址），无法通过 ACME 自动签发证书，已切换为静态证书文件配置。", "This Hysteria2 node uses an IP address instead of a domain, so ACME cannot issue a certificate; switched to static certificate files.").to_string(),
                    );
                    let (cert, key) = resolve_tls_cert_and_key_paths(node);
                    let mut tls_map = serde_yaml::Mapping::new();
                    tls_map.insert(
                        serde_yaml::Value::String("cert".to_string()),
                        serde_yaml::Value::String(cert),
                    );
                    tls_map.insert(
                        serde_yaml::Value::String("key".to_string()),
                        serde_yaml::Value::String(key),
                    );
                    root.insert(
                        serde_yaml::Value::String("tls".to_string()),
                        serde_yaml::Value::Mapping(tls_map),
                    );
                    true
                } else {
                    let mut acme_map = serde_yaml::Mapping::new();
                    acme_map.insert(
                        serde_yaml::Value::String("domains".to_string()),
                        serde_yaml::Value::Sequence(vec![serde_yaml::Value::String(
                            domain.clone(),
                        )]),
                    );
                    acme_map.insert(
                        serde_yaml::Value::String("email".to_string()),
                        serde_yaml::Value::String(format!("admin@{domain}")),
                    );
                    root.insert(
                        serde_yaml::Value::String("acme".to_string()),
                        serde_yaml::Value::Mapping(acme_map),
                    );
                    false
                };

                let mut auth_map = serde_yaml::Mapping::new();
                auth_map.insert(
                    serde_yaml::Value::String("type".to_string()),
                    serde_yaml::Value::String("password".to_string()),
                );
                auth_map.insert(
                    serde_yaml::Value::String("password".to_string()),
                    serde_yaml::Value::String(cfg.password.clone()),
                );
                root.insert(
                    serde_yaml::Value::String("auth".to_string()),
                    serde_yaml::Value::Mapping(auth_map),
                );

                if cfg.up_mbps.is_some() || cfg.down_mbps.is_some() {
                    let mut bw_map = serde_yaml::Mapping::new();
                    if let Some(up) = cfg.up_mbps {
                        bw_map.insert(
                            serde_yaml::Value::String("up".to_string()),
                            serde_yaml::Value::String(format!("{up} mbps")),
                        );
                    }
                    if let Some(down) = cfg.down_mbps {
                        bw_map.insert(
                            serde_yaml::Value::String("down".to_string()),
                            serde_yaml::Value::String(format!("{down} mbps")),
                        );
                    }
                    root.insert(
                        serde_yaml::Value::String("bandwidth".to_string()),
                        serde_yaml::Value::Mapping(bw_map),
                    );
                }

                if let Some(obfs) = &cfg.obfs {
                    let mut obfs_map = serde_yaml::Mapping::new();
                    obfs_map.insert(
                        serde_yaml::Value::String("type".to_string()),
                        serde_yaml::Value::String(obfs.obfs_type.clone()),
                    );
                    let mut sal_map = serde_yaml::Mapping::new();
                    sal_map.insert(
                        serde_yaml::Value::String("password".to_string()),
                        serde_yaml::Value::String(obfs.password.clone()),
                    );
                    obfs_map.insert(
                        serde_yaml::Value::String("salamander".to_string()),
                        serde_yaml::Value::Mapping(sal_map),
                    );
                    root.insert(
                        serde_yaml::Value::String("obfs".to_string()),
                        serde_yaml::Value::Mapping(obfs_map),
                    );
                }

                let mut proxy_map = serde_yaml::Mapping::new();
                proxy_map.insert(
                    serde_yaml::Value::String("url".to_string()),
                    serde_yaml::Value::String("https://news.ycombinator.com/".to_string()),
                );
                proxy_map.insert(
                    serde_yaml::Value::String("rewriteHost".to_string()),
                    serde_yaml::Value::Bool(true),
                );
                let mut masq_map = serde_yaml::Mapping::new();
                masq_map.insert(
                    serde_yaml::Value::String("type".to_string()),
                    serde_yaml::Value::String("proxy".to_string()),
                );
                masq_map.insert(
                    serde_yaml::Value::String("proxy".to_string()),
                    serde_yaml::Value::Mapping(proxy_map),
                );
                root.insert(
                    serde_yaml::Value::String("masquerade".to_string()),
                    serde_yaml::Value::Mapping(masq_map),
                );

                let yaml = serde_yaml::to_string(&serde_yaml::Value::Mapping(root))
                    .map_err(|e| IrError::Serialization(e.to_string()))?;

                firewall_commands.push(format!("ufw allow {listen_port}/udp"));
                if let Some(hop) = &cfg.port_hopping {
                    firewall_commands.extend(port_hopping_redirect_commands(
                        hop.start_port,
                        hop.end_port,
                        listen_port,
                    ));
                    firewall_commands.push(format!(
                        "nft add rule inet nat prerouting udp dport {}-{} redirect to :{listen_port}",
                        hop.start_port, hop.end_port
                    ));
                }
                Ok(ServerExportBundle {
                    target,
                    filename: "hysteria2-server.yaml".to_string(),
                    server_config: yaml,
                    docker_compose: hysteria2_docker_compose(node, uses_tls_files),
                    systemd_unit: hysteria2_systemd_unit(),
                    firewall_commands,
                    warnings,
                    generated_reality_keypair: None,
                })
            }
            _ => Err(IrError::Unsupported(
                crate::i18n::tr(
                    "Hysteria2 YAML 导出仅适用于 Hysteria2 节点",
                    "Hysteria2 YAML export only applies to Hysteria2 nodes",
                )
                .to_string(),
            )),
        },
    }
}

fn build_singbox_inbound(
    node: &StandaloneNode,
    listen_port: u16,
    warnings: &mut Vec<String>,
    generated_kp: &mut Option<RealityKeypair>,
    firewall_commands: &mut Vec<String>,
) -> Result<(serde_json::Value, bool, bool, bool)> {
    match &node.protocol {
        ProtocolConfig::Vless(cfg) => {
            let mut tls = json!({ "enabled": cfg.tls.enabled });
            let mut uses_tls_files = false;
            if let Some(reality) = &cfg.tls.reality {
                let private_key = match &node.reverse_hints.reality_private_key {
                    Some(pk) if !pk.is_empty() => pk.clone(),
                    _ => {
                        let kp = generate_reality_keypair();
                        warnings.push(crate::i18n::tr("节点未保存 Reality 私钥，已现场生成一对新密钥，请同步更新客户端公钥。", "The node has no saved Reality private key; a new key pair was generated, so update the client public key.").to_string());
                        let pk = kp.private_key.clone();
                        *generated_kp = Some(kp);
                        pk
                    }
                };
                let (handshake_host, handshake_port) = match node
                    .reverse_hints
                    .reality_handshake_dest
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw_dest) => split_reality_dest(raw_dest, 443),
                    None => {
                        let default_sni = cfg
                            .tls
                            .server_name
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("www.microsoft.com");
                        split_reality_dest(default_sni, 443)
                    }
                };
                let sni = cfg
                    .tls
                    .server_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| split_reality_dest(s, 443).0)
                    .unwrap_or_else(|| handshake_host.clone());
                tls = json!({
                    "enabled": true,
                    "server_name": sni,
                    "reality": {
                        "enabled": true,
                        "handshake": { "server": handshake_host, "server_port": handshake_port },
                        "private_key": private_key,
                        "short_id": [if reality.short_id.is_empty() { "" } else { reality.short_id.as_str() }]
                    }
                });
            } else if cfg.tls.enabled {
                tls = build_standard_server_tls(node, cfg.tls.server_name.as_deref());
                uses_tls_files = true;
            }
            let mut inbound = json!({
                "type": "vless",
                "tag": "vless-in",
                "listen": "::",
                "listen_port": listen_port,
                "users": [{
                    "uuid": cfg.uuid,
                    "flow": cfg.flow.clone().unwrap_or_default()
                }],
                "tls": tls
            });
            if let Some(transport) = build_singbox_transport(&cfg.transport, warnings) {
                inbound["transport"] = transport;
            }
            Ok((inbound, false, false, uses_tls_files))
        }
        ProtocolConfig::Hysteria2(cfg) => {
            let mut inbound = json!({
                "type": "hysteria2",
                "tag": "hy2-in",
                "listen": "::",
                "listen_port": listen_port,
                "users": [{ "password": cfg.password }],
                "tls": build_standard_server_tls(node, cfg.tls.server_name.as_deref())
            });
            if let Some(up) = cfg.up_mbps {
                inbound["up_mbps"] = json!(up);
            }
            if let Some(down) = cfg.down_mbps {
                inbound["down_mbps"] = json!(down);
            }
            if let Some(obfs) = &cfg.obfs {
                inbound["obfs"] = json!({
                    "type": obfs.obfs_type,
                    "password": obfs.password
                });
            }
            if let Some(hop) = &cfg.port_hopping {
                firewall_commands.extend(port_hopping_redirect_commands(
                    hop.start_port,
                    hop.end_port,
                    listen_port,
                ));
            }
            Ok((inbound, false, true, true))
        }
        ProtocolConfig::TuicV5(cfg) => {
            let mut inbound = json!({
                "type": "tuic",
                "tag": "tuic-in",
                "listen": "::",
                "listen_port": listen_port,
                "users": [{
                    "uuid": cfg.uuid,
                    "password": cfg.password
                }],
                "congestion_control": cfg.congestion_control,
                "tls": build_standard_server_tls(node, cfg.tls.server_name.as_deref())
            });
            if cfg.zero_rtt {
                inbound["zero_rtt_handshake"] = json!(true);
            }
            Ok((inbound, false, true, true))
        }
        ProtocolConfig::AnyTls(cfg) => {
            let inbound = json!({
                "type": "anytls",
                "tag": "anytls-in",
                "listen": "::",
                "listen_port": listen_port,
                "users": [{
                    "name": "coreflow",
                    "password": cfg.password
                }],
                "tls": build_standard_server_tls(node, cfg.tls.server_name.as_deref())
            });
            Ok((inbound, false, false, true))
        }
        ProtocolConfig::Shadowsocks(cfg) => {
            if let Some(plugin) = &cfg.plugin
                && !plugin.trim().is_empty()
            {
                warnings.push(crate::trf!(
                    "节点配置了 SIP003 插件 ({plugin})，sing-box 服务端模板未自动集成外置插件进程，请在服务端单独部署对应插件。",
"The node uses the SIP003 plugin ({plugin}); the sing-box server template does not run external plugins, so deploy the plugin on the server separately."
                ));
            }
            let inbound = json!({
                "type": "shadowsocks",
                "tag": "ss-in",
                "listen": "::",
                "listen_port": listen_port,
                "method": cfg.method,
                "password": cfg.password
            });
            firewall_commands.push(format!("ufw allow {listen_port}/udp"));
            Ok((inbound, false, false, false))
        }
        ProtocolConfig::WireGuard(cfg) => {
            let server_priv = node
                .reverse_hints
                .wireguard_server_private_key
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    warnings.push(crate::i18n::tr("未填写 WireGuard 服务端私钥，已使用占位符 <SERVER_PRIVATE_KEY>。", "No WireGuard server private key was given; using the placeholder <SERVER_PRIVATE_KEY>.").to_string());
                    "<SERVER_PRIVATE_KEY>".to_string()
                });
            let client_pub = derive_wireguard_public_key(&cfg.private_key).unwrap_or_else(|| {
                warnings.push(
                    crate::i18n::tr("客户端 WireGuard 私钥不是标准 32 字节 Base64，已使用占位符 <CLIENT_DERIVED_PUBLIC_KEY>。", "The client WireGuard private key is not 32-byte Base64; using the placeholder <CLIENT_DERIVED_PUBLIC_KEY>.").to_string(),
                );
                "<CLIENT_DERIVED_PUBLIC_KEY>".to_string()
            });
            let server_addrs = derive_wg_server_addresses(&cfg.local_addresses);
            let mut peer = json!({
                "public_key": client_pub,
                "allowed_ips": cfg.local_addresses
            });
            if let Some(psk) = &cfg.preshared_key
                && !psk.is_empty()
            {
                peer["pre_shared_key"] = json!(psk);
            }
            let endpoint = json!({
                "type": "wireguard",
                "tag": "wg-ep",
                "listen_port": listen_port,
                "address": server_addrs,
                "private_key": server_priv,
                "peers": [peer]
            });
            Ok((endpoint, true, true, false))
        }
        ProtocolConfig::Trojan(cfg) => {
            let mut inbound = json!({
                "type": "trojan",
                "tag": "trojan-in",
                "listen": "::",
                "listen_port": listen_port,
                "users": [{ "password": cfg.password }],
                "tls": build_standard_server_tls(node, cfg.tls.server_name.as_deref())
            });
            if let Some(transport) = build_singbox_transport(&cfg.transport, warnings) {
                inbound["transport"] = transport;
            }
            Ok((inbound, false, false, true))
        }
        ProtocolConfig::Socks5(cfg) => {
            if cfg.tls.as_ref().is_some_and(|t| t.enabled) {
                warnings.push(
                    crate::i18n::tr("sing-box 的 socks 入站不支持原生 TLS 封装，已生成明文 SOCKS5 配置；如需服务端 TLS，请改用 Xray 模板导出或前置 Caddy/Nginx TLS 反代。", "sing-box socks inbounds cannot wrap TLS, so a plaintext SOCKS5 config was generated; for server-side TLS use the Xray template or put a Caddy/Nginx TLS proxy in front.").to_string(),
                );
            }
            let mut inbound = json!({
                "type": "socks",
                "tag": "socks-in",
                "listen": "::",
                "listen_port": listen_port
            });
            if let (Some(u), Some(p)) = (&cfg.username, &cfg.password) {
                inbound["users"] = json!([{ "username": u, "password": p }]);
            }
            Ok((inbound, false, false, false))
        }
        ProtocolConfig::Vmess(cfg) => {
            let mut inbound = json!({
                "type": "vmess",
                "tag": "vmess-in",
                "listen": "::",
                "listen_port": listen_port,
                "users": [{
                    "uuid": cfg.uuid,
                    "alterId": cfg.alter_id
                }]
            });
            let uses_tls_files = if cfg.tls.reality.is_some() {
                warnings.push(
                    crate::i18n::tr("sing-box VMess 入站不建议使用 Reality，已回退为常规 TLS 证书配置；如需 VMess+Reality 请使用 Xray 模板导出。", "Reality is not recommended for sing-box VMess inbounds, so a regular TLS certificate config was generated; use the Xray template for VMess+Reality.").to_string(),
                );
                inbound["tls"] = build_standard_server_tls(node, cfg.tls.server_name.as_deref());
                true
            } else if cfg.tls.enabled {
                inbound["tls"] = build_standard_server_tls(node, cfg.tls.server_name.as_deref());
                true
            } else {
                false
            };
            if let Some(transport) = build_singbox_transport(&cfg.transport, warnings) {
                inbound["transport"] = transport;
            }
            Ok((inbound, false, false, uses_tls_files))
        }
        ProtocolConfig::HttpProxy(cfg) => {
            let mut inbound = json!({
                "type": "http",
                "tag": "http-in",
                "listen": "::",
                "listen_port": listen_port
            });
            if let (Some(u), Some(p)) = (&cfg.username, &cfg.password)
                && !u.is_empty()
            {
                inbound["users"] = json!([{ "username": u, "password": p }]);
            }
            let uses_tls_files = if cfg.tls.enabled {
                inbound["tls"] = build_standard_server_tls(node, cfg.tls.server_name.as_deref());
                true
            } else {
                false
            };
            Ok((inbound, false, false, uses_tls_files))
        }
        ProtocolConfig::Hysteria(cfg) => {
            if !cfg.protocol.trim().is_empty() && !cfg.protocol.eq_ignore_ascii_case("udp") {
                warnings.push(crate::trf!(
                    "Hysteria v1 节点设置了传输协议 `{}`，sing-box 服务端仅支持标准 UDP 模式。",
"The Hysteria v1 node sets transport `{}`; the sing-box server only supports plain UDP.",
                    cfg.protocol
                ));
            }
            let mut inbound = json!({
                "type": "hysteria",
                "tag": "hy1-in",
                "listen": "::",
                "listen_port": listen_port,
                "up_mbps": cfg.up_mbps.unwrap_or(50),
                "down_mbps": cfg.down_mbps.unwrap_or(200),
                "users": [{ "auth_str": cfg.auth_str }],
                "tls": build_standard_server_tls(node, cfg.tls.server_name.as_deref())
            });
            if let Some(obfs) = &cfg.obfs
                && !obfs.is_empty()
            {
                inbound["obfs"] = json!(obfs);
            }
            Ok((inbound, false, true, true))
        }
        ProtocolConfig::Ssh(_) => Err(IrError::Unsupported(
            crate::i18n::tr("SSH 节点不支持代理服务端配置反向导出，请直接使用系统 OpenSSH (sshd) 配置", "SSH nodes cannot be exported as proxy server configs; configure the system OpenSSH server (sshd) instead").to_string(),
        )),
        ProtocolConfig::Ssr(_) | ProtocolConfig::Snell(_) | ProtocolConfig::Mieru(_) => {
            Err(IrError::Unsupported(
                crate::i18n::tr("SSR / Snell / Mieru 属于专有或历史服务端协议，sing-box 服务端不支持反向导出，建议使用 VLESS Reality 或 Hysteria2", "SSR / Snell / Mieru are proprietary or legacy server protocols that the sing-box server cannot export; use VLESS Reality or Hysteria2").to_string(),
            ))
        }
    }
}

fn derive_wireguard_public_key(priv_b64: &str) -> Option<String> {
    let bytes = decode_base64_flex(priv_b64).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    let secret = StaticSecret::from(arr);
    let public = PublicKey::from(&secret);
    Some(general_purpose::STANDARD.encode(public.as_bytes()))
}

fn derive_wg_server_addresses(client_addrs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in client_addrs {
        let ip_part = raw.split('/').next().unwrap_or("").trim();
        if let Ok(ip) = ip_part.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    let o = v4.octets();
                    let host_octet = if o[3] == 1 { 254 } else { 1 };
                    let candidate = format!("{}.{}.{}.{host_octet}/24", o[0], o[1], o[2]);
                    if !out.contains(&candidate) {
                        out.push(candidate);
                    }
                }
                IpAddr::V6(v6) => {
                    let mut segs = v6.segments();
                    segs[7] = if segs[7] == 1 { 2 } else { 1 };
                    let srv_v6 = std::net::Ipv6Addr::from(segs);
                    let candidate = format!("{srv_v6}/64");
                    if !out.contains(&candidate) {
                        out.push(candidate);
                    }
                }
            }
        }
    }
    if out.is_empty() {
        out.push("10.0.0.1/24".to_string());
    }
    out
}

fn build_xray_reality_settings(
    node: &StandaloneNode,
    sni_opt: Option<&str>,
    reality: &crate::RealityConfig,
    warnings: &mut Vec<String>,
    generated_kp: &mut Option<RealityKeypair>,
) -> serde_json::Value {
    let private_key = match &node.reverse_hints.reality_private_key {
        Some(pk) if !pk.is_empty() => pk.clone(),
        _ => {
            let kp = generate_reality_keypair();
            warnings.push(
                crate::i18n::tr(
                    "已现场生成新 Reality 密钥对，请同步客户端公钥。",
                    "Generated a new Reality key pair; update the client public key.",
                )
                .to_string(),
            );
            let pk = kp.private_key.clone();
            *generated_kp = Some(kp);
            pk
        }
    };
    let sni = sni_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("www.microsoft.com")
        .to_string();
    let dest_raw = node
        .reverse_hints
        .reality_handshake_dest
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| sni.clone());
    let (dest_host, dest_port) = split_reality_dest(&dest_raw, 443);
    let dest = if dest_host.contains(':') {
        format!("[{dest_host}]:{dest_port}")
    } else {
        format!("{dest_host}:{dest_port}")
    }
    .to_string();
    let mut server_names = vec![sni];
    if !dest_host.is_empty() && !server_names.iter().any(|n| n == &dest_host) {
        server_names.push(dest_host);
    }
    json!({
        "dest": dest,
        "serverNames": server_names,
        "privateKey": private_key,
        "shortIds": [reality.short_id]
    })
}

fn build_xray_inbound(
    node: &StandaloneNode,
    listen_port: u16,
    warnings: &mut Vec<String>,
    generated_kp: &mut Option<RealityKeypair>,
) -> Result<(serde_json::Value, bool, bool, bool)> {
    let (cert_path, key_path) = resolve_tls_cert_and_key_paths(node);
    match &node.protocol {
        ProtocolConfig::Vless(cfg) => {
            let mut stream = json!({ "network": xray_network_name(&cfg.transport) });
            apply_xray_transport(&mut stream, &cfg.transport);
            let mut uses_tls_files = false;
            if let Some(reality) = &cfg.tls.reality {
                stream["security"] = json!("reality");
                stream["realitySettings"] = build_xray_reality_settings(
                    node,
                    cfg.tls.server_name.as_deref(),
                    reality,
                    warnings,
                    generated_kp,
                );
            } else if cfg.tls.enabled {
                stream["security"] = json!("tls");
                stream["tlsSettings"] = json!({
                    "certificates": [{
                        "certificateFile": cert_path,
                        "keyFile": key_path
                    }]
                });
                uses_tls_files = true;
            }
            Ok((
                json!({
                    "listen": "0.0.0.0",
                    "port": listen_port,
                    "protocol": "vless",
                    "settings": {
                        "clients": [{
                            "id": cfg.uuid,
                            "flow": cfg.flow.clone().unwrap_or_default()
                        }],
                        "decryption": "none"
                    },
                    "streamSettings": stream
                }),
                uses_tls_files,
                true,
                false,
            ))
        }
        ProtocolConfig::Shadowsocks(cfg) => {
            if let Some(plugin) = &cfg.plugin
                && !plugin.trim().is_empty()
            {
                warnings.push(crate::trf!(
                    "节点配置了 SIP003 插件 ({plugin})，Xray-core 服务端模板未自动集成外置插件进程，请在服务端单独部署对应插件。",
"The node uses the SIP003 plugin ({plugin}); the Xray-core server template does not run external plugins, so deploy the plugin on the server separately."
                ));
            }
            Ok((
                json!({
                    "listen": "0.0.0.0",
                    "port": listen_port,
                    "protocol": "shadowsocks",
                    "settings": {
                        "method": cfg.method,
                        "password": cfg.password,
                        "network": "tcp,udp"
                    }
                }),
                false,
                true,
                true,
            ))
        }
        ProtocolConfig::WireGuard(cfg) => {
            let server_priv = node
                .reverse_hints
                .wireguard_server_private_key
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    warnings.push(
                        crate::i18n::tr("未填写 WireGuard 服务端私钥，已使用占位符 <SERVER_PRIVATE_KEY>。", "No WireGuard server private key was given; using the placeholder <SERVER_PRIVATE_KEY>.")
                            .to_string(),
                    );
                    "<SERVER_PRIVATE_KEY>".to_string()
                });
            let client_pub = derive_wireguard_public_key(&cfg.private_key).unwrap_or_else(|| {
                warnings.push(
                    crate::i18n::tr("客户端 WireGuard 私钥不是标准 32 字节 Base64，已使用占位符 <CLIENT_DERIVED_PUBLIC_KEY>。", "The client WireGuard private key is not 32-byte Base64; using the placeholder <CLIENT_DERIVED_PUBLIC_KEY>.")
                        .to_string(),
                );
                "<CLIENT_DERIVED_PUBLIC_KEY>".to_string()
            });
            let server_addrs = derive_wg_server_addresses(&cfg.local_addresses);
            let mut peer = json!({
                "publicKey": client_pub,
                "allowedIPs": cfg.local_addresses
            });
            if let Some(psk) = &cfg.preshared_key
                && !psk.is_empty()
            {
                peer["preSharedKey"] = json!(psk);
            }
            let mut settings = json!({
                "secretKey": server_priv,
                "address": server_addrs,
                "mtu": cfg.mtu,
                "peers": [peer]
            });
            if let Some(res) = cfg.reserved {
                settings["reserved"] = json!([res[0], res[1], res[2]]);
            }
            Ok((
                json!({
                    "listen": "0.0.0.0",
                    "port": listen_port,
                    "protocol": "wireguard",
                    "settings": settings
                }),
                false,
                false,
                true,
            ))
        }
        ProtocolConfig::Trojan(cfg) => {
            let mut stream = json!({
                "network": xray_network_name(&cfg.transport)
            });
            apply_xray_transport(&mut stream, &cfg.transport);
            let mut uses_tls_files = false;
            if let Some(reality) = &cfg.tls.reality {
                stream["security"] = json!("reality");
                stream["realitySettings"] = build_xray_reality_settings(
                    node,
                    cfg.tls.server_name.as_deref(),
                    reality,
                    warnings,
                    generated_kp,
                );
            } else {
                stream["security"] = json!("tls");
                stream["tlsSettings"] = json!({
                    "certificates": [{
                        "certificateFile": cert_path,
                        "keyFile": key_path
                    }]
                });
                uses_tls_files = true;
            }
            Ok((
                json!({
                    "listen": "0.0.0.0",
                    "port": listen_port,
                    "protocol": "trojan",
                    "settings": { "clients": [{ "password": cfg.password }] },
                    "streamSettings": stream
                }),
                uses_tls_files,
                true,
                false,
            ))
        }
        ProtocolConfig::Socks5(cfg) => {
            let mut settings = json!({ "udp": true });
            if let (Some(u), Some(p)) = (&cfg.username, &cfg.password) {
                settings["auth"] = json!("password");
                settings["accounts"] = json!([{ "user": u, "pass": p }]);
            } else {
                settings["auth"] = json!("noauth");
            }
            let mut inbound = json!({
                "listen": "0.0.0.0",
                "port": listen_port,
                "protocol": "socks",
                "settings": settings
            });
            let mut uses_tls_files = false;
            if cfg.tls.as_ref().is_some_and(|t| t.enabled) {
                inbound["streamSettings"] = json!({
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                });
                uses_tls_files = true;
            }
            Ok((inbound, uses_tls_files, true, true))
        }
        ProtocolConfig::Vmess(cfg) => {
            let mut stream = json!({ "network": xray_network_name(&cfg.transport) });
            apply_xray_transport(&mut stream, &cfg.transport);
            let mut uses_tls_files = false;
            if let Some(reality) = &cfg.tls.reality {
                stream["security"] = json!("reality");
                stream["realitySettings"] = build_xray_reality_settings(
                    node,
                    cfg.tls.server_name.as_deref(),
                    reality,
                    warnings,
                    generated_kp,
                );
            } else if cfg.tls.enabled {
                stream["security"] = json!("tls");
                stream["tlsSettings"] = json!({
                    "certificates": [{
                        "certificateFile": cert_path,
                        "keyFile": key_path
                    }]
                });
                uses_tls_files = true;
            }
            Ok((
                json!({
                    "listen": "0.0.0.0",
                    "port": listen_port,
                    "protocol": "vmess",
                    "settings": {
                        "clients": [{
                            "id": cfg.uuid,
                            "alterId": cfg.alter_id
                        }]
                    },
                    "streamSettings": stream
                }),
                uses_tls_files,
                true,
                false,
            ))
        }
        ProtocolConfig::HttpProxy(cfg) => {
            let mut settings = json!({});
            if let (Some(u), Some(p)) = (&cfg.username, &cfg.password)
                && !u.is_empty()
            {
                settings["accounts"] = json!([{ "user": u, "pass": p }]);
            }
            let mut inbound = json!({
                "listen": "0.0.0.0",
                "port": listen_port,
                "protocol": "http",
                "settings": settings
            });
            let mut uses_tls_files = false;
            if cfg.tls.enabled {
                inbound["streamSettings"] = json!({
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{
                            "certificateFile": cert_path,
                            "keyFile": key_path
                        }]
                    }
                });
                uses_tls_files = true;
            }
            Ok((inbound, uses_tls_files, true, false))
        }
        ProtocolConfig::Ssh(_) => Err(IrError::Unsupported(
            crate::i18n::tr("SSH 节点不支持 Xray-core 服务端配置反向导出，请直接使用系统 OpenSSH (sshd) 配置", "SSH nodes cannot be exported as Xray-core server configs; configure the system OpenSSH server (sshd) instead").to_string(),
        )),
        ProtocolConfig::Hysteria2(_) | ProtocolConfig::TuicV5(_) | ProtocolConfig::AnyTls(_) => Err(IrError::Unsupported(
            crate::i18n::tr("Xray-core 服务端不支持 Hysteria2 / TUIC v5 / AnyTLS，请改用 sing-box 或 Hysteria2 模板导出", "The Xray-core server does not support Hysteria2 / TUIC v5 / AnyTLS; export with the sing-box or Hysteria2 template").to_string(),
        )),
        ProtocolConfig::Ssr(_)
        | ProtocolConfig::Snell(_)
        | ProtocolConfig::Hysteria(_)
        | ProtocolConfig::Mieru(_) => Err(IrError::Unsupported(
            crate::i18n::tr("Xray-core 服务端不支持 SSR / Snell / Hysteria v1 / Mieru 导出", "The Xray-core server cannot export SSR / Snell / Hysteria v1 / Mieru").to_string(),
        )),
    }
}

fn apply_xray_transport(stream: &mut serde_json::Value, transport: &TransportSettings) {
    match transport {
        TransportSettings::Tcp => {}
        TransportSettings::Ws { path, host } => {
            let mut ws = json!({ "path": path });
            if let Some(h) = host
                && !h.is_empty()
            {
                ws["host"] = json!(h);
            }
            stream["wsSettings"] = ws;
        }
        TransportSettings::Grpc { service_name } => {
            stream["grpcSettings"] = json!({ "serviceName": service_name });
        }
        TransportSettings::HttpUpgrade { path, host } => {
            let mut hu = json!({ "path": path });
            if let Some(h) = host
                && !h.is_empty()
            {
                hu["host"] = json!(h);
            }
            stream["httpupgradeSettings"] = hu;
        }
        TransportSettings::Xhttp { path, host, mode } => {
            let mut xh = json!({ "path": path });
            if let Some(h) = host
                && !h.is_empty()
            {
                xh["host"] = json!(h);
            }
            if let Some(m) = mode
                && !m.is_empty()
            {
                xh["mode"] = json!(m);
            }
            stream["xhttpSettings"] = xh;
        }
    }
}

fn build_standard_server_tls(node: &StandaloneNode, sni: Option<&str>) -> serde_json::Value {
    let (cert, key) = resolve_tls_cert_and_key_paths(node);
    let mut tls = json!({
        "enabled": true,
        "certificate_path": cert,
        "key_path": key
    });
    if let Some(domain) = node.reverse_hints.acme_domain.as_deref().or(sni) {
        tls["server_name"] = json!(domain);
    }
    tls
}

fn build_singbox_transport(
    transport: &TransportSettings,
    warnings: &mut Vec<String>,
) -> Option<serde_json::Value> {
    match transport {
        TransportSettings::Tcp => None,
        TransportSettings::Ws { path, host } => {
            let mut obj = json!({ "type": "ws", "path": path });
            if let Some(h) = host {
                obj["headers"] = json!({ "Host": h });
            }
            Some(obj)
        }
        TransportSettings::Grpc { service_name } => {
            Some(json!({ "type": "grpc", "service_name": service_name }))
        }
        TransportSettings::HttpUpgrade { path, host } => {
            let mut obj = json!({ "type": "httpupgrade", "path": path });
            if let Some(h) = host {
                obj["host"] = json!(h);
            }
            Some(obj)
        }
        TransportSettings::Xhttp { path, host, .. } => {
            warnings.push(
                crate::i18n::tr("sing-box 不支持原生 XHTTP / SplitHTTP 传输层，已降级生成 HTTP/2 (`type: http`) 配置；如需原生 XHTTP 服务端请改用 Xray 模板导出。", "sing-box has no native XHTTP / SplitHTTP transport, so an HTTP/2 (`type: http`) config was generated; use the Xray template for a native XHTTP server.").to_string(),
            );
            let mut obj = json!({ "type": "http", "path": path });
            if let Some(h) = host {
                obj["host"] = json!([h]);
            }
            Some(obj)
        }
    }
}

fn xray_network_name(transport: &TransportSettings) -> &'static str {
    match transport {
        TransportSettings::Tcp => "tcp",
        TransportSettings::Ws { .. } => "ws",
        TransportSettings::Grpc { .. } => "grpc",
        TransportSettings::HttpUpgrade { .. } => "httpupgrade",
        TransportSettings::Xhttp { .. } => "xhttp",
    }
}

fn singbox_docker_compose(node: &StandaloneNode, uses_tls_files: bool) -> String {
    let tls_vols = tls_volume_mounts(node, uses_tls_files);
    format!(
        r#"services:
  sing-box:
    image: ghcr.io/sagernet/sing-box:latest
    container_name: coreflow-sing-box
    restart: unless-stopped
    network_mode: host
    volumes:
      - ./sing-box-server.json:/etc/sing-box/config.json:ro{tls_vols}
    command: ["run", "-c", "/etc/sing-box/config.json"]
"#
    )
}

fn singbox_systemd_unit() -> String {
    r#"[Unit]
Description=sing-box proxy server (CoreFlow Export)
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
"#
    .to_string()
}

fn xray_docker_compose(node: &StandaloneNode, uses_tls_files: bool) -> String {
    let tls_vols = tls_volume_mounts(node, uses_tls_files);
    format!(
        r#"services:
  xray:
    image: ghcr.io/xtls/xray-core:latest
    container_name: coreflow-xray
    restart: unless-stopped
    network_mode: host
    volumes:
      - ./xray-server.json:/etc/xray/config.json:ro{tls_vols}
    command: ["run", "-c", "/etc/xray/config.json"]
"#
    )
}

fn xray_systemd_unit() -> String {
    r#"[Unit]
Description=Xray-core proxy server (CoreFlow Export)
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/xray run -c /etc/xray/config.json
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
"#
    .to_string()
}

fn hysteria2_docker_compose(node: &StandaloneNode, uses_tls_files: bool) -> String {
    let tls_vols = tls_volume_mounts(node, uses_tls_files);
    format!(
        r#"services:
  hysteria2:
    image: tobyxdd/hysteria:latest
    container_name: coreflow-hysteria2
    restart: unless-stopped
    network_mode: host
    volumes:
      - ./hysteria2-server.yaml:/etc/hysteria/server.yaml:ro{tls_vols}
    command: ["server", "-c", "/etc/hysteria/server.yaml"]
"#
    )
}

fn hysteria2_systemd_unit() -> String {
    r#"[Unit]
Description=Hysteria2 server (CoreFlow Export)
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/hysteria server -c /etc/hysteria/server.yaml
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
"#
    .to_string()
}

/// IPv4 + IPv6 `REDIRECT` rules for UDP port hopping, bound to the VPS default-route interface
/// detected when the command runs (cloud images name it `ens3`, `enp1s0`, `venet0`, ... rather
/// than `eth0`).
fn port_hopping_redirect_commands(start: u16, end: u16, listen_port: u16) -> Vec<String> {
    const DEV_AWK: &str = "awk '{for(i=1;i<NF;i++) if($i==\"dev\"){print $(i+1); exit}}'";
    vec![
        format!(
            "iptables -t nat -A PREROUTING -i \"$(ip -o -4 route show to default | {DEV_AWK})\" -p udp --dport {start}:{end} -j REDIRECT --to-ports {listen_port}"
        ),
        format!(
            "ip6tables -t nat -A PREROUTING -i \"$(ip -o -6 route show to default | {DEV_AWK})\" -p udp --dport {start}:{end} -j REDIRECT --to-ports {listen_port}"
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_hopping_rules_detect_the_default_interface() {
        let cmds = port_hopping_redirect_commands(20000, 50000, 443);
        assert_eq!(cmds.len(), 2);
        for cmd in &cmds {
            assert!(!cmd.contains("eth0"));
            assert!(cmd.contains("--dport 20000:50000 -j REDIRECT --to-ports 443"));
            #[cfg(unix)]
            {
                let status = std::process::Command::new("sh")
                    .args(["-n", "-c", cmd])
                    .status()
                    .unwrap();
                assert!(status.success(), "invalid shell syntax: {cmd}");
            }
        }
        assert!(cmds[1].starts_with("ip6tables"));
    }
}
