use std::collections::HashMap;

use base64::{Engine, engine::general_purpose};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use url::Url;

/// RFC 3986 unreserved characters are left unescaped; everything else (including `+`, `/`, ` `, `&`, `=`) is percent-encoded.
const URI_COMPONENT_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const MAX_BATCH_INPUT_BYTES: usize = 16 * 1024 * 1024;

use crate::{
    AnyTlsConfig, HttpProxyConfig, Hysteria1Config, Hysteria2Config, Hysteria2Obfs, IrError,
    MieruConfig, NodeDialOptions, PortHopping, ProtocolConfig, RealityConfig, Result,
    ShadowsocksConfig, SnellConfig, Socks5Config, SshConfig, SsrConfig, StandaloneNode,
    TlsSettings, TransportSettings, TrojanConfig, TuicV5Config, VlessConfig, VmessConfig,
    WireGuardConfig,
};

/// Extracts the target subscription URL from `clash://install-config?url=...`,
/// `clashmeta://install-config?url=...`, `flclash://install-config?url=...`, or
/// `coreflow://install-config?url=...` deep links using RFC 3986 percent-decoding (preserving `+`),
/// ensuring the inner URL is `http://` or `https://`.
pub fn extract_subscription_deep_link(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let url = Url::parse(trimmed).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    if !matches!(
        scheme.as_str(),
        "clash" | "clashmeta" | "flclash" | "coreflow"
    ) {
        return None;
    }
    let host_ok = url
        .host_str()
        .map(|h| h.eq_ignore_ascii_case("install-config"))
        .unwrap_or(false);
    let path_ok = url
        .path()
        .trim_matches('/')
        .eq_ignore_ascii_case("install-config");
    if !host_ok && !path_ok {
        return None;
    }
    parse_raw_query(url.query())
        .into_iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("url"))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| {
            Url::parse(v)
                .ok()
                .map(|inner| {
                    matches!(inner.scheme(), "http" | "https") && inner.host_str().is_some()
                })
                .unwrap_or(false)
        })
}

/// Parses a single share link (or WireGuard `.conf` block) into a `StandaloneNode`.
pub fn parse_share_link(raw: &str) -> Result<StandaloneNode> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr("空链接", "Empty link").to_string(),
        ));
    }
    if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        return parse_wireguard_conf(trimmed);
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("vless://") {
        parse_vless(trimmed)
    } else if lower.starts_with("vmess://") {
        parse_vmess(trimmed)
    } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        parse_hysteria2(trimmed)
    } else if lower.starts_with("hysteria://") || lower.starts_with("hy://") {
        parse_hysteria1(trimmed)
    } else if lower.starts_with("tuic://") {
        parse_tuic(trimmed)
    } else if lower.starts_with("anytls://") {
        parse_anytls(trimmed)
    } else if lower.starts_with("ssr://") {
        parse_ssr(trimmed)
    } else if lower.starts_with("ss://") {
        parse_shadowsocks(trimmed)
    } else if lower.starts_with("snell://") {
        parse_snell(trimmed)
    } else if lower.starts_with("mieru://") {
        parse_mieru(trimmed)
    } else if lower.starts_with("wireguard://") || lower.starts_with("wg://") {
        parse_wireguard_uri(trimmed)
    } else if lower.starts_with("trojan://") {
        parse_trojan(trimmed)
    } else if lower.starts_with("socks5://") || lower.starts_with("socks://") {
        parse_socks5(trimmed)
    } else if lower.starts_with("http://") || lower.starts_with("https://") {
        parse_http_proxy(trimmed)
    } else if lower.starts_with("ssh://") {
        parse_ssh(trimmed)
    } else {
        Err(IrError::InvalidShareLink(crate::trf!(
            "不支持的协议头: {}",
            "Unsupported scheme: {}",
            trimmed.chars().take(24).collect::<String>()
        )))
    }
}

/// Parses a newline-separated batch (or base64-encoded subscription block) of share links.
pub fn parse_share_links_batch(text: &str) -> Vec<Result<StandaloneNode>> {
    if text.len() > MAX_BATCH_INPUT_BYTES {
        return vec![Err(IrError::InvalidShareLink(
            crate::i18n::tr(
                "批量导入内容超过 16 MiB 大小限制",
                "The batch import exceeds the 16 MiB limit",
            )
            .to_string(),
        ))];
    }
    let trimmed = text.trim();
    if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        return vec![parse_wireguard_conf(trimmed)];
    }

    let decoded = if !trimmed.contains("://") {
        decode_base64_flex(trimmed)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| trimmed.to_string())
    } else {
        trimmed.to_string()
    };

    if decoded.contains("[Interface]") && decoded.contains("[Peer]") {
        return vec![parse_wireguard_conf(&decoded)];
    }

    decoded
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(parse_share_link)
        .collect()
}

/// Exports a `StandaloneNode` back to its canonical share link.
/// Strictly excludes `ServerReverseHints` (server private keys).
pub fn to_share_link(node: &StandaloneNode) -> Result<String> {
    let name_enc = percent_encode(&node.name);
    let host = format_host(&node.server);
    match &node.protocol {
        ProtocolConfig::Vless(cfg) => {
            let mut params = vec![("encryption".to_string(), "none".to_string())];
            if let Some(flow) = &cfg.flow
                && !flow.is_empty()
            {
                params.push(("flow".to_string(), flow.clone()));
            }
            push_transport_params(&cfg.transport, &mut params);
            if let Some(reality) = &cfg.tls.reality {
                params.push(("security".to_string(), "reality".to_string()));
                params.push(("pbk".to_string(), reality.public_key.clone()));
                if !reality.short_id.is_empty() {
                    params.push(("sid".to_string(), reality.short_id.clone()));
                }
                if let Some(spx) = &reality.spider_x {
                    params.push(("spx".to_string(), spx.clone()));
                }
            } else if cfg.tls.enabled {
                params.push(("security".to_string(), "tls".to_string()));
            }
            push_common_tls_params(&cfg.tls, &mut params);
            push_dial_opt_params(&node.dial_opts, &mut params);
            Ok(format!(
                "vless://{}@{}:{}?{}#{}",
                percent_encode(&cfg.uuid),
                host,
                node.port,
                encode_query(&params),
                name_enc
            ))
        }
        ProtocolConfig::Hysteria2(cfg) => {
            let mut params = Vec::new();
            if let Some(sni) = &cfg.tls.server_name {
                params.push(("sni".to_string(), sni.clone()));
            }
            if !cfg.tls.alpn.is_empty() {
                params.push(("alpn".to_string(), cfg.tls.alpn.join(",")));
            }
            if cfg.tls.insecure {
                params.push(("insecure".to_string(), "1".to_string()));
            }
            if let Some(fp) = &cfg.tls.fingerprint {
                params.push(("fp".to_string(), fp.clone()));
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin {
                params.push(("pinSHA256".to_string(), pin.clone()));
            }
            if let Some(up) = cfg.up_mbps {
                params.push(("upmbps".to_string(), up.to_string()));
            }
            if let Some(down) = cfg.down_mbps {
                params.push(("downmbps".to_string(), down.to_string()));
            }
            if let Some(obfs) = &cfg.obfs {
                params.push(("obfs".to_string(), obfs.obfs_type.clone()));
                params.push(("obfs-password".to_string(), obfs.password.clone()));
            }
            if let Some(hopping) = &cfg.port_hopping {
                params.push((
                    "mport".to_string(),
                    format!("{}-{}", hopping.start_port, hopping.end_port),
                ));
                if hopping.hop_interval_secs != 30 {
                    params.push((
                        "hop-interval".to_string(),
                        hopping.hop_interval_secs.to_string(),
                    ));
                }
            }
            push_dial_opt_params(&node.dial_opts, &mut params);
            let query = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", encode_query(&params))
            };
            Ok(format!(
                "hysteria2://{}@{}:{}{}#{}",
                percent_encode(&cfg.password),
                host,
                node.port,
                query,
                name_enc
            ))
        }
        ProtocolConfig::TuicV5(cfg) => {
            let mut params = vec![
                (
                    "congestion_control".to_string(),
                    cfg.congestion_control.clone(),
                ),
                ("udp_relay_mode".to_string(), cfg.udp_relay_mode.clone()),
            ];
            if cfg.zero_rtt {
                params.push(("reduce_rtt".to_string(), "1".to_string()));
            }
            if cfg.disable_sni {
                params.push(("disable_sni".to_string(), "1".to_string()));
            }
            if let Some(sni) = &cfg.tls.server_name {
                params.push(("sni".to_string(), sni.clone()));
            }
            if !cfg.tls.alpn.is_empty() {
                params.push(("alpn".to_string(), cfg.tls.alpn.join(",")));
            }
            if cfg.tls.insecure {
                params.push(("allow_insecure".to_string(), "1".to_string()));
            }
            if let Some(fp) = &cfg.tls.fingerprint {
                params.push(("fp".to_string(), fp.clone()));
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin {
                params.push(("pinSHA256".to_string(), pin.clone()));
            }
            push_dial_opt_params(&node.dial_opts, &mut params);
            Ok(format!(
                "tuic://{}:{}@{}:{}?{}#{}",
                percent_encode(&cfg.uuid),
                percent_encode(&cfg.password),
                host,
                node.port,
                encode_query(&params),
                name_enc
            ))
        }
        ProtocolConfig::AnyTls(cfg) => {
            let mut params = Vec::new();
            if let Some(sni) = &cfg.tls.server_name {
                params.push(("sni".to_string(), sni.clone()));
            }
            if cfg.tls.insecure {
                params.push(("insecure".to_string(), "1".to_string()));
            }
            if let Some(fp) = &cfg.tls.fingerprint {
                params.push(("fp".to_string(), fp.clone()));
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin {
                params.push(("pinSHA256".to_string(), pin.clone()));
            }
            if !cfg.tls.alpn.is_empty() {
                params.push(("alpn".to_string(), cfg.tls.alpn.join(",")));
            }
            if let Some(iv) = cfg.idle_session_check_interval_secs {
                params.push(("idle_session_check_interval".to_string(), iv.to_string()));
            }
            if let Some(t) = cfg.idle_session_timeout_secs {
                params.push(("idle_session_timeout".to_string(), t.to_string()));
            }
            if let Some(m) = cfg.min_idle_session {
                params.push(("min_idle_session".to_string(), m.to_string()));
            }
            push_dial_opt_params(&node.dial_opts, &mut params);
            let query = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", encode_query(&params))
            };
            Ok(format!(
                "anytls://{}@{}:{}/{}#{}",
                percent_encode(&cfg.password),
                host,
                node.port,
                query,
                name_enc
            ))
        }
        ProtocolConfig::Shadowsocks(cfg) => {
            let userinfo = if cfg.is_ss2022() {
                format!(
                    "{}:{}",
                    percent_encode(&cfg.method),
                    percent_encode(&cfg.password)
                )
            } else {
                general_purpose::URL_SAFE_NO_PAD.encode(format!("{}:{}", cfg.method, cfg.password))
            };
            let mut params = Vec::new();
            if let Some(plugin) = &cfg.plugin {
                let value = match &cfg.plugin_opts {
                    Some(opts) if !opts.is_empty() => format!("{plugin};{opts}"),
                    _ => plugin.clone(),
                };
                params.push(("plugin".to_string(), value));
            }
            push_dial_opt_params(&node.dial_opts, &mut params);
            let query = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", encode_query(&params))
            };
            Ok(format!(
                "ss://{}@{}:{}{}#{}",
                userinfo, host, node.port, query, name_enc
            ))
        }
        ProtocolConfig::WireGuard(cfg) => {
            let mut params = vec![
                ("publickey".to_string(), cfg.peer_public_key.clone()),
                ("address".to_string(), cfg.local_addresses.join(",")),
                ("mtu".to_string(), cfg.mtu.to_string()),
            ];
            if let Some(psk) = &cfg.preshared_key {
                params.push(("presharedkey".to_string(), psk.clone()));
            }
            if let Some(res) = cfg.reserved {
                params.push((
                    "reserved".to_string(),
                    format!("{},{},{}", res[0], res[1], res[2]),
                ));
            }
            push_dial_opt_params(&node.dial_opts, &mut params);
            Ok(format!(
                "wireguard://{}@{}:{}?{}#{}",
                percent_encode(&cfg.private_key),
                host,
                node.port,
                encode_query(&params),
                name_enc
            ))
        }
        ProtocolConfig::Trojan(cfg) => {
            let mut params = Vec::new();
            push_transport_params(&cfg.transport, &mut params);
            if let Some(reality) = &cfg.tls.reality {
                params.push(("security".to_string(), "reality".to_string()));
                params.push(("pbk".to_string(), reality.public_key.clone()));
                if !reality.short_id.is_empty() {
                    params.push(("sid".to_string(), reality.short_id.clone()));
                }
                if let Some(spx) = &reality.spider_x {
                    params.push(("spx".to_string(), spx.clone()));
                }
            } else if !cfg.tls.enabled {
                params.push(("security".to_string(), "none".to_string()));
            }
            push_common_tls_params(&cfg.tls, &mut params);
            push_dial_opt_params(&node.dial_opts, &mut params);
            let query = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", encode_query(&params))
            };
            Ok(format!(
                "trojan://{}@{}:{}{}#{}",
                percent_encode(&cfg.password),
                host,
                node.port,
                query,
                name_enc
            ))
        }
        ProtocolConfig::Socks5(cfg) => {
            let auth = match (&cfg.username, &cfg.password) {
                (Some(u), Some(p)) if !u.is_empty() => {
                    format!("{}:{}@", percent_encode(u), percent_encode(p))
                }
                (Some(u), None) if !u.is_empty() => format!("{}@", percent_encode(u)),
                _ => String::new(),
            };
            let mut params = Vec::new();
            if let Some(tls) = &cfg.tls
                && tls.enabled
            {
                params.push(("tls".to_string(), "1".to_string()));
                push_common_tls_params(tls, &mut params);
            }
            push_dial_opt_params(&node.dial_opts, &mut params);
            let query = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", encode_query(&params))
            };
            Ok(format!(
                "socks5://{auth}{host}:{}{query}#{name_enc}",
                node.port
            ))
        }
        ProtocolConfig::Vmess(cfg) => {
            let (net, typ, host_val, path_val) = match &cfg.transport {
                TransportSettings::Tcp => ("tcp", "none".to_string(), String::new(), String::new()),
                TransportSettings::Ws { path, host } => (
                    "ws",
                    "none".to_string(),
                    host.clone().unwrap_or_default(),
                    path.clone(),
                ),
                TransportSettings::Grpc { service_name } => (
                    "grpc",
                    "gun".to_string(),
                    String::new(),
                    service_name.clone(),
                ),
                TransportSettings::HttpUpgrade { path, host } => (
                    "httpupgrade",
                    "none".to_string(),
                    host.clone().unwrap_or_default(),
                    path.clone(),
                ),
                TransportSettings::Xhttp { path, host, mode } => (
                    "xhttp",
                    mode.clone().unwrap_or_else(|| "none".to_string()),
                    host.clone().unwrap_or_default(),
                    path.clone(),
                ),
            };
            let tls_str = if cfg.tls.reality.is_some() {
                "reality"
            } else if cfg.tls.enabled {
                "tls"
            } else {
                ""
            };
            let mut doc = serde_json::json!({
                "v": "2",
                "ps": node.name,
                "add": node.server,
                "port": node.port,
                "id": cfg.uuid,
                "aid": cfg.alter_id,
                "scy": cfg.security,
                "net": net,
                "type": typ,
                "host": host_val,
                "path": path_val,
                "tls": tls_str,
                "sni": cfg.tls.server_name.clone().unwrap_or_default(),
                "alpn": cfg.tls.alpn.join(","),
                "fp": cfg.tls.fingerprint.clone().unwrap_or_default(),
            });
            if cfg.tls.insecure {
                doc["allowInsecure"] = serde_json::json!(1);
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin
                && !pin.is_empty()
            {
                doc["pinSHA256"] = serde_json::json!(pin);
            }
            if let Some(reality) = &cfg.tls.reality {
                doc["pbk"] = serde_json::json!(reality.public_key);
                if !reality.short_id.is_empty() {
                    doc["sid"] = serde_json::json!(reality.short_id);
                }
                if let Some(spx) = &reality.spider_x {
                    doc["spx"] = serde_json::json!(spx);
                }
            }
            if !node.dial_opts.udp {
                doc["udp"] = serde_json::json!(false);
            }
            if node.dial_opts.tfo {
                doc["tfo"] = serde_json::json!(true);
            }
            if node.dial_opts.udp_over_tcp {
                doc["uot"] = serde_json::json!(true);
            }
            if node.dial_opts.mux_enabled {
                doc["mux"] = serde_json::json!(true);
                if let Some(mp) = &node.dial_opts.mux_protocol {
                    doc["mux_proto"] = serde_json::json!(mp);
                }
                if let Some(ms) = node.dial_opts.mux_max_streams {
                    doc["mux_streams"] = serde_json::json!(ms);
                }
            }
            if node.dial_opts.ech_enabled {
                doc["ech"] = serde_json::json!(true);
            }
            if let Some(ec) = &node.dial_opts.ech_config
                && !ec.is_empty()
            {
                doc["ech_config"] = serde_json::json!(ec);
            }
            if let Some(cert) = &node.dial_opts.mtls_cert_pem
                && !cert.is_empty()
            {
                doc["mtls_cert"] = serde_json::json!(cert);
            }
            if let Some(key) = &node.dial_opts.mtls_key_pem
                && !key.is_empty()
            {
                doc["mtls_key"] = serde_json::json!(key);
            }
            let json_bytes =
                serde_json::to_vec(&doc).map_err(|e| IrError::Serialization(e.to_string()))?;
            Ok(format!(
                "vmess://{}",
                general_purpose::STANDARD.encode(json_bytes)
            ))
        }
        ProtocolConfig::HttpProxy(cfg) => {
            let scheme = if cfg.tls.enabled { "https" } else { "http" };
            let auth = match (&cfg.username, &cfg.password) {
                (Some(u), Some(p)) if !u.is_empty() => {
                    format!("{}:{}@", percent_encode(u), percent_encode(p))
                }
                (Some(u), None) if !u.is_empty() => format!("{}@", percent_encode(u)),
                _ => String::new(),
            };
            let mut params = Vec::new();
            if cfg.tls.enabled {
                push_common_tls_params(&cfg.tls, &mut params);
            }
            push_dial_opt_params(&node.dial_opts, &mut params);
            let query = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", encode_query(&params))
            };
            Ok(format!(
                "{scheme}://{auth}{host}:{}{query}#{name_enc}",
                node.port
            ))
        }
        ProtocolConfig::Ssh(cfg) => {
            let auth = match &cfg.password {
                Some(p) if !p.is_empty() => {
                    format!("{}:{}@", percent_encode(&cfg.user), percent_encode(p))
                }
                _ if !cfg.user.is_empty() => format!("{}@", percent_encode(&cfg.user)),
                _ => String::new(),
            };
            let mut params = Vec::new();
            if let Some(pk) = &cfg.private_key
                && !pk.is_empty()
            {
                params.push(("private_key".to_string(), pk.clone()));
            }
            if let Some(pp) = &cfg.private_key_passphrase
                && !pp.is_empty()
            {
                params.push(("private_key_passphrase".to_string(), pp.clone()));
            }
            if let Some(hk) = &cfg.host_key
                && !hk.is_empty()
            {
                params.push(("host_key".to_string(), hk.clone()));
            }
            push_dial_opt_params(&node.dial_opts, &mut params);
            let query = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", encode_query(&params))
            };
            Ok(format!(
                "ssh://{auth}{host}:{}{query}#{name_enc}",
                node.port
            ))
        }
        ProtocolConfig::Ssr(cfg) => {
            let pw_b64 = general_purpose::URL_SAFE_NO_PAD.encode(cfg.password.as_bytes());
            let mut q = Vec::new();
            if let Some(op) = &cfg.obfs_param
                && !op.is_empty()
            {
                q.push((
                    "obfsparam".to_string(),
                    general_purpose::URL_SAFE_NO_PAD.encode(op.as_bytes()),
                ));
            }
            if let Some(pp) = &cfg.protocol_param
                && !pp.is_empty()
            {
                q.push((
                    "protoparam".to_string(),
                    general_purpose::URL_SAFE_NO_PAD.encode(pp.as_bytes()),
                ));
            }
            q.push((
                "remarks".to_string(),
                general_purpose::URL_SAFE_NO_PAD.encode(node.name.as_bytes()),
            ));
            let mut dial_params = Vec::new();
            push_dial_opt_params(&node.dial_opts, &mut dial_params);
            q.extend(dial_params);
            let inner = format!(
                "{}:{}:{}:{}:{}:{}/?{}",
                node.server,
                node.port,
                cfg.protocol,
                cfg.method,
                cfg.obfs,
                pw_b64,
                encode_query(&q)
            );
            Ok(format!(
                "ssr://{}",
                general_purpose::URL_SAFE_NO_PAD.encode(inner.as_bytes())
            ))
        }
        ProtocolConfig::Snell(cfg) => {
            if !(3..=5).contains(&cfg.version) {
                return Err(IrError::InvalidShareLink(crate::trf!(
                    "Snell 协议版本仅支持 v3–v5，当前为 v{}",
                    "Snell supports protocol v3-v5 only, got v{}",
                    cfg.version
                )));
            }
            let mut params = vec![("version".to_string(), cfg.version.to_string())];
            if let Some(mode) = &cfg.obfs_mode
                && !mode.is_empty()
            {
                params.push(("obfs".to_string(), mode.clone()));
            }
            if let Some(oh) = &cfg.obfs_host
                && !oh.is_empty()
            {
                params.push(("obfs-host".to_string(), oh.clone()));
            }
            push_dial_opt_params(&node.dial_opts, &mut params);
            Ok(format!(
                "snell://{}@{}:{}?{}#{}",
                percent_encode(&cfg.psk),
                host,
                node.port,
                encode_query(&params),
                name_enc
            ))
        }
        ProtocolConfig::Hysteria(cfg) => {
            let mut params = vec![
                ("protocol".to_string(), cfg.protocol.clone()),
                ("auth".to_string(), cfg.auth_str.clone()),
            ];
            if let Some(up) = cfg.up_mbps {
                params.push(("upmbps".to_string(), up.to_string()));
            }
            if let Some(down) = cfg.down_mbps {
                params.push(("downmbps".to_string(), down.to_string()));
            }
            if let Some(obfs) = &cfg.obfs
                && !obfs.is_empty()
            {
                params.push(("obfsParam".to_string(), obfs.clone()));
            }
            if let Some(sni) = &cfg.tls.server_name
                && !sni.is_empty()
            {
                params.push(("peer".to_string(), sni.clone()));
            }
            if !cfg.tls.alpn.is_empty() {
                params.push(("alpn".to_string(), cfg.tls.alpn.join(",")));
            }
            if let Some(fp) = &cfg.tls.fingerprint
                && !fp.is_empty()
            {
                params.push(("fp".to_string(), fp.clone()));
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin
                && !pin.is_empty()
            {
                params.push(("pinSHA256".to_string(), pin.clone()));
            }
            if cfg.tls.insecure {
                params.push(("insecure".to_string(), "1".to_string()));
            }
            push_dial_opt_params(&node.dial_opts, &mut params);
            Ok(format!(
                "hysteria://{}:{}?{}#{}",
                host,
                node.port,
                encode_query(&params),
                name_enc
            ))
        }
        ProtocolConfig::Mieru(cfg) => {
            let mut params = vec![("transport".to_string(), cfg.transport.clone())];
            if let Some(mux) = &cfg.multiplexing
                && !mux.is_empty()
            {
                params.push(("multiplexing".to_string(), mux.clone()));
            }
            if let Some(pr) = &cfg.port_range
                && !pr.is_empty()
            {
                params.push(("port-range".to_string(), pr.clone()));
            }
            push_dial_opt_params(&node.dial_opts, &mut params);
            Ok(format!(
                "mieru://{}:{}@{}:{}?{}#{}",
                percent_encode(&cfg.username),
                percent_encode(&cfg.password),
                host,
                node.port,
                encode_query(&params),
                name_enc
            ))
        }
    }
}

/// Escapes unencoded `/` characters inside the `userinfo` portion (before `@`) so `url::Url::parse`
/// does not prematurely terminate authority on standard Base64 keys containing `/`.
fn escape_userinfo_slashes(raw: &str) -> String {
    let Some((scheme, after_scheme)) = raw.split_once("://") else {
        return raw.to_string();
    };
    let (before_hash, hash_suffix) = match after_scheme.split_once('#') {
        Some((l, r)) => (l, Some(r)),
        None => (after_scheme, None),
    };
    let (authority_and_path, query_suffix) = match before_hash.split_once('?') {
        Some((l, r)) => (l, Some(r)),
        None => (before_hash, None),
    };
    let Some((userinfo, host_and_path)) = authority_and_path.rsplit_once('@') else {
        return raw.to_string();
    };
    if !userinfo.contains('/') {
        return raw.to_string();
    }
    let escaped_userinfo = userinfo.replace('/', "%2F");
    let mut out = format!("{scheme}://{escaped_userinfo}@{host_and_path}");
    if let Some(q) = query_suffix {
        out.push('?');
        out.push_str(q);
    }
    if let Some(h) = hash_suffix {
        out.push('#');
        out.push_str(h);
    }
    out
}

fn parse_url_with_flex_userinfo(raw: &str) -> Result<Url> {
    let safe = escape_userinfo_slashes(raw);
    Url::parse(&safe).map_err(|e| IrError::InvalidShareLink(e.to_string()))
}

fn parse_vless(raw: &str) -> Result<StandaloneNode> {
    let url = parse_url_with_flex_userinfo(raw)?;
    let uuid = percent_decode(url.username());
    if uuid.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr("VLESS 缺少 UUID", "VLESS is missing the UUID").to_string(),
        ));
    }
    let (server, port) = extract_host_port(&url, 443)?;
    let q = query_map(&url);
    let name = extract_fragment_name(&url, &format!("VLESS-{server}"));

    let security = q.get("security").map(String::as_str).unwrap_or("none");
    let reality = if security.eq_ignore_ascii_case("reality") {
        Some(RealityConfig {
            public_key: q.get("pbk").cloned().unwrap_or_default(),
            short_id: q.get("sid").cloned().unwrap_or_default(),
            spider_x: q.get("spx").cloned(),
        })
    } else {
        None
    };

    let tls = TlsSettings {
        enabled: security.eq_ignore_ascii_case("tls") || reality.is_some(),
        server_name: q.get("sni").cloned().filter(|s| !s.is_empty()),
        alpn: split_csv(q.get("alpn")),
        insecure: is_truthy(q.get("allowInsecure").or_else(|| q.get("insecure"))),
        fingerprint: q.get("fp").cloned().filter(|s| !s.is_empty()),
        cert_sha256_pin: q
            .get("pinSHA256")
            .or_else(|| q.get("pinsha256"))
            .cloned()
            .filter(|s| !s.is_empty()),
        reality,
    };

    let transport = parse_transport(&q);
    let flow = q.get("flow").cloned().filter(|s| !s.is_empty());

    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::Vless(VlessConfig {
            uuid,
            flow,
            tls,
            transport,
        }),
    );
    apply_dial_opt_params(&q, &mut node.dial_opts);
    Ok(node)
}

fn parse_hysteria2(raw: &str) -> Result<StandaloneNode> {
    let normalized = if raw.to_ascii_lowercase().starts_with("hy2://") {
        format!("hysteria2://{}", &raw[6..])
    } else {
        raw.to_string()
    };
    let url = parse_url_with_flex_userinfo(&normalized)?;
    let password = match url.password() {
        Some(pw) => format!("{}:{}", percent_decode(url.username()), percent_decode(pw)),
        None => percent_decode(url.username()),
    };
    if password.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr(
                "Hysteria2 缺少鉴权密码",
                "Hysteria2 is missing the password",
            )
            .to_string(),
        ));
    }
    let (server, port) = extract_host_port(&url, 443)?;
    let q = query_map(&url);
    let name = extract_fragment_name(&url, &format!("Hysteria2-{server}"));

    let obfs = q.get("obfs").and_then(|obfs_type| {
        if obfs_type.is_empty() || obfs_type == "none" {
            None
        } else {
            Some(Hysteria2Obfs {
                obfs_type: obfs_type.clone(),
                password: q.get("obfs-password").cloned().unwrap_or_default(),
            })
        }
    });

    let hop_interval_secs = q
        .get("hop-interval")
        .or_else(|| q.get("hop_interval"))
        .or_else(|| q.get("mport-hop-interval"))
        .and_then(|v| v.trim().trim_end_matches('s').parse::<u32>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(30);

    let port_hopping = q
        .get("mport")
        .or_else(|| q.get("ports"))
        .and_then(|s| parse_port_range_with_interval(s, hop_interval_secs));

    let tls = TlsSettings {
        enabled: true,
        server_name: q.get("sni").cloned().filter(|s| !s.is_empty()),
        alpn: split_csv(q.get("alpn")),
        insecure: is_truthy(
            q.get("insecure")
                .or_else(|| q.get("allowInsecure"))
                .or_else(|| q.get("allow_insecure")),
        ),
        fingerprint: q
            .get("fp")
            .or_else(|| q.get("fingerprint"))
            .cloned()
            .filter(|s| !s.is_empty()),
        cert_sha256_pin: q
            .get("pinSHA256")
            .or_else(|| q.get("pinsha256"))
            .cloned()
            .filter(|s| !s.is_empty()),
        reality: None,
    };

    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::Hysteria2(Hysteria2Config {
            password,
            obfs,
            up_mbps: q.get("upmbps").and_then(|v| v.parse().ok()),
            down_mbps: q.get("downmbps").and_then(|v| v.parse().ok()),
            port_hopping,
            tls,
        }),
    );
    apply_dial_opt_params(&q, &mut node.dial_opts);
    Ok(node)
}

fn parse_tuic(raw: &str) -> Result<StandaloneNode> {
    let url = parse_url_with_flex_userinfo(raw)?;
    let uuid = percent_decode(url.username());
    let password = url.password().map(percent_decode).unwrap_or_default();
    if uuid.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr("TUIC v5 缺少 UUID", "TUIC v5 is missing the UUID").to_string(),
        ));
    }
    let (server, port) = extract_host_port(&url, 443)?;
    let q = query_map(&url);
    let name = extract_fragment_name(&url, &format!("TUIC-{server}"));

    let tls = TlsSettings {
        enabled: true,
        server_name: q.get("sni").cloned().filter(|s| !s.is_empty()),
        alpn: {
            let list = split_csv(q.get("alpn"));
            if list.is_empty() {
                vec!["h3".to_string()]
            } else {
                list
            }
        },
        insecure: is_truthy(q.get("allow_insecure").or_else(|| q.get("insecure"))),
        fingerprint: q
            .get("fp")
            .or_else(|| q.get("fingerprint"))
            .cloned()
            .filter(|s| !s.is_empty()),
        cert_sha256_pin: q
            .get("pinSHA256")
            .or_else(|| q.get("pinsha256"))
            .cloned()
            .filter(|s| !s.is_empty()),
        reality: None,
    };

    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::TuicV5(TuicV5Config {
            uuid,
            password,
            congestion_control: q
                .get("congestion_control")
                .cloned()
                .unwrap_or_else(|| "bbr".to_string()),
            udp_relay_mode: q
                .get("udp_relay_mode")
                .cloned()
                .unwrap_or_else(|| "native".to_string()),
            zero_rtt: is_truthy(q.get("reduce_rtt").or_else(|| q.get("zero_rtt"))),
            disable_sni: is_truthy(q.get("disable_sni").or_else(|| q.get("disable-sni"))),
            tls,
        }),
    );
    apply_dial_opt_params(&q, &mut node.dial_opts);
    Ok(node)
}

fn parse_anytls(raw: &str) -> Result<StandaloneNode> {
    let url = parse_url_with_flex_userinfo(raw)?;
    let password = match url.password() {
        Some(pw) => format!("{}:{}", percent_decode(url.username()), percent_decode(pw)),
        None => percent_decode(url.username()),
    };
    if password.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr("AnyTLS 缺少鉴权密码", "AnyTLS is missing the password").to_string(),
        ));
    }
    let (server, port) = extract_host_port(&url, 443)?;
    let q = query_map(&url);
    let name = extract_fragment_name(&url, &format!("AnyTLS-{server}"));

    // Per AnyTLS URI spec: omit SNI if explicitly set to a raw IP literal
    let sni = q
        .get("sni")
        .cloned()
        .filter(|s| !s.is_empty() && s.parse::<std::net::IpAddr>().is_err());

    let tls = TlsSettings {
        enabled: true,
        server_name: sni,
        alpn: split_csv(q.get("alpn")),
        insecure: is_truthy(q.get("insecure").or_else(|| q.get("allowInsecure"))),
        fingerprint: q
            .get("fp")
            .or_else(|| q.get("fingerprint"))
            .cloned()
            .filter(|s| !s.is_empty()),
        cert_sha256_pin: q
            .get("pinSHA256")
            .or_else(|| q.get("pinsha256"))
            .cloned()
            .filter(|s| !s.is_empty()),
        reality: None,
    };

    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::AnyTls(AnyTlsConfig {
            password,
            tls,
            idle_session_check_interval_secs: q
                .get("idle_session_check_interval")
                .and_then(|v| v.trim_end_matches('s').parse().ok()),
            idle_session_timeout_secs: q
                .get("idle_session_timeout")
                .and_then(|v| v.trim_end_matches('s').parse().ok()),
            min_idle_session: q.get("min_idle_session").and_then(|v| v.parse().ok()),
        }),
    );
    apply_dial_opt_params(&q, &mut node.dial_opts);
    Ok(node)
}

fn parse_shadowsocks(raw: &str) -> Result<StandaloneNode> {
    let body = &raw[5..];
    let (main_part, fragment) = match body.split_once('#') {
        Some((l, r)) => (l, Some(percent_decode(r))),
        None => (body, None),
    };

    if main_part.contains('@') {
        let url = parse_url_with_flex_userinfo(raw)?;
        let (server, port) = extract_host_port(&url, 8388)?;
        let q = query_map(&url);
        let (method, password) = if let Some(pw) = url.password() {
            (percent_decode(url.username()), percent_decode(pw))
        } else {
            let decoded = String::from_utf8(decode_base64_flex(&percent_decode(url.username()))?)
                .map_err(|e| IrError::InvalidShareLink(e.to_string()))?;
            decoded
                .split_once(':')
                .map(|(m, p)| (m.to_string(), p.to_string()))
                .ok_or_else(|| {
                    IrError::InvalidShareLink(
                        crate::i18n::tr("SS 用户信息格式无效", "Invalid SS user info").to_string(),
                    )
                })?
        };
        let (plugin, plugin_opts) = match q.get("plugin") {
            Some(p) => match p.split_once(';') {
                Some((name, opts)) => (Some(name.to_string()), Some(opts.to_string())),
                None => (Some(p.clone()), None),
            },
            None => (None, None),
        };
        let name = fragment
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("SS-{server}"));
        let mut node = StandaloneNode::new(
            name,
            server,
            port,
            ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method,
                password,
                plugin,
                plugin_opts,
            }),
        );
        apply_dial_opt_params(&q, &mut node.dial_opts);
        Ok(node)
    } else {
        // Legacy full-base64 format: ss://base64(method:password@host:port)#name
        let decoded = String::from_utf8(decode_base64_flex(main_part)?)
            .map_err(|e| IrError::InvalidShareLink(e.to_string()))?;
        let (cred, hostport) = decoded.rsplit_once('@').ok_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr("旧版 SS 链接缺少 @", "Legacy SS link is missing @").to_string(),
            )
        })?;
        let (method, password) = cred.split_once(':').ok_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr(
                    "旧版 SS 链接缺少加密方式",
                    "Legacy SS link is missing the cipher",
                )
                .to_string(),
            )
        })?;
        let (server_clean, port) =
            split_host_port_strict(hostport, crate::i18n::tr("旧版 SS", "Legacy SS"))?;
        let name = fragment
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("SS-{server_clean}"));
        Ok(StandaloneNode::new(
            name,
            server_clean,
            port,
            ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method: method.to_string(),
                password: password.to_string(),
                plugin: None,
                plugin_opts: None,
            }),
        ))
    }
}

fn parse_wireguard_uri(raw: &str) -> Result<StandaloneNode> {
    let normalized = if raw.to_ascii_lowercase().starts_with("wg://") {
        format!("wireguard://{}", &raw[5..])
    } else {
        raw.to_string()
    };
    let url = parse_url_with_flex_userinfo(&normalized)?;
    let private_key = percent_decode(url.username());
    let (server, port) = extract_host_port(&url, 51820)?;
    let q = query_map(&url);
    let peer_public_key = q
        .get("publickey")
        .or_else(|| q.get("peer_public_key"))
        .cloned()
        .unwrap_or_default();
    if private_key.is_empty() || peer_public_key.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr(
                "WireGuard 链接缺少私钥或对端公钥",
                "The WireGuard link is missing the private key or peer public key",
            )
            .to_string(),
        ));
    }
    let local_addresses = {
        let list = split_csv(q.get("address"));
        if list.is_empty() {
            vec!["10.0.0.2/32".to_string()]
        } else {
            list
        }
    };
    let mtu = q.get("mtu").and_then(|v| v.parse().ok()).unwrap_or(1280);
    let reserved = q.get("reserved").and_then(|s| parse_reserved(s));
    let name = extract_fragment_name(&url, &format!("WG-{server}"));

    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::WireGuard(WireGuardConfig {
            private_key,
            peer_public_key,
            preshared_key: q
                .get("presharedkey")
                .or_else(|| q.get("psk"))
                .cloned()
                .filter(|s| !s.is_empty()),
            local_addresses,
            mtu,
            reserved,
        }),
    );
    apply_dial_opt_params(&q, &mut node.dial_opts);
    Ok(node)
}

fn parse_wireguard_conf(conf: &str) -> Result<StandaloneNode> {
    let mut section = "";
    let mut private_key = String::new();
    let mut peer_public_key = String::new();
    let mut preshared_key = None;
    let mut addresses = Vec::new();
    let mut mtu: u16 = 1280;
    let mut endpoint = String::new();
    let mut reserved = None;

    let mut peer_seen = false;

    for raw_line in conf.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let next_section = line.trim_matches(|c| c == '[' || c == ']').trim();
            if next_section.eq_ignore_ascii_case("peer") {
                if peer_seen {
                    break;
                }
                peer_seen = true;
            }
            section = next_section;
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match (section.to_ascii_lowercase().as_str(), key.as_str()) {
                ("interface", "privatekey") => private_key = val.to_string(),
                ("interface", "address") => {
                    addresses.extend(
                        val.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                    );
                }
                ("interface", "mtu") => {
                    if let Ok(parsed) = val.parse::<u16>() {
                        mtu = parsed;
                    }
                }
                ("peer", "publickey") => peer_public_key = val.to_string(),
                ("peer", "presharedkey") if !val.is_empty() => {
                    preshared_key = Some(val.to_string());
                }
                ("peer", "endpoint") => endpoint = val.to_string(),
                ("peer", "reserved") => reserved = parse_reserved(val),
                _ => {}
            }
        }
    }

    if private_key.is_empty() || peer_public_key.is_empty() || endpoint.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr(
                "WireGuard .conf 缺少 PrivateKey / PublicKey / Endpoint",
                "The WireGuard .conf is missing PrivateKey / PublicKey / Endpoint",
            )
            .to_string(),
        ));
    }
    let (server, port) = split_host_port_strict(&endpoint, "WireGuard Endpoint")?;
    if addresses.is_empty() {
        addresses.push("10.0.0.2/32".to_string());
    }

    Ok(StandaloneNode::new(
        format!("WG-{server}"),
        server,
        port,
        ProtocolConfig::WireGuard(WireGuardConfig {
            private_key,
            peer_public_key,
            preshared_key,
            local_addresses: addresses,
            mtu,
            reserved,
        }),
    ))
}

fn parse_trojan(raw: &str) -> Result<StandaloneNode> {
    let url = parse_url_with_flex_userinfo(raw)?;
    let password = match url.password() {
        Some(pw) => format!("{}:{}", percent_decode(url.username()), percent_decode(pw)),
        None => percent_decode(url.username()),
    };
    if password.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr("Trojan 缺少密码", "Trojan is missing the password").to_string(),
        ));
    }
    let (server, port) = extract_host_port(&url, 443)?;
    let q = query_map(&url);
    let name = extract_fragment_name(&url, &format!("Trojan-{server}"));

    let security = q.get("security").map(String::as_str);
    let reality = if security.is_some_and(|s| s.eq_ignore_ascii_case("reality")) {
        Some(RealityConfig {
            public_key: q.get("pbk").cloned().unwrap_or_default(),
            short_id: q.get("sid").cloned().unwrap_or_default(),
            spider_x: q.get("spx").cloned(),
        })
    } else {
        None
    };
    let tls_enabled = if reality.is_some() {
        true
    } else if let Some(sec) = security {
        !sec.eq_ignore_ascii_case("none")
    } else {
        true
    };

    let tls = TlsSettings {
        enabled: tls_enabled,
        server_name: q.get("sni").cloned().filter(|s| !s.is_empty()),
        alpn: split_csv(q.get("alpn")),
        insecure: is_truthy(q.get("allowInsecure").or_else(|| q.get("insecure"))),
        fingerprint: q.get("fp").cloned().filter(|s| !s.is_empty()),
        cert_sha256_pin: q
            .get("pinSHA256")
            .or_else(|| q.get("pinsha256"))
            .cloned()
            .filter(|s| !s.is_empty()),
        reality,
    };
    let transport = parse_transport(&q);

    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::Trojan(TrojanConfig {
            password,
            tls,
            transport,
        }),
    );
    apply_dial_opt_params(&q, &mut node.dial_opts);
    Ok(node)
}

fn parse_socks5(raw: &str) -> Result<StandaloneNode> {
    let normalized = if raw.to_ascii_lowercase().starts_with("socks://") {
        format!("socks5://{}", &raw[8..])
    } else {
        raw.to_string()
    };
    let url = parse_url_with_flex_userinfo(&normalized)?;
    let (server, port) = extract_host_port(&url, 1080)?;
    let username = Some(percent_decode(url.username())).filter(|s| !s.is_empty());
    let password = url.password().map(percent_decode).filter(|s| !s.is_empty());
    let q = query_map(&url);
    let name = extract_fragment_name(&url, &format!("SOCKS5-{server}"));
    let tls = if is_truthy(q.get("tls")) {
        Some(TlsSettings {
            enabled: true,
            server_name: q.get("sni").cloned().filter(|s| !s.is_empty()),
            alpn: split_csv(q.get("alpn")),
            insecure: is_truthy(q.get("allowInsecure").or_else(|| q.get("insecure"))),
            fingerprint: q.get("fp").cloned().filter(|s| !s.is_empty()),
            cert_sha256_pin: q
                .get("pinSHA256")
                .or_else(|| q.get("pinsha256"))
                .cloned()
                .filter(|s| !s.is_empty()),
            reality: None,
        })
    } else {
        None
    };

    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::Socks5(Socks5Config {
            username,
            password,
            tls,
        }),
    );
    apply_dial_opt_params(&q, &mut node.dial_opts);
    Ok(node)
}

fn parse_vmess(raw: &str) -> Result<StandaloneNode> {
    let body = &raw[8..];
    let (before_hash, fragment) = match body.split_once('#') {
        Some((l, r)) => (l, Some(percent_decode(r))),
        None => (body, None),
    };

    if before_hash.contains('@') {
        let url = parse_url_with_flex_userinfo(raw)?;
        let uuid = percent_decode(url.username());
        if uuid.is_empty() {
            return Err(IrError::InvalidShareLink(
                crate::i18n::tr("VMess 缺少 UUID", "VMess is missing the UUID").to_string(),
            ));
        }
        let (server, port) = extract_host_port(&url, 443)?;
        let q = query_map(&url);
        let name = extract_fragment_name(&url, &format!("VMess-{server}"));
        let alter_id = q
            .get("aid")
            .or_else(|| q.get("alterId"))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        let security_param = q.get("security").map(String::as_str);
        let reality = if security_param.is_some_and(|s| s.eq_ignore_ascii_case("reality")) {
            Some(RealityConfig {
                public_key: q.get("pbk").cloned().unwrap_or_default(),
                short_id: q.get("sid").cloned().unwrap_or_default(),
                spider_x: q.get("spx").cloned(),
            })
        } else {
            None
        };

        let tls_enabled = is_truthy(q.get("tls"))
            || q.get("tls").is_some_and(|s| s.eq_ignore_ascii_case("tls"))
            || security_param.is_some_and(|s| s.eq_ignore_ascii_case("tls"))
            || reality.is_some();

        let security = q
            .get("scy")
            .or_else(|| q.get("cipher"))
            .or_else(|| q.get("encryption"))
            .cloned()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                security_param
                    .filter(|s| {
                        !s.is_empty()
                            && !s.eq_ignore_ascii_case("tls")
                            && !s.eq_ignore_ascii_case("reality")
                            && !s.eq_ignore_ascii_case("none")
                    })
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_else(|| "auto".to_string());

        let tls = TlsSettings {
            enabled: tls_enabled,
            server_name: q
                .get("sni")
                .or_else(|| q.get("peer"))
                .cloned()
                .filter(|s| !s.is_empty()),
            alpn: split_csv(q.get("alpn")),
            insecure: is_truthy(q.get("allowInsecure").or_else(|| q.get("insecure"))),
            fingerprint: q.get("fp").cloned().filter(|s| !s.is_empty()),
            cert_sha256_pin: q
                .get("pinSHA256")
                .or_else(|| q.get("pinsha256"))
                .cloned()
                .filter(|s| !s.is_empty()),
            reality,
        };
        let transport = parse_transport(&q);

        let mut node = StandaloneNode::new(
            name,
            server,
            port,
            ProtocolConfig::Vmess(VmessConfig {
                uuid,
                alter_id,
                security,
                tls,
                transport,
            }),
        );
        apply_dial_opt_params(&q, &mut node.dial_opts);
        return Ok(node);
    }

    // Standard Base64 JSON format: vmess://base64({v, ps, add, port, id, aid, scy, net, type, host, path, tls, sni, alpn, fp, ...})
    let decoded = decode_base64_flex(before_hash)?;
    let v: serde_json::Value = serde_json::from_slice(&decoded).map_err(|e| {
        IrError::InvalidShareLink(crate::trf!(
            "VMess JSON 解析失败: {e}",
            "Failed to parse the VMess JSON: {e}"
        ))
    })?;

    let server = json_non_empty_str(&v, "add").ok_or_else(|| {
        IrError::InvalidShareLink(
            crate::i18n::tr(
                "VMess JSON 缺少 add 服务器地址",
                "The VMess JSON is missing the add server address",
            )
            .to_string(),
        )
    })?;
    let port = json_u16(&v, "port").filter(|&p| p > 0).ok_or_else(|| {
        IrError::InvalidShareLink(
            crate::i18n::tr(
                "VMess JSON 缺少有效 port",
                "The VMess JSON is missing a valid port",
            )
            .to_string(),
        )
    })?;
    let uuid = json_non_empty_str(&v, "id").ok_or_else(|| {
        IrError::InvalidShareLink(
            crate::i18n::tr(
                "VMess JSON 缺少 id (UUID)",
                "The VMess JSON is missing id (UUID)",
            )
            .to_string(),
        )
    })?;
    let alter_id = json_u16(&v, "aid")
        .or_else(|| json_u16(&v, "alterId"))
        .unwrap_or(0);
    let security = json_non_empty_str(&v, "scy")
        .or_else(|| json_non_empty_str(&v, "cipher"))
        .or_else(|| json_non_empty_str(&v, "security"))
        .unwrap_or_else(|| "auto".to_string());

    let name = json_non_empty_str(&v, "ps")
        .or_else(|| fragment.filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| format!("VMess-{server}"));

    let net = json_non_empty_str(&v, "net")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".to_string());
    let typ = json_non_empty_str(&v, "type").unwrap_or_else(|| "none".to_string());
    let host = json_non_empty_str(&v, "host");
    let path = json_non_empty_str(&v, "path");

    let transport = match net.as_str() {
        "ws" => TransportSettings::Ws {
            path: path.unwrap_or_else(|| "/".to_string()),
            host,
        },
        "grpc" => TransportSettings::Grpc {
            service_name: path
                .or_else(|| json_non_empty_str(&v, "serviceName"))
                .unwrap_or_default(),
        },
        "httpupgrade" => TransportSettings::HttpUpgrade {
            path: path.unwrap_or_else(|| "/".to_string()),
            host,
        },
        "xhttp" | "splithttp" => TransportSettings::Xhttp {
            path: path.unwrap_or_else(|| "/".to_string()),
            host: host.clone(),
            mode: Some(typ).filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("none")),
        },
        _ => TransportSettings::Tcp,
    };

    let is_reality = matches!(
        v.get("tls")
            .and_then(|t| t.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("reality")
    );
    let reality = if is_reality {
        Some(RealityConfig {
            public_key: json_non_empty_str(&v, "pbk").unwrap_or_default(),
            short_id: json_non_empty_str(&v, "sid").unwrap_or_default(),
            spider_x: json_non_empty_str(&v, "spx"),
        })
    } else {
        None
    };

    let tls_enabled = reality.is_some()
        || match v.get("tls") {
            Some(serde_json::Value::Bool(b)) => *b,
            Some(serde_json::Value::Number(n)) => n.as_u64() == Some(1),
            Some(serde_json::Value::String(s)) => {
                matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "tls" | "1" | "true" | "yes"
                )
            }
            _ => false,
        };

    let alpn = match v.get("alpn") {
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|item| item.as_str().map(str::trim))
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        Some(serde_json::Value::String(s)) => split_csv(Some(s)),
        _ => Vec::new(),
    };

    let insecure = json_bool(&v, "allowInsecure") || json_bool(&v, "insecure");

    let sni = json_non_empty_str(&v, "sni").or_else(|| {
        if tls_enabled && net == "tcp" {
            json_non_empty_str(&v, "host")
        } else {
            None
        }
    });

    let tls = TlsSettings {
        enabled: tls_enabled,
        server_name: sni,
        alpn,
        insecure,
        fingerprint: json_non_empty_str(&v, "fp"),
        cert_sha256_pin: json_non_empty_str(&v, "pinSHA256")
            .or_else(|| json_non_empty_str(&v, "pinsha256")),
        reality,
    };

    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::Vmess(VmessConfig {
            uuid,
            alter_id,
            security,
            tls,
            transport,
        }),
    );
    if let Some(udp_val) = v.get("udp") {
        match udp_val {
            serde_json::Value::Bool(b) => node.dial_opts.udp = *b,
            serde_json::Value::Number(n) => node.dial_opts.udp = n.as_u64() != Some(0),
            serde_json::Value::String(s) => {
                let t = s.trim().to_ascii_lowercase();
                if matches!(t.as_str(), "0" | "false" | "no" | "off") {
                    node.dial_opts.udp = false;
                } else if matches!(t.as_str(), "1" | "true" | "yes" | "on") {
                    node.dial_opts.udp = true;
                }
            }
            _ => {}
        }
    }
    node.dial_opts.tfo = json_bool(&v, "tfo");
    node.dial_opts.udp_over_tcp = json_bool(&v, "uot");
    node.dial_opts.mux_enabled = json_bool(&v, "mux");
    node.dial_opts.mux_protocol = json_non_empty_str(&v, "mux_proto");
    node.dial_opts.mux_max_streams = json_u16(&v, "mux_streams");
    node.dial_opts.ech_enabled = json_bool(&v, "ech");
    node.dial_opts.ech_config = json_non_empty_str(&v, "ech_config");
    if node.dial_opts.ech_config.is_some() {
        node.dial_opts.ech_enabled = true;
    }
    node.dial_opts.mtls_cert_pem = json_non_empty_str(&v, "mtls_cert");
    node.dial_opts.mtls_key_pem = json_non_empty_str(&v, "mtls_key");
    Ok(node)
}

fn parse_http_proxy(raw: &str) -> Result<StandaloneNode> {
    let url = parse_url_with_flex_userinfo(raw)?;
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    let default_port = if is_https { 443 } else { 80 };
    let (server, port) = extract_host_port(&url, default_port)?;
    let username = Some(percent_decode(url.username())).filter(|s| !s.is_empty());
    let password = url.password().map(percent_decode).filter(|s| !s.is_empty());
    let q = query_map(&url);
    let name = extract_fragment_name(&url, &format!("HTTP-{server}"));

    let tls = if is_https || is_truthy(q.get("tls")) {
        TlsSettings {
            enabled: true,
            server_name: q.get("sni").cloned().filter(|s| !s.is_empty()),
            alpn: split_csv(q.get("alpn")),
            insecure: is_truthy(q.get("allowInsecure").or_else(|| q.get("insecure"))),
            fingerprint: q.get("fp").cloned().filter(|s| !s.is_empty()),
            cert_sha256_pin: q
                .get("pinSHA256")
                .or_else(|| q.get("pinsha256"))
                .cloned()
                .filter(|s| !s.is_empty()),
            reality: None,
        }
    } else {
        TlsSettings::default()
    };

    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::HttpProxy(HttpProxyConfig {
            username,
            password,
            tls,
        }),
    );
    apply_dial_opt_params(&q, &mut node.dial_opts);
    Ok(node)
}

fn parse_ssh(raw: &str) -> Result<StandaloneNode> {
    let url = parse_url_with_flex_userinfo(raw)?;
    let (server, port) = extract_host_port(&url, 22)?;
    let decoded_user = percent_decode(url.username());
    let user = if decoded_user.is_empty() {
        "root".to_string()
    } else {
        decoded_user
    };
    let password = url.password().map(percent_decode).filter(|s| !s.is_empty());
    let q = query_map(&url);
    let private_key = q
        .get("private_key")
        .or_else(|| q.get("pk"))
        .cloned()
        .filter(|s| !s.is_empty());
    let private_key_passphrase = q
        .get("private_key_passphrase")
        .or_else(|| q.get("passphrase"))
        .or_else(|| q.get("pk_passphrase"))
        .cloned()
        .filter(|s| !s.is_empty());
    let host_key = q
        .get("host_key")
        .or_else(|| q.get("hk"))
        .cloned()
        .filter(|s| !s.is_empty());
    let name = extract_fragment_name(&url, &format!("SSH-{server}"));

    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::Ssh(SshConfig {
            user,
            password,
            private_key,
            private_key_passphrase,
            host_key,
        }),
    );
    apply_dial_opt_params(&q, &mut node.dial_opts);
    Ok(node)
}

fn json_non_empty_str(v: &serde_json::Value, key: &str) -> Option<String> {
    match v.get(key) {
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn json_bool(v: &serde_json::Value, key: &str) -> bool {
    match v.get(key) {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Number(n)) => n.as_u64() == Some(1),
        Some(serde_json::Value::String(s)) => {
            matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        }
        _ => false,
    }
}

fn json_u16(v: &serde_json::Value, key: &str) -> Option<u16> {
    match v.get(key) {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn parse_transport(q: &HashMap<String, String>) -> TransportSettings {
    match q
        .get("type")
        .or_else(|| q.get("net"))
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("ws") => TransportSettings::Ws {
            path: q.get("path").cloned().unwrap_or_else(|| "/".to_string()),
            host: q.get("host").cloned().filter(|s| !s.is_empty()),
        },
        Some("grpc") => TransportSettings::Grpc {
            service_name: q
                .get("serviceName")
                .or_else(|| q.get("service_name"))
                .cloned()
                .unwrap_or_default(),
        },
        Some("httpupgrade") => TransportSettings::HttpUpgrade {
            path: q.get("path").cloned().unwrap_or_else(|| "/".to_string()),
            host: q.get("host").cloned().filter(|s| !s.is_empty()),
        },
        Some("xhttp") | Some("splithttp") => TransportSettings::Xhttp {
            path: q.get("path").cloned().unwrap_or_else(|| "/".to_string()),
            host: q.get("host").cloned().filter(|s| !s.is_empty()),
            mode: q.get("mode").cloned().filter(|s| !s.is_empty()),
        },
        _ => TransportSettings::Tcp,
    }
}

fn push_transport_params(transport: &TransportSettings, params: &mut Vec<(String, String)>) {
    match transport {
        TransportSettings::Tcp => params.push(("type".to_string(), "tcp".to_string())),
        TransportSettings::Ws { path, host } => {
            params.push(("type".to_string(), "ws".to_string()));
            params.push(("path".to_string(), path.clone()));
            if let Some(h) = host {
                params.push(("host".to_string(), h.clone()));
            }
        }
        TransportSettings::Grpc { service_name } => {
            params.push(("type".to_string(), "grpc".to_string()));
            params.push(("serviceName".to_string(), service_name.clone()));
        }
        TransportSettings::HttpUpgrade { path, host } => {
            params.push(("type".to_string(), "httpupgrade".to_string()));
            params.push(("path".to_string(), path.clone()));
            if let Some(h) = host {
                params.push(("host".to_string(), h.clone()));
            }
        }
        TransportSettings::Xhttp { path, host, mode } => {
            params.push(("type".to_string(), "xhttp".to_string()));
            params.push(("path".to_string(), path.clone()));
            if let Some(h) = host {
                params.push(("host".to_string(), h.clone()));
            }
            if let Some(m) = mode {
                params.push(("mode".to_string(), m.clone()));
            }
        }
    }
}

fn push_common_tls_params(tls: &TlsSettings, params: &mut Vec<(String, String)>) {
    if let Some(sni) = &tls.server_name {
        params.push(("sni".to_string(), sni.clone()));
    }
    if let Some(fp) = &tls.fingerprint {
        params.push(("fp".to_string(), fp.clone()));
    }
    if let Some(pin) = &tls.cert_sha256_pin {
        params.push(("pinSHA256".to_string(), pin.clone()));
    }
    if !tls.alpn.is_empty() {
        params.push(("alpn".to_string(), tls.alpn.join(",")));
    }
    if tls.insecure {
        params.push(("allowInsecure".to_string(), "1".to_string()));
    }
}

fn push_dial_opt_params(opts: &NodeDialOptions, params: &mut Vec<(String, String)>) {
    if !opts.udp {
        params.push(("udp".to_string(), "0".to_string()));
    }
    if opts.tfo {
        params.push(("tfo".to_string(), "1".to_string()));
    }
    if opts.udp_over_tcp {
        params.push(("uot".to_string(), "1".to_string()));
    }
    if opts.mux_enabled {
        params.push(("mux".to_string(), "1".to_string()));
        if let Some(proto) = &opts.mux_protocol
            && !proto.is_empty()
        {
            params.push(("mux-proto".to_string(), proto.clone()));
        }
        if let Some(streams) = opts.mux_max_streams {
            params.push(("mux-streams".to_string(), streams.to_string()));
        }
    }
    if opts.ech_enabled {
        params.push(("ech".to_string(), "1".to_string()));
    }
    if let Some(ech_cfg) = &opts.ech_config
        && !ech_cfg.is_empty()
    {
        params.push(("ech-config".to_string(), ech_cfg.clone()));
    }
    if let Some(cert) = &opts.mtls_cert_pem
        && !cert.is_empty()
    {
        params.push(("mtls-cert".to_string(), cert.clone()));
    }
    if let Some(key) = &opts.mtls_key_pem
        && !key.is_empty()
    {
        params.push(("mtls-key".to_string(), key.clone()));
    }
}

fn apply_dial_opt_params(q: &HashMap<String, String>, opts: &mut NodeDialOptions) {
    if let Some(u) = q.get("udp") {
        let v = u.trim().to_ascii_lowercase();
        if matches!(v.as_str(), "0" | "false" | "no" | "off") {
            opts.udp = false;
        } else if matches!(v.as_str(), "1" | "true" | "yes" | "on") {
            opts.udp = true;
        }
    }
    if is_truthy(
        q.get("tfo")
            .or_else(|| q.get("fast-open"))
            .or_else(|| q.get("tcp_fast_open")),
    ) {
        opts.tfo = true;
    }
    if is_truthy(
        q.get("uot")
            .or_else(|| q.get("udp_over_tcp"))
            .or_else(|| q.get("udp-over-tcp")),
    ) {
        opts.udp_over_tcp = true;
    }
    if is_truthy(q.get("mux").or_else(|| q.get("smux"))) {
        opts.mux_enabled = true;
    }
    if let Some(mp) = q
        .get("mux-proto")
        .or_else(|| q.get("mux_protocol"))
        .or_else(|| q.get("smux-protocol"))
        .filter(|s| !s.is_empty())
    {
        opts.mux_protocol = Some(mp.clone());
        opts.mux_enabled = true;
    }
    if let Some(ms) = q
        .get("mux-streams")
        .or_else(|| q.get("mux_max_streams"))
        .and_then(|v| v.parse::<u16>().ok())
    {
        opts.mux_max_streams = Some(ms);
        opts.mux_enabled = true;
    }
    if is_truthy(q.get("ech")) {
        opts.ech_enabled = true;
    }
    if let Some(ec) = q
        .get("ech-config")
        .or_else(|| q.get("ech_config"))
        .filter(|s| !s.is_empty())
    {
        opts.ech_config = Some(ec.clone());
        opts.ech_enabled = true;
    }
    if let Some(cert) = q
        .get("mtls-cert")
        .or_else(|| q.get("mtls_cert"))
        .filter(|s| !s.is_empty())
    {
        opts.mtls_cert_pem = Some(cert.clone());
    }
    if let Some(key) = q
        .get("mtls-key")
        .or_else(|| q.get("mtls_key"))
        .filter(|s| !s.is_empty())
    {
        opts.mtls_key_pem = Some(key.clone());
    }
}

fn extract_host_port(url: &Url, default_port: u16) -> Result<(String, u16)> {
    let host = url
        .host_str()
        .ok_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr("缺少服务器地址", "Missing server address").to_string(),
            )
        })?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    if host.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr("服务器地址为空", "The server address is empty").to_string(),
        ));
    }
    let port = url.port().unwrap_or(default_port);
    if port == 0 {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr("端口不能为 0", "The port cannot be 0").to_string(),
        ));
    }
    Ok((host, port))
}

fn split_host_port_strict(hostport: &str, label: &str) -> Result<(String, u16)> {
    let trimmed = hostport.trim();
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (h, p) = rest.split_once("]:").ok_or_else(|| {
            IrError::InvalidShareLink(crate::trf!(
                "{label} IPv6 地址格式无效或缺少端口",
                "{label}: invalid IPv6 address or missing port"
            ))
        })?;
        (h.trim(), p.trim())
    } else {
        let (h, p) = trimmed.rsplit_once(':').ok_or_else(|| {
            IrError::InvalidShareLink(crate::trf!("{label} 缺少端口", "{label}: missing port"))
        })?;
        if h.contains(':') {
            return Err(IrError::InvalidShareLink(crate::trf!(
                "{label} IPv6 地址必须使用 [addr]:port 格式",
                "{label}: IPv6 addresses must use the [addr]:port form"
            )));
        }
        (h.trim(), p.trim())
    };
    if host.is_empty() {
        return Err(IrError::InvalidShareLink(crate::trf!(
            "{label} 缺少服务器地址",
            "{label}: missing server address"
        )));
    }
    let port: u16 = port_str.parse().ok().filter(|&p| p > 0).ok_or_else(|| {
        IrError::InvalidShareLink(crate::trf!("{label} 端口无效", "{label}: invalid port"))
    })?;
    Ok((host.to_string(), port))
}

fn extract_fragment_name(url: &Url, fallback: &str) -> String {
    url.fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

/// Parses a raw RFC 3986 query string without converting literal `+` into space (`0x20`),
/// preserving Base64 keys (`publickey`, `presharedkey`, `pbk`, `host_key`) intact.
fn parse_raw_query(query: Option<&str>) -> Vec<(String, String)> {
    let Some(qs) = query else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for seg in qs.split('&') {
        if seg.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match seg.split_once('=') {
            Some((k, v)) => (k, v),
            None => (seg, ""),
        };
        out.push((percent_decode(raw_k), percent_decode(raw_v)));
    }
    out
}

fn query_map(url: &Url) -> HashMap<String, String> {
    parse_raw_query(url.query()).into_iter().collect()
}

fn split_csv(val: Option<&String>) -> Vec<String> {
    val.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

fn is_truthy(val: Option<&String>) -> bool {
    val.map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn parse_port_range_with_interval(raw: &str, hop_interval_secs: u32) -> Option<PortHopping> {
    let (a, b) = raw.split_once('-').or_else(|| raw.split_once(':'))?;
    let start_port: u16 = a.trim().parse().ok()?;
    let end_port: u16 = b.trim().parse().ok()?;
    if start_port > 0 && end_port >= start_port {
        Some(PortHopping {
            start_port,
            end_port,
            hop_interval_secs,
        })
    } else {
        None
    }
}

fn parse_reserved(raw: &str) -> Option<[u8; 3]> {
    let nums: Vec<u8> = raw
        .split(',')
        .filter_map(|p| p.trim().parse::<u8>().ok())
        .collect();
    if nums.len() == 3 {
        Some([nums[0], nums[1], nums[2]])
    } else {
        None
    }
}

pub(crate) fn decode_base64_flex(input: &str) -> Result<Vec<u8>> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    general_purpose::STANDARD
        .decode(&cleaned)
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| general_purpose::URL_SAFE.decode(&cleaned))
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&cleaned))
        .map_err(|e| {
            IrError::InvalidShareLink(crate::trf!(
                "Base64 解码失败: {e}",
                "Base64 decoding failed: {e}"
            ))
        })
}

fn format_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn percent_encode(input: &str) -> String {
    utf8_percent_encode(input, URI_COMPONENT_SET).to_string()
}

fn percent_decode(input: &str) -> String {
    percent_decode_str(input).decode_utf8_lossy().into_owned()
}

/// Encodes query parameters using strict RFC 3986 percent-encoding (`%20` for spaces, `%2B` for `+`),
/// avoiding `application/x-www-form-urlencoded` `+` ambiguity.
fn encode_query(params: &[(String, String)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn parse_ssr(raw: &str) -> Result<StandaloneNode> {
    let body = if raw.len() >= 6 && raw[..6].eq_ignore_ascii_case("ssr://") {
        raw[6..].trim()
    } else {
        raw.trim()
    };
    let decoded_bytes = decode_base64_flex(body)?;
    let decoded = String::from_utf8(decoded_bytes).map_err(|e| {
        IrError::InvalidShareLink(crate::trf!(
            "SSR UTF-8 解码失败: {e}",
            "SSR UTF-8 decoding failed: {e}"
        ))
    })?;

    let (main_part, query_part) = match decoded.split_once("/?") {
        Some((m, q)) => (m, Some(q)),
        None => match decoded.split_once('?') {
            Some((m, q)) => (m.trim_end_matches('/'), Some(q)),
            None => (decoded.as_str(), None),
        },
    };

    // Format: host:port:protocol:method:obfs:base64pass (host may be IPv6 with colons, so split from right!)
    let mut rparts = main_part.rsplitn(6, ':');
    let pw_b64 = rparts.next().ok_or_else(|| {
        IrError::InvalidShareLink(
            crate::i18n::tr("SSR 缺少密码段", "SSR is missing the password").to_string(),
        )
    })?;
    let obfs = rparts.next().ok_or_else(|| {
        IrError::InvalidShareLink(
            crate::i18n::tr("SSR 缺少 obfs", "SSR is missing obfs").to_string(),
        )
    })?;
    let method = rparts.next().ok_or_else(|| {
        IrError::InvalidShareLink(
            crate::i18n::tr("SSR 缺少加密方式", "SSR is missing the cipher").to_string(),
        )
    })?;
    let protocol = rparts.next().ok_or_else(|| {
        IrError::InvalidShareLink(
            crate::i18n::tr("SSR 缺少 protocol", "SSR is missing protocol").to_string(),
        )
    })?;
    let port_str = rparts.next().ok_or_else(|| {
        IrError::InvalidShareLink(
            crate::i18n::tr("SSR 缺少端口", "SSR is missing the port").to_string(),
        )
    })?;
    let server = rparts
        .next()
        .ok_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr("SSR 缺少服务器地址", "SSR is missing the server address")
                    .to_string(),
            )
        })?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    if server.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr("SSR 服务器地址为空", "The SSR server address is empty").to_string(),
        ));
    }
    let port: u16 = port_str.parse().ok().filter(|&p| p > 0).ok_or_else(|| {
        IrError::InvalidShareLink(
            crate::i18n::tr("SSR 端口无效", "The SSR port is invalid").to_string(),
        )
    })?;

    let password = decode_base64_flex(pw_b64)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_else(|| pw_b64.to_string());

    let mut obfs_param = None;
    let mut protocol_param = None;
    let mut name = format!("SSR-{server}");
    let mut raw_q_map = HashMap::new();

    if let Some(qs) = query_part {
        for (k, v) in parse_raw_query(Some(qs)) {
            match k.as_str() {
                "obfsparam" | "protoparam" | "remarks" => {
                    let decoded_val = decode_base64_flex(&v)
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                        .unwrap_or(v);
                    match k.as_str() {
                        "obfsparam" if !decoded_val.is_empty() => obfs_param = Some(decoded_val),
                        "protoparam" if !decoded_val.is_empty() => {
                            protocol_param = Some(decoded_val);
                        }
                        "remarks" if !decoded_val.trim().is_empty() => {
                            name = decoded_val.trim().to_string();
                        }
                        _ => {}
                    }
                }
                _ => {
                    raw_q_map.insert(k, v);
                }
            }
        }
    }

    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::Ssr(SsrConfig {
            method: method.to_string(),
            password,
            protocol: protocol.to_string(),
            protocol_param,
            obfs: obfs.to_string(),
            obfs_param,
        }),
    );
    apply_dial_opt_params(&raw_q_map, &mut node.dial_opts);
    Ok(node)
}

fn parse_snell(raw: &str) -> Result<StandaloneNode> {
    let url = parse_url_with_flex_userinfo(raw)?;
    let (server, port) = extract_host_port(&url, 8388)?;
    let q = query_map(&url);
    let psk = {
        let u = percent_decode(url.username());
        if !u.is_empty() {
            u
        } else {
            q.get("psk").cloned().unwrap_or_default()
        }
    };
    if psk.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr("Snell 缺少 psk 密钥", "Snell is missing the psk").to_string(),
        ));
    }
    let version = match q.get("version") {
        Some(v) => {
            let parsed = v.trim().parse::<u8>().map_err(|_| {
                IrError::InvalidShareLink(crate::trf!(
                    "Snell 版本号无效: {v}",
                    "Invalid Snell version: {v}"
                ))
            })?;
            if !(3..=5).contains(&parsed) {
                return Err(IrError::InvalidShareLink(crate::trf!(
                    "Snell 仅支持 v3–v5，不支持 v{parsed}",
                    "Snell supports v3-v5 only, not v{parsed}"
                )));
            }
            parsed
        }
        None => 4,
    };
    let obfs_mode = q.get("obfs").cloned().filter(|s| !s.is_empty());
    let obfs_host = q
        .get("obfs-host")
        .or_else(|| q.get("obfs_host"))
        .cloned()
        .filter(|s| !s.is_empty());
    let name = extract_fragment_name(&url, &format!("Snell-{server}"));
    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::Snell(SnellConfig {
            psk,
            version,
            obfs_mode,
            obfs_host,
        }),
    );
    apply_dial_opt_params(&q, &mut node.dial_opts);
    Ok(node)
}

fn parse_hysteria1(raw: &str) -> Result<StandaloneNode> {
    let normalized = if raw.len() >= 5 && raw[..5].eq_ignore_ascii_case("hy://") {
        format!("hysteria://{}", &raw[5..])
    } else {
        raw.to_string()
    };
    let url = parse_url_with_flex_userinfo(&normalized)?;
    let (server, port) = extract_host_port(&url, 443)?;
    let q = query_map(&url);
    let auth_str = q
        .get("auth")
        .cloned()
        .or_else(|| {
            let u = percent_decode(url.username());
            if u.is_empty() { None } else { Some(u) }
        })
        .unwrap_or_default();
    let protocol = q
        .get("protocol")
        .cloned()
        .unwrap_or_else(|| "udp".to_string());
    let obfs = q
        .get("obfsParam")
        .or_else(|| q.get("obfs"))
        .cloned()
        .filter(|s| !s.is_empty());
    let up_mbps = q.get("upmbps").and_then(|v| v.parse::<u32>().ok());
    let down_mbps = q.get("downmbps").and_then(|v| v.parse::<u32>().ok());
    let sni = q
        .get("peer")
        .or_else(|| q.get("sni"))
        .cloned()
        .filter(|s| !s.is_empty());
    let tls = TlsSettings {
        enabled: true,
        server_name: sni,
        alpn: split_csv(q.get("alpn")),
        insecure: is_truthy(q.get("insecure").or_else(|| q.get("allowInsecure"))),
        fingerprint: q
            .get("fp")
            .or_else(|| q.get("fingerprint"))
            .cloned()
            .filter(|s| !s.is_empty()),
        cert_sha256_pin: q
            .get("pinSHA256")
            .or_else(|| q.get("pinsha256"))
            .cloned()
            .filter(|s| !s.is_empty()),
        reality: None,
    };
    let name = extract_fragment_name(&url, &format!("HY1-{server}"));
    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::Hysteria(Hysteria1Config {
            auth_str,
            protocol,
            obfs,
            up_mbps,
            down_mbps,
            tls,
        }),
    );
    apply_dial_opt_params(&q, &mut node.dial_opts);
    Ok(node)
}

fn parse_mieru(raw: &str) -> Result<StandaloneNode> {
    let url = parse_url_with_flex_userinfo(raw)?;
    let (server, port) = extract_host_port(&url, 2012)?;
    let username = percent_decode(url.username());
    let password = url.password().map(percent_decode).unwrap_or_default();
    if username.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr("Mieru 缺少用户名", "Mieru is missing the username").to_string(),
        ));
    }
    let q = query_map(&url);
    let transport = q
        .get("transport")
        .cloned()
        .unwrap_or_else(|| "TCP".to_string());
    let multiplexing = q.get("multiplexing").cloned().filter(|s| !s.is_empty());
    let port_range = q
        .get("port-range")
        .or_else(|| q.get("port_range"))
        .cloned()
        .filter(|s| !s.is_empty());
    let name = extract_fragment_name(&url, &format!("Mieru-{server}"));
    let mut node = StandaloneNode::new(
        name,
        server,
        port,
        ProtocolConfig::Mieru(MieruConfig {
            username,
            password,
            transport,
            multiplexing,
            port_range,
        }),
    );
    apply_dial_opt_params(&q, &mut node.dial_opts);
    Ok(node)
}
