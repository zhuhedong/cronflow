use std::collections::{HashMap, HashSet};

use coreflow_ir::{
    CoreKind, GroupId, NodeId, OutboundTarget, ProtocolConfig, ProxyGroup, RoutingMode,
    StandaloneNode, TlsSettings, TrafficRuleKind, TransportSettings, UnifiedIrBundle,
};
use serde_json::{Value, json};

use crate::compiler::{
    CompileOptions, CompiledArtifact, CoreCompiler, build_dynamic_inbound_map, chain_hop_tag,
    group_tag, node_tag, resolve_outbound_tag,
};
use crate::override_engine::{deep_merge_json, run_js_override};
use crate::{AdapterError, Result};

pub struct XrayCompiler;

enum XrayGroupResolved<'a> {
    Node(&'a StandaloneNode),
    Chain(coreflow_ir::ChainId),
    Direct,
    Block,
}

fn resolve_xray_group<'a>(
    group: &ProxyGroup,
    bundle: &'a UnifiedIrBundle,
    nodes_by_id: &HashMap<NodeId, &'a StandaloneNode>,
    groups_by_id: &HashMap<GroupId, &'a ProxyGroup>,
    compiled_node_ids: &HashSet<NodeId>,
    visited: &mut HashSet<GroupId>,
) -> XrayGroupResolved<'a> {
    if !visited.insert(group.id) {
        return XrayGroupResolved::Direct;
    }

    let resolved_nodes: Vec<NodeId> = group
        .resolve_matching_nodes(&bundle.nodes)
        .into_iter()
        .filter(|id| compiled_node_ids.contains(id))
        .collect();

    if let Some(sel) = &group.selected {
        match sel {
            OutboundTarget::Direct => return XrayGroupResolved::Direct,
            OutboundTarget::Block => return XrayGroupResolved::Block,
            OutboundTarget::Chain(cid) => {
                if bundle.chains.iter().any(|c| c.id == *cid) {
                    return XrayGroupResolved::Chain(*cid);
                }
            }
            OutboundTarget::Node(nid) => {
                if let Some(node) = nodes_by_id.get(nid).copied()
                    && compiled_node_ids.contains(nid)
                {
                    return XrayGroupResolved::Node(node);
                }
            }
            OutboundTarget::Group(gid) => {
                if let Some(child) = groups_by_id.get(gid) {
                    return resolve_xray_group(
                        child,
                        bundle,
                        nodes_by_id,
                        groups_by_id,
                        compiled_node_ids,
                        visited,
                    );
                }
            }
            OutboundTarget::DefaultOutbound => {}
        }
    }

    if let Some(node) = resolved_nodes
        .iter()
        .find_map(|mid| nodes_by_id.get(mid).copied())
    {
        return XrayGroupResolved::Node(node);
    }

    for child_gid in &group.sub_groups {
        if let Some(child) = groups_by_id.get(child_gid) {
            let sub = resolve_xray_group(
                child,
                bundle,
                nodes_by_id,
                groups_by_id,
                compiled_node_ids,
                visited,
            );
            if !matches!(sub, XrayGroupResolved::Direct) || child.include_direct {
                return sub;
            }
        }
    }

    if group.include_direct {
        XrayGroupResolved::Direct
    } else if group.include_reject {
        XrayGroupResolved::Block
    } else {
        XrayGroupResolved::Direct
    }
}

fn normalize_xray_dns_server(raw: &str) -> String {
    let trimmed = raw.trim().split('#').next().unwrap_or("").trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("local")
        || trimmed.eq_ignore_ascii_case("system")
    {
        return "localhost".to_string();
    }
    if let Some(rest) = trimmed.strip_prefix("h3://") {
        return format!("https://{rest}");
    }
    if let Some(rest) = trimmed.strip_prefix("quic://") {
        return format!("https://{rest}");
    }
    if let Some(rest) = trimmed.strip_prefix("tls://") {
        return format!("https://{rest}/dns-query");
    }
    trimmed.to_string()
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

impl CoreCompiler for XrayCompiler {
    fn kind(&self) -> CoreKind {
        CoreKind::Xray
    }

    fn compile(&self, bundle: &UnifiedIrBundle, opts: &CompileOptions) -> Result<CompiledArtifact> {
        let rt = &bundle.runtime;
        let nodes_by_id: HashMap<NodeId, &StandaloneNode> =
            bundle.nodes.iter().map(|n| (n.id, n)).collect();

        // Xray-core always generates dynamic local SOCKS5 inbounds when AppRules exist
        // so `coreflow-divert` achieves identical per-app independent outbounds across all 3 cores.
        let dynamic_inbounds =
            build_dynamic_inbound_map(bundle, opts.dynamic_port_base, "direct", "block")?;

        let mut inbounds = vec![
            json!({
                "tag": "socks-mixed",
                "listen": "127.0.0.1",
                "port": rt.mixed_port,
                "protocol": "socks",
                "settings": { "auth": "noauth", "udp": true },
                "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
            }),
            json!({
                "tag": "http-local",
                "listen": "127.0.0.1",
                "port": rt.mixed_port.saturating_add(1),
                "protocol": "http",
                "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
            }),
            json!({
                "tag": "api-in",
                "listen": "127.0.0.1",
                "port": rt.control_api_port,
                "protocol": "dokodemo-door",
                "settings": { "address": "127.0.0.1" }
            }),
            json!({
                "tag": "dns-in",
                "listen": "127.0.0.1",
                "port": 23953,
                "protocol": "dokodemo-door",
                "settings": { "address": "1.1.1.1", "port": 53, "network": "tcp,udp" }
            }),
        ];

        for dyn_in in &dynamic_inbounds {
            inbounds.push(json!({
                "tag": dyn_in.inbound_tag,
                "listen": dyn_in.listen_addr,
                "port": dyn_in.listen_port,
                "protocol": "socks",
                "settings": {
                    "auth": "password",
                    "accounts": [{
                        "user": dyn_in.socks_user,
                        "pass": dyn_in.socks_pass
                    }],
                    "udp": true
                },
                "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
            }));
        }

        // Outbounds (default outbound placed FIRST per Xray convention, plus standalone + dialerProxy chains)
        let mut referenced_nodes: HashSet<NodeId> = HashSet::new();
        if let OutboundTarget::Node(id) = rt.default_outbound {
            referenced_nodes.insert(id);
        }
        for chain in &bundle.chains {
            referenced_nodes.extend(chain.hops.iter().copied());
        }
        for rule in bundle.app_rules.iter().filter(|r| r.enabled) {
            if let OutboundTarget::Node(id) = rule.target {
                referenced_nodes.insert(id);
            }
        }
        for rule in bundle.traffic_rules.iter().filter(|r| r.enabled) {
            if let OutboundTarget::Node(id) = rule.target {
                referenced_nodes.insert(id);
            }
        }

        let outbound_iface = opts.outbound_interface.as_deref();
        let mut outbounds: Vec<Value> = Vec::new();
        let mut compiled_node_ids: HashSet<NodeId> = HashSet::new();
        for node in &bundle.nodes {
            match compile_xray_outbound(node, node_tag(node.id), None, outbound_iface) {
                Ok(v) => {
                    compiled_node_ids.insert(node.id);
                    outbounds.push(v);
                }
                Err(err) => {
                    if referenced_nodes.contains(&node.id) {
                        return Err(err);
                    }
                }
            }
        }
        for chain in &bundle.chains {
            for (idx, hop_id) in chain.hops.iter().enumerate() {
                let node = nodes_by_id.get(hop_id).ok_or_else(|| {
                    AdapterError::Compile(format!("链路节点 {hop_id} 不存在"))
                })?;
                let tag = chain_hop_tag(chain.id, idx);
                let proxy_tag = if idx > 0 {
                    Some(chain_hop_tag(chain.id, idx - 1))
                } else {
                    None
                };
                outbounds.push(compile_xray_outbound(node, tag, proxy_tag, outbound_iface)?);
            }
        }

        let groups_by_id: HashMap<GroupId, &ProxyGroup> =
            bundle.proxy_groups.iter().map(|g| (g.id, g)).collect();
        for group in &bundle.proxy_groups {
            let g_tag = group_tag(group.id);
            let mut visited = HashSet::new();
            match resolve_xray_group(
                group,
                bundle,
                &nodes_by_id,
                &groups_by_id,
                &compiled_node_ids,
                &mut visited,
            ) {
                XrayGroupResolved::Node(chosen) => {
                    outbounds.push(compile_xray_outbound(chosen, g_tag, None, outbound_iface)?);
                }
                XrayGroupResolved::Chain(cid) => {
                    if let Some(chain) = bundle.chains.iter().find(|c| c.id == cid)
                        && let Some(last_hop_id) = chain.hops.last()
                        && let Some(last_node) = nodes_by_id.get(last_hop_id).copied()
                    {
                        let prev_tag = if chain.hops.len() >= 2 {
                            Some(chain_hop_tag(chain.id, chain.hops.len() - 2))
                        } else {
                            None
                        };
                        outbounds.push(compile_xray_outbound(
                            last_node,
                            g_tag,
                            prev_tag,
                            outbound_iface,
                        )?);
                    } else {
                        outbounds.push(attach_xray_interface(
                            json!({ "tag": g_tag, "protocol": "freedom" }),
                            outbound_iface,
                        ));
                    }
                }
                XrayGroupResolved::Block => {
                    outbounds.push(json!({ "tag": g_tag, "protocol": "blackhole" }));
                }
                XrayGroupResolved::Direct => {
                    outbounds.push(attach_xray_interface(
                        json!({ "tag": g_tag, "protocol": "freedom" }),
                        outbound_iface,
                    ));
                }
            }
        }
        outbounds.push(attach_xray_interface(
            json!({ "tag": "direct", "protocol": "freedom" }),
            outbound_iface,
        ));
        outbounds.push(json!({ "tag": "block", "protocol": "blackhole" }));
        outbounds.push(attach_xray_interface(
            json!({ "tag": "dns-out", "protocol": "dns" }),
            outbound_iface,
        ));

        let default_tag = match rt.routing_mode {
            RoutingMode::Direct => "direct".to_string(),
            RoutingMode::Global => {
                resolve_outbound_tag(&rt.default_outbound, bundle, "direct", "block")
            }
            RoutingMode::Rule => {
                if rt.app_whitelist_only {
                    "direct".to_string()
                } else {
                    resolve_outbound_tag(&rt.default_outbound, bundle, "direct", "block")
                }
            }
        };

        // Ensure `default_tag` sits at `outbounds[0]` (Xray's implicit default outbound).
        if let Some(pos) = outbounds
            .iter()
            .position(|o| o.get("tag").and_then(|t| t.as_str()) == Some(default_tag.as_str()))
            && pos > 0
        {
            let primary = outbounds.remove(pos);
            outbounds.insert(0, primary);
        }

        // Highest-priority routing rules
        let mut rules: Vec<Value> = vec![
            json!({
                "type": "field",
                "inboundTag": ["api-in"],
                "outboundTag": "api"
            }),
            json!({
                "type": "field",
                "inboundTag": ["dns-in"],
                "outboundTag": "dns-out"
            }),
        ];

        if rt.routing_mode != RoutingMode::Direct && rt.geo_routing.bypass_lan {
            rules.push(json!({
                "type": "field",
                "ip": ["geoip:private"],
                "outboundTag": "direct"
            }));
        }

        if rt.routing_mode != RoutingMode::Direct {
            for dyn_in in &dynamic_inbounds {
                if rt.routing_mode == RoutingMode::Rule
                    && dyn_in.target == OutboundTarget::DefaultOutbound
                {
                    continue;
                }
                rules.push(json!({
                    "type": "field",
                    "inboundTag": [dyn_in.inbound_tag],
                    "outboundTag": dyn_in.target_outbound_tag
                }));
            }
        }

        if rt.routing_mode == RoutingMode::Rule && !rt.app_whitelist_only {
            let mut sorted_traffic: Vec<_> =
                bundle.traffic_rules.iter().filter(|r| r.enabled).collect();
            sorted_traffic.sort_by_key(|r| r.priority);
            for tr in sorted_traffic {
                let p = tr.payload.trim();
                if p.is_empty() {
                    continue;
                }
                let out_tag = resolve_outbound_tag(&tr.target, bundle, "direct", "block");
                let rule_obj = match tr.kind {
                    TrafficRuleKind::Domain => json!({
                        "type": "field",
                        "domain": [format!("full:{p}")],
                        "outboundTag": out_tag
                    }),
                    TrafficRuleKind::DomainSuffix => json!({
                        "type": "field",
                        "domain": [format!("domain:{}", p.trim_start_matches('.'))],
                        "outboundTag": out_tag
                    }),
                    TrafficRuleKind::DomainKeyword => json!({
                        "type": "field",
                        "domain": [p],
                        "outboundTag": out_tag
                    }),
                    TrafficRuleKind::DomainRegex => json!({
                        "type": "field",
                        "domain": [format!("regexp:{p}")],
                        "outboundTag": out_tag
                    }),
                    TrafficRuleKind::IpCidr => json!({
                        "type": "field",
                        "ip": [p],
                        "outboundTag": out_tag
                    }),
                    TrafficRuleKind::SrcIpCidr => json!({
                        "type": "field",
                        "source": [p],
                        "outboundTag": out_tag
                    }),
                    TrafficRuleKind::SrcPort => json!({
                        "type": "field",
                        "sourcePort": p.replace(':', "-"),
                        "outboundTag": out_tag
                    }),
                    TrafficRuleKind::Network => json!({
                        "type": "field",
                        "network": p.to_ascii_lowercase(),
                        "outboundTag": out_tag
                    }),
                    TrafficRuleKind::IpAsn
                    | TrafficRuleKind::LogicalAnd
                    | TrafficRuleKind::LogicalOr
                    | TrafficRuleKind::LogicalNot => continue,
                    TrafficRuleKind::GeoSite => {
                        let slug = p
                            .strip_prefix("geosite-")
                            .or_else(|| p.strip_prefix("GEOSITE-"))
                            .unwrap_or(p);
                        json!({
                            "type": "field",
                            "domain": [format!("geosite:{slug}")],
                            "outboundTag": out_tag
                        })
                    }
                    TrafficRuleKind::GeoIp => {
                        let slug = p
                            .strip_prefix("geoip-")
                            .or_else(|| p.strip_prefix("GEOIP-"))
                            .unwrap_or(p);
                        json!({
                            "type": "field",
                            "ip": [format!("geoip:{slug}")],
                            "outboundTag": out_tag
                        })
                    }
                    TrafficRuleKind::DstPort => json!({
                        "type": "field",
                        "port": p.replace(':', "-"),
                        "outboundTag": out_tag
                    }),
                    TrafficRuleKind::RuleSet => {
                        let lower = p.to_ascii_lowercase();
                        if let Some(slug) = lower.strip_prefix("geoip-") {
                            json!({
                                "type": "field",
                                "ip": [format!("geoip:{slug}")],
                                "outboundTag": out_tag
                            })
                        } else {
                            let slug = lower.strip_prefix("geosite-").unwrap_or(&lower);
                            json!({
                                "type": "field",
                                "domain": [format!("geosite:{slug}")],
                                "outboundTag": out_tag
                            })
                        }
                    }
                };
                rules.push(rule_obj);
            }

            if rt.geo_routing.block_ads {
                rules.push(json!({
                    "type": "field",
                    "domain": ["geosite:category-ads-all"],
                    "outboundTag": "block"
                }));
            }
            if rt.geo_routing.bypass_cn {
                rules.push(json!({
                    "type": "field",
                    "domain": ["geosite:cn"],
                    "outboundTag": "direct"
                }));
                rules.push(json!({
                    "type": "field",
                    "ip": ["geoip:cn"],
                    "outboundTag": "direct"
                }));
            }
        }

        rules.push(json!({
            "type": "field",
            "network": "tcp,udp",
            "outboundTag": default_tag
        }));

        let remote_dns = normalize_xray_dns_server(&rt.dns.remote_dns);
        let domestic_dns = normalize_xray_dns_server(&rt.dns.domestic_dns);
        let dns_servers = if rt.routing_mode == RoutingMode::Rule && rt.geo_routing.bypass_cn {
            json!([
                {
                    "address": domestic_dns,
                    "domains": ["geosite:cn", "domain:lan", "domain:local"],
                    "expectIPs": ["geoip:cn"]
                },
                remote_dns
            ])
        } else if rt.routing_mode == RoutingMode::Direct {
            json!([domestic_dns, "localhost"])
        } else {
            json!([
                {
                    "address": "localhost",
                    "domains": ["domain:lan", "domain:local"]
                },
                remote_dns
            ])
        };

        let control_api_addr = format!("127.0.0.1:{}", rt.control_api_port);
        let mut root = json!({
            "log": { "loglevel": "warning" },
            "stats": {},
            "api": {
                "tag": "api",
                "services": ["StatsService"]
            },
            "policy": {
                "system": {
                    "statsInboundUplink": true,
                    "statsInboundDownlink": true,
                    "statsOutboundUplink": true,
                    "statsOutboundDownlink": true
                }
            },
            "dns": {
                "servers": dns_servers
            },
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": rules
            }
        });

        if rt.config_override.enabled && !rt.config_override.json_patch.trim().is_empty() {
            let patch: Value = serde_json::from_str(rt.config_override.json_patch.trim())
                .map_err(|e| AdapterError::Compile(format!("JSON 覆写片段解析失败: {e}")))?;
            if !patch.is_object() {
                return Err(AdapterError::Compile(
                    "JSON 覆写片段必须是顶层对象 ({...})".to_string(),
                ));
            }
            deep_merge_json(&mut root, &patch);
        }
        if rt.config_override.js_enabled && !rt.config_override.js_script.trim().is_empty() {
            root = run_js_override(&root, &rt.config_override.js_script, "CoreFlow")?;
        }

        // Security invariant: never allow overrides to enable HandlerService or expose api-in beyond loopback.
        if let Some(api_obj) = root.get_mut("api").and_then(|v| v.as_object_mut()) {
            api_obj.insert("services".to_string(), json!(["StatsService"]));
        }
        if let Some(inbs) = root.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
            for inb in inbs {
                if inb.get("tag").and_then(|t| t.as_str()) == Some("api-in") {
                    inb["listen"] = json!("127.0.0.1");
                }
            }
        }

        let config_content = serde_json::to_string_pretty(&root)
            .map_err(|e| AdapterError::Compile(e.to_string()))?;

        Ok(CompiledArtifact {
            core_kind: CoreKind::Xray,
            config_filename: "xray.json".to_string(),
            config_content,
            control_api_addr,
            control_api_secret: opts.control_api_secret.clone(),
            dynamic_inbounds,
            diagnostics: Vec::new(),
        })
    }
}

fn attach_xray_interface(mut obj: Value, outbound_interface: Option<&str>) -> Value {
    if let Some(iface) = outbound_interface.filter(|s| !s.is_empty()) {
        if !obj["streamSettings"].is_object() {
            obj["streamSettings"] = json!({});
        }
        if !obj["streamSettings"]["sockopt"].is_object() {
            obj["streamSettings"]["sockopt"] = json!({});
        }
        obj["streamSettings"]["sockopt"]["interface"] = json!(iface);
    }
    obj
}

fn compile_xray_outbound(
    node: &StandaloneNode,
    tag: String,
    proxy_tag: Option<String>,
    outbound_interface: Option<&str>,
) -> Result<Value> {
    let mut obj = match &node.protocol {
        ProtocolConfig::Vless(cfg) => json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": node.server,
                    "port": node.port,
                    "users": [{
                        "id": cfg.uuid,
                        "encryption": "none",
                        "flow": cfg.flow.clone().unwrap_or_default()
                    }]
                }]
            },
            "streamSettings": build_xray_stream(&cfg.tls, &cfg.transport)
        }),
        ProtocolConfig::Shadowsocks(cfg) => json!({
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": node.server,
                    "port": node.port,
                    "method": cfg.method,
                    "password": cfg.password
                }]
            }
        }),
        ProtocolConfig::WireGuard(cfg) => {
            let mut peer = json!({
                "publicKey": cfg.peer_public_key,
                "endpoint": format_host_port(&node.server, node.port),
            });
            if let Some(psk) = &cfg.preshared_key
                && !psk.trim().is_empty()
            {
                peer["preSharedKey"] = json!(psk);
            }
            let mut settings = json!({
                "secretKey": cfg.private_key,
                "address": cfg.local_addresses,
                "mtu": cfg.mtu,
                "peers": [peer]
            });
            if let Some(res) = cfg.reserved {
                settings["reserved"] = json!(res);
            }
            json!({
                "tag": tag,
                "protocol": "wireguard",
                "settings": settings
            })
        }
        ProtocolConfig::Trojan(cfg) => {
            let mut tls = cfg.tls.clone();
            tls.enabled = true;
            json!({
                "tag": tag,
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": node.server,
                        "port": node.port,
                        "password": cfg.password
                    }]
                },
                "streamSettings": build_xray_stream(&tls, &cfg.transport)
            })
        }
        ProtocolConfig::Socks5(cfg) => {
            let mut server = json!({
                "address": node.server,
                "port": node.port
            });
            if let Some(u) = &cfg.username
                && !u.is_empty()
            {
                server["users"] = json!([{
                    "user": u,
                    "pass": cfg.password.clone().unwrap_or_default()
                }]);
            }
            json!({
                "tag": tag,
                "protocol": "socks",
                "settings": { "servers": [server] }
            })
        }
        ProtocolConfig::Vmess(cfg) => {
            let sec = if cfg.security.trim().is_empty() {
                "auto"
            } else {
                cfg.security.trim()
            };
            json!({
                "tag": tag,
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": node.server,
                        "port": node.port,
                        "users": [{
                            "id": cfg.uuid,
                            "alterId": cfg.alter_id,
                            "security": sec
                        }]
                    }]
                },
                "streamSettings": build_xray_stream(&cfg.tls, &cfg.transport)
            })
        }
        ProtocolConfig::HttpProxy(cfg) => {
            let mut server = json!({
                "address": node.server,
                "port": node.port
            });
            if let Some(u) = &cfg.username
                && !u.is_empty() {
                    server["users"] = json!([{
                        "user": u,
                        "pass": cfg.password.clone().unwrap_or_default()
                    }]);
                }
            let mut o = json!({
                "tag": tag,
                "protocol": "http",
                "settings": { "servers": [server] }
            });
            if cfg.tls.enabled || cfg.tls.reality.is_some() {
                o["streamSettings"] = build_xray_stream(&cfg.tls, &TransportSettings::Tcp);
            }
            o
        }
        ProtocolConfig::Hysteria2(_)
        | ProtocolConfig::Hysteria(_)
        | ProtocolConfig::TuicV5(_)
        | ProtocolConfig::AnyTls(_)
        | ProtocolConfig::Ssh(_)
        | ProtocolConfig::Ssr(_)
        | ProtocolConfig::Snell(_)
        | ProtocolConfig::Mieru(_) => {
            return Err(AdapterError::Incompatible(format!(
                "Xray-core 不支持节点「{}」使用的协议 {}",
                node.name,
                node.protocol_kind().display_name()
            )));
        }
    };

    let has_vless_flow = matches!(
        &node.protocol,
        ProtocolConfig::Vless(v) if v.flow.as_deref().is_some_and(|f| !f.trim().is_empty())
    );
    if node.dial_opts.mux_enabled
        && !has_vless_flow
        && matches!(
            node.protocol_kind(),
            coreflow_ir::ProtocolKind::Vless
                | coreflow_ir::ProtocolKind::Vmess
                | coreflow_ir::ProtocolKind::Trojan
                | coreflow_ir::ProtocolKind::Shadowsocks
        )
    {
        obj["mux"] = json!({
            "enabled": true,
            "concurrency": node.dial_opts.mux_max_streams.unwrap_or(8)
        });
    }

    if let Some(ptag) = proxy_tag {
        // Modern Xray-core chain hopping via `streamSettings.sockopt.dialerProxy` (replaces deprecated `proxySettings`).
        if !obj["streamSettings"].is_object() {
            obj["streamSettings"] = json!({});
        }
        if !obj["streamSettings"]["sockopt"].is_object() {
            obj["streamSettings"]["sockopt"] = json!({});
        }
        obj["streamSettings"]["sockopt"]["dialerProxy"] = json!(ptag);
    } else {
        obj = attach_xray_interface(obj, outbound_interface);
    }
    Ok(obj)
}

fn build_xray_stream(tls: &TlsSettings, transport: &TransportSettings) -> Value {
    let mut stream = json!({
        "network": match transport {
            TransportSettings::Tcp => "tcp",
            TransportSettings::Ws { .. } => "ws",
            TransportSettings::Grpc { .. } => "grpc",
            TransportSettings::HttpUpgrade { .. } => "httpupgrade",
            TransportSettings::Xhttp { .. } => "xhttp",
        }
    });

    if let Some(reality) = &tls.reality {
        stream["security"] = json!("reality");
        stream["realitySettings"] = json!({
            "serverName": tls.server_name.clone().unwrap_or_default(),
            "fingerprint": tls.fingerprint.clone().unwrap_or_else(|| "chrome".to_string()),
            "publicKey": reality.public_key,
            "shortId": reality.short_id,
            "spiderX": reality.spider_x.clone().unwrap_or_else(|| "/".to_string())
        });
    } else if tls.enabled {
        stream["security"] = json!("tls");
        stream["tlsSettings"] = json!({
            "serverName": tls.server_name.clone().unwrap_or_default(),
            "allowInsecure": tls.insecure,
            "alpn": tls.alpn,
            "fingerprint": tls.fingerprint.clone().unwrap_or_else(|| "chrome".to_string())
        });
    }

    match transport {
        TransportSettings::Tcp => {}
        TransportSettings::Ws { path, host } => {
            let mut ws = json!({ "path": path });
            if let Some(h) = host {
                ws["headers"] = json!({ "Host": h });
            }
            stream["wsSettings"] = ws;
        }
        TransportSettings::Grpc { service_name } => {
            stream["grpcSettings"] = json!({ "serviceName": service_name });
        }
        TransportSettings::HttpUpgrade { path, host } => {
            let mut hu = json!({ "path": path });
            if let Some(h) = host {
                hu["host"] = json!(h);
            }
            stream["httpupgradeSettings"] = hu;
        }
        TransportSettings::Xhttp { path, host, mode } => {
            let mut xh = json!({ "path": path });
            if let Some(h) = host {
                xh["host"] = json!(h);
            }
            if let Some(m) = mode {
                xh["mode"] = json!(m);
            }
            stream["xhttpSettings"] = xh;
        }
    }

    stream
}
