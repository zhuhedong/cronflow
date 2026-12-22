use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use coreflow_ir::{
    ChainId, CoreKind, ESSENTIAL_DOMESTIC_FAKE_IP_FILTER, ESSENTIAL_SNIFF_SKIP_DOMAINS, GroupId,
    NodeDialOptions, NodeId, OutboundTarget, ProtocolConfig, ProxyGroup, RoutingMode,
    SnifferConfig, StandaloneNode, TlsSettings, TrafficRuleKind, TransportSettings,
    UnifiedIrBundle,
};
use serde_json::{Value, json};

use crate::compat::{
    collect_blocking_referenced_nodes, collect_reachable_entities, is_node_compatible_with_core,
};
use crate::compiler::{
    CompileOptions, CompiledArtifact, CoreCompiler, GroupDefaultDisposition, OutboundIndex,
    active_default_outbound_sub_id, build_dynamic_inbound_map_with_options, chain_hop_tag,
    collect_group_compatible_nodes, group_tag, is_catch_all_traffic_rule,
    is_traffic_rule_active_for_default_sub, node_tag, resolve_dialer_tag,
    resolve_group_default_disposition, resolved_group_ordered_entries,
    should_redirect_sub_group_rule,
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
    nodes_by_id: &HashMap<NodeId, &'a StandaloneNode>,
    groups_by_id: &HashMap<GroupId, &'a ProxyGroup>,
    resolved_group_nodes: &HashMap<GroupId, Vec<NodeId>>,
    compiled_node_ids: &HashSet<NodeId>,
    compiled_chain_ids: &HashSet<ChainId>,
    visited: &mut HashSet<GroupId>,
) -> XrayGroupResolved<'a> {
    if !visited.insert(group.id) {
        return XrayGroupResolved::Direct;
    }

    if let Some(sel) = &group.selected {
        match sel {
            OutboundTarget::Direct if group.include_direct => return XrayGroupResolved::Direct,
            OutboundTarget::Block if group.include_reject => return XrayGroupResolved::Block,
            OutboundTarget::Chain(cid) => {
                if compiled_chain_ids.contains(cid) {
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
                        nodes_by_id,
                        groups_by_id,
                        resolved_group_nodes,
                        compiled_node_ids,
                        compiled_chain_ids,
                        visited,
                    );
                }
            }
            _ => {}
        }
    }

    let ordered = resolved_group_ordered_entries(group, resolved_group_nodes.get(&group.id));
    for entry in ordered {
        match entry {
            OutboundTarget::Direct => return XrayGroupResolved::Direct,
            OutboundTarget::Block => return XrayGroupResolved::Block,
            OutboundTarget::Node(mid) => {
                if compiled_node_ids.contains(&mid)
                    && let Some(node) = nodes_by_id.get(&mid).copied()
                {
                    return XrayGroupResolved::Node(node);
                }
            }
            OutboundTarget::Chain(cid) => {
                if compiled_chain_ids.contains(&cid) {
                    return XrayGroupResolved::Chain(cid);
                }
            }
            OutboundTarget::Group(child_gid) => {
                if let Some(child) = groups_by_id.get(&child_gid) {
                    let sub = resolve_xray_group(
                        child,
                        nodes_by_id,
                        groups_by_id,
                        resolved_group_nodes,
                        compiled_node_ids,
                        compiled_chain_ids,
                        visited,
                    );
                    if !matches!(sub, XrayGroupResolved::Direct)
                        || child.include_direct
                        || !child.ordered_entries.is_empty()
                    {
                        return sub;
                    }
                }
            }
            OutboundTarget::DefaultOutbound => {}
        }
    }

    XrayGroupResolved::Direct
}

fn normalize_xray_dns_server(raw: &str) -> String {
    let trimmed = raw.trim().split('#').next().unwrap_or("").trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("local")
        || trimmed.eq_ignore_ascii_case("system")
    {
        return "localhost".to_string();
    }
    if let Some(rest) = trimmed.strip_prefix("udp://") {
        let host = rest.trim_end_matches('/');
        return host.strip_suffix(":53").unwrap_or(host).to_string();
    }
    if let Some(rest) = trimmed.strip_prefix("h3://") {
        let rest = rest.trim_end_matches('/');
        if rest.contains('/') {
            return format!("https://{rest}");
        }
        return format!("https://{rest}/dns-query");
    }
    if let Some(rest) = trimmed.strip_prefix("quic://") {
        return format!("quic+local://{}", rest.trim_end_matches('/'));
    }
    if let Some(rest) = trimmed.strip_prefix("tls://") {
        let authority = rest.split('/').next().unwrap_or(rest).trim();
        let host = authority.strip_suffix(":853").unwrap_or(authority);
        let lower = host.to_ascii_lowercase();
        let is_known_doh = host.parse::<IpAddr>().is_ok()
            || matches!(
                lower.as_str(),
                "dns.google"
                    | "cloudflare-dns.com"
                    | "one.one.one.one"
                    | "dns.alidns.com"
                    | "doh.pub"
                    | "dns.quad9.net"
            );
        if is_known_doh && !host.contains(':') {
            return format!("https://{host}/dns-query");
        }
        return format!("tcp://{host}");
    }
    trimmed.to_string()
}

fn build_xray_sniffing(sniffer: &SnifferConfig, include_quic: bool) -> Value {
    if !sniffer.enabled {
        return json!({ "enabled": false });
    }
    let mut dest_override: Vec<&str> = Vec::new();
    if sniffer.sniff_http {
        dest_override.push("http");
    }
    if sniffer.sniff_tls {
        dest_override.push("tls");
    }
    if include_quic && sniffer.sniff_quic {
        dest_override.push("quic");
    }
    if dest_override.is_empty() {
        return json!({ "enabled": false });
    }
    let mut obj = json!({
        "enabled": true,
        "destOverride": dest_override,
        "routeOnly": !sniffer.override_destination
    });
    let mut seen_excl = HashSet::new();
    let mut excluded: Vec<String> = Vec::new();
    for s in sniffer
        .skip_domains
        .iter()
        .map(String::as_str)
        .chain(ESSENTIAL_SNIFF_SKIP_DOMAINS.iter().copied())
    {
        let trimmed = s.trim();
        if !trimmed.is_empty() && seen_excl.insert(trimmed.to_string()) {
            excluded.push(trimmed.to_string());
        }
    }
    if !excluded.is_empty() {
        obj["domainsExcluded"] = json!(excluded);
    }
    obj
}

fn wildcard_domain_to_xray_regexp(pattern: &str) -> String {
    let mut out = String::from("^");
    let trimmed = if let Some(rest) = pattern.strip_prefix("+.") {
        out.push_str("(?:.+\\.)?");
        rest
    } else {
        pattern
    };
    for ch in trimmed.chars() {
        match ch {
            '*' => out.push_str("[^.]*"),
            '?' => out.push('.'),
            '.' | '+' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('$');
    format!("regexp:{out}")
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

    fn compile(
        &self,
        raw_bundle: &UnifiedIrBundle,
        opts: &CompileOptions,
    ) -> Result<CompiledArtifact> {
        if opts.control_api_secret.trim().is_empty() {
            return Err(AdapterError::Compile(
                coreflow_ir::i18n::tr(
                    "Xray 控制 API 密钥不能为空",
                    "The Xray control API secret must not be empty",
                )
                .to_string(),
            ));
        }

        let active_bundle = raw_bundle.without_disabled_subscriptions();
        let bundle = &active_bundle;
        let rt = &bundle.runtime;
        let nodes_by_id: HashMap<NodeId, &StandaloneNode> =
            bundle.nodes.iter().map(|n| (n.id, n)).collect();
        let groups_by_id: HashMap<GroupId, &ProxyGroup> =
            bundle.proxy_groups.iter().map(|g| (g.id, g)).collect();
        let name_index: HashMap<NodeId, &str> = bundle
            .nodes
            .iter()
            .map(|n| (n.id, n.name.as_str()))
            .collect();

        let compatible_node_ids: HashSet<NodeId> = bundle
            .nodes
            .iter()
            .filter(|n| is_node_compatible_with_core(n, CoreKind::Xray))
            .map(|n| n.id)
            .collect();
        let resolved_group_nodes: HashMap<GroupId, Vec<NodeId>> = bundle
            .proxy_groups
            .iter()
            .map(|g| {
                (
                    g.id,
                    g.resolve_matching_nodes_with_index(&bundle.nodes, &name_index),
                )
            })
            .collect();
        let blocking_nodes = collect_blocking_referenced_nodes(
            bundle,
            CoreKind::Xray,
            &resolved_group_nodes,
            &compatible_node_ids,
        );

        let socks_sniffing = build_xray_sniffing(&rt.sniffer, true);
        let http_sniffing = build_xray_sniffing(&rt.sniffer, false);

        let mut inbounds = vec![
            json!({
                "tag": "socks-mixed",
                "listen": "127.0.0.1",
                "port": rt.mixed_port,
                "protocol": "socks",
                "settings": { "auth": "noauth", "udp": true },
                "sniffing": socks_sniffing.clone()
            }),
            json!({
                "tag": "http-local",
                "listen": "127.0.0.1",
                "port": rt.mixed_port.saturating_add(1),
                "protocol": "http",
                "sniffing": http_sniffing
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

        let outbound_iface = opts.outbound_interface.as_deref();
        let mut outbounds: Vec<Value> = Vec::new();
        let mut compiled_node_ids: HashSet<NodeId> = HashSet::new();
        let mut tcp_only_outbound_tags: HashSet<String> = HashSet::new();
        for node in &bundle.nodes {
            let tag = node_tag(node.id);
            match compile_xray_outbound(node, tag.clone(), None, outbound_iface) {
                Ok(v) => {
                    compiled_node_ids.insert(node.id);
                    if !node.dial_opts.udp {
                        tcp_only_outbound_tags.insert(tag);
                    }
                    outbounds.push(v);
                }
                Err(err) => {
                    if blocking_nodes.contains(&node.id) {
                        return Err(err);
                    }
                }
            }
        }

        let prelim_valid_chains: HashSet<ChainId> = bundle
            .chains
            .iter()
            .filter(|c| {
                c.validate_ref(&nodes_by_id).is_ok()
                    && c.effective_hop_targets().iter().all(|t| match t {
                        OutboundTarget::Node(nid) => compiled_node_ids.contains(nid),
                        OutboundTarget::Group(gid) => !collect_group_compatible_nodes(
                            *gid,
                            &groups_by_id,
                            &resolved_group_nodes,
                            &compiled_node_ids,
                        )
                        .is_empty(),
                        _ => false,
                    })
            })
            .map(|c| c.id)
            .collect();
        let (_, reachable_chains, _) = collect_reachable_entities(
            bundle,
            CoreKind::Xray,
            &resolved_group_nodes,
            &compiled_node_ids,
            &prelim_valid_chains,
        );

        let mut compiled_chain_ids: HashSet<ChainId> = HashSet::new();
        let mut chain_exit_node_by_id: HashMap<ChainId, &StandaloneNode> = HashMap::new();
        let empty_chain_set: HashSet<ChainId> = HashSet::new();

        for chain in &bundle.chains {
            let hop_targets = chain.effective_hop_targets();
            if hop_targets.len() < 2 {
                if reachable_chains.contains(&chain.id) {
                    return Err(AdapterError::Compile(coreflow_ir::trf!(
                        "链式代理「{}」至少需要 2 跳",
                        "Proxy chain \"{}\" needs at least 2 hops",
                        chain.name
                    )));
                }
                continue;
            }
            if let Err(err) = chain.validate_ref(&nodes_by_id) {
                if reachable_chains.contains(&chain.id) {
                    return Err(AdapterError::Compile(err.to_string()));
                }
                continue;
            }

            let mut c_outs: Vec<Value> = Vec::new();
            let mut last_resolved_node: Option<&StandaloneNode> = None;
            let mut chain_err: Option<AdapterError> = None;

            for (idx, hop_target) in hop_targets.iter().enumerate() {
                let resolved_node = match hop_target {
                    OutboundTarget::Node(hop_id) => nodes_by_id.get(hop_id).copied(),
                    OutboundTarget::Group(gid) => {
                        if let Some(grp) = groups_by_id.get(gid) {
                            let mut vis = HashSet::new();
                            match resolve_xray_group(
                                grp,
                                &nodes_by_id,
                                &groups_by_id,
                                &resolved_group_nodes,
                                &compiled_node_ids,
                                &empty_chain_set,
                                &mut vis,
                            ) {
                                XrayGroupResolved::Node(n) => Some(n),
                                _ => collect_group_compatible_nodes(
                                    *gid,
                                    &groups_by_id,
                                    &resolved_group_nodes,
                                    &compiled_node_ids,
                                )
                                .first()
                                .and_then(|nid| nodes_by_id.get(nid).copied()),
                            }
                        } else {
                            None
                        }
                    }
                    _ => None,
                };

                let Some(node) = resolved_node else {
                    chain_err = Some(AdapterError::Incompatible(coreflow_ir::trf!(
                        "链式代理「{}」第 {} 跳在 Xray-core 下没有可用兼容节点",
                        "Hop {1} of chain \"{0}\" has no compatible node on Xray-core",
                        chain.name,
                        idx + 1
                    )));
                    break;
                };
                if matches!(node.protocol, ProtocolConfig::WireGuard(_)) && idx > 0 {
                    chain_err = Some(AdapterError::Incompatible(coreflow_ir::trf!(
                        "Xray-core 的 WireGuard 出站「{}」不支持作为链式代理落地跳",
                        "Xray-core WireGuard outbound \"{}\" cannot be used as a chained exit hop",
                        node.name
                    )));
                    break;
                }
                let tag = chain_hop_tag(chain.id, idx);
                let proxy_tag = if idx > 0 {
                    Some(chain_hop_tag(chain.id, idx - 1))
                } else {
                    None
                };
                match compile_xray_outbound(node, tag, proxy_tag, outbound_iface) {
                    Ok(v) => {
                        c_outs.push(v);
                        last_resolved_node = Some(node);
                    }
                    Err(e) => {
                        chain_err = Some(e);
                        break;
                    }
                }
            }

            if let Some(err) = chain_err {
                if reachable_chains.contains(&chain.id) {
                    return Err(err);
                }
                continue;
            }
            if let Some(last_n) = last_resolved_node {
                chain_exit_node_by_id.insert(chain.id, last_n);
                if !last_n.dial_opts.udp && hop_targets.len() >= 2 {
                    tcp_only_outbound_tags.insert(chain_hop_tag(chain.id, hop_targets.len() - 1));
                }
            }
            outbounds.extend(c_outs);
            compiled_chain_ids.insert(chain.id);
        }

        let group_dispositions: HashMap<GroupId, GroupDefaultDisposition> = bundle
            .proxy_groups
            .iter()
            .map(|g| {
                let mut vis = HashSet::new();
                (
                    g.id,
                    resolve_group_default_disposition(
                        g.id,
                        &groups_by_id,
                        &resolved_group_nodes,
                        &compiled_node_ids,
                        &compiled_chain_ids,
                        &mut vis,
                    ),
                )
            })
            .collect();

        // Only groups that actually resolve to a proxy (`Node` or `Chain`) are valid `dialerProxy` targets on Xray.
        let valid_dialer_group_ids: HashSet<GroupId> = group_dispositions
            .iter()
            .filter_map(|(&gid, &disp)| (disp == GroupDefaultDisposition::Proxy).then_some(gid))
            .collect();

        let dial_candidate_ids: Vec<NodeId> = bundle
            .nodes
            .iter()
            .filter(|n| compiled_node_ids.contains(&n.id) && n.dial_opts.dialer.is_some())
            .map(|n| n.id)
            .collect();
        for nid in dial_candidate_ids {
            let node = nodes_by_id[&nid];
            let tag = node_tag(node.id);
            let wg_unsupported = matches!(node.protocol, ProtocolConfig::WireGuard(_));
            let resolved_dialer = if wg_unsupported {
                None
            } else {
                resolve_dialer_tag(
                    node,
                    bundle,
                    &compiled_node_ids,
                    &compiled_chain_ids,
                    &resolved_group_nodes,
                    &valid_dialer_group_ids,
                )
            };
            let Some(dialer) = resolved_dialer else {
                if blocking_nodes.contains(&node.id) {
                    return Err(AdapterError::Incompatible(coreflow_ir::trf!(
                        "节点「{}」的前置拨号代理 (dialer-proxy) 在 Xray-core 下无效或不兼容，禁止降级为直连",
                        "Node \"{}\" has an invalid or incompatible dialer-proxy on Xray-core; refusing to strip it and dial directly",
                        node.name
                    )));
                }
                compiled_node_ids.remove(&node.id);
                outbounds.retain(|o| o["tag"] != tag.as_str());
                continue;
            };
            let compiled = compile_xray_outbound(node, tag.clone(), Some(dialer), outbound_iface)?;
            if let Some(slot) = outbounds.iter_mut().find(|o| o["tag"] == tag.as_str()) {
                *slot = compiled;
            }
        }

        let dialer_tag_of = |node: &StandaloneNode| {
            resolve_dialer_tag(
                node,
                bundle,
                &compiled_node_ids,
                &compiled_chain_ids,
                &resolved_group_nodes,
                &valid_dialer_group_ids,
            )
        };

        for group in &bundle.proxy_groups {
            let g_tag = group_tag(group.id);
            let mut visited = HashSet::new();
            match resolve_xray_group(
                group,
                &nodes_by_id,
                &groups_by_id,
                &resolved_group_nodes,
                &compiled_node_ids,
                &compiled_chain_ids,
                &mut visited,
            ) {
                XrayGroupResolved::Node(chosen) => {
                    if !chosen.dial_opts.udp {
                        tcp_only_outbound_tags.insert(g_tag.clone());
                    }
                    outbounds.push(compile_xray_outbound(
                        chosen,
                        g_tag,
                        dialer_tag_of(chosen),
                        outbound_iface,
                    )?);
                }
                XrayGroupResolved::Chain(cid) => {
                    if let Some(chain) = bundle.chains.iter().find(|c| c.id == cid)
                        && let Some(&last_node) = chain_exit_node_by_id.get(&cid)
                    {
                        if !last_node.dial_opts.udp {
                            tcp_only_outbound_tags.insert(g_tag.clone());
                        }
                        let prev_tag = if chain.hop_len() >= 2 {
                            Some(chain_hop_tag(chain.id, chain.hop_len() - 2))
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

        let outbound_index =
            OutboundIndex::from_compiled(bundle, &compiled_node_ids, &compiled_chain_ids);
        let dynamic_inbounds = build_dynamic_inbound_map_with_options(
            bundle,
            CoreKind::Xray,
            &outbound_index,
            opts.dynamic_port_base,
            "direct",
            "block",
            &opts.reuse_dynamic_inbounds,
            opts.local_dns_listen_port,
        )?;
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
                "sniffing": socks_sniffing.clone()
            }));
        }

        let default_outbound_tag = match rt.default_outbound {
            OutboundTarget::Node(nid) if !compiled_node_ids.contains(&nid) => "direct".to_string(),
            _ => outbound_index.resolve_tag(
                &rt.default_outbound,
                &rt.default_outbound,
                "direct",
                "block",
            ),
        };
        let default_tag = match rt.routing_mode {
            RoutingMode::Direct => "direct".to_string(),
            RoutingMode::Global => default_outbound_tag.clone(),
            RoutingMode::Rule => {
                if rt.app_whitelist_only {
                    "direct".to_string()
                } else {
                    default_outbound_tag.clone()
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
                    && !rt.app_whitelist_only
                    && dyn_in.target == OutboundTarget::DefaultOutbound
                {
                    continue;
                }
                if tcp_only_outbound_tags.contains(&dyn_in.target_outbound_tag) {
                    rules.push(json!({
                        "type": "field",
                        "inboundTag": [dyn_in.inbound_tag],
                        "network": "udp",
                        "outboundTag": "block"
                    }));
                }
                rules.push(json!({
                    "type": "field",
                    "inboundTag": [dyn_in.inbound_tag],
                    "outboundTag": dyn_in.target_outbound_tag
                }));
            }
        }

        if rt.routing_mode == RoutingMode::Rule && !rt.app_whitelist_only {
            let emit_xray_geo_rules = |rules_out: &mut Vec<Value>, done: &mut bool| {
                if *done {
                    return;
                }
                *done = true;
                if rt.geo_routing.block_ads {
                    rules_out.push(json!({
                        "type": "field",
                        "domain": ["geosite:category-ads-all"],
                        "outboundTag": "block"
                    }));
                }
                if rt.geo_routing.bypass_cn {
                    let essential_domains: Vec<String> = ESSENTIAL_DOMESTIC_FAKE_IP_FILTER
                        .iter()
                        .map(|s| s.trim_start_matches("+.").trim_start_matches('.'))
                        .filter(|s| !s.is_empty())
                        .map(|s| format!("domain:{s}"))
                        .collect();
                    if !essential_domains.is_empty() {
                        rules_out.push(json!({
                            "type": "field",
                            "domain": essential_domains,
                            "outboundTag": "direct"
                        }));
                    }
                    rules_out.push(json!({
                        "type": "field",
                        "domain": ["geosite:cn"],
                        "outboundTag": "direct"
                    }));
                    rules_out.push(json!({
                        "type": "field",
                        "ip": ["geoip:cn"],
                        "outboundTag": "direct"
                    }));
                }
            };

            let mut geo_emitted = false;
            let active_default_sub = active_default_outbound_sub_id(bundle);
            let mut sorted_traffic: Vec<_> = bundle
                .traffic_rules
                .iter()
                .filter(|r| is_traffic_rule_active_for_default_sub(r, active_default_sub))
                .collect();
            sorted_traffic.sort_by_key(|r| r.priority);
            for tr in sorted_traffic {
                let p = tr.payload.trim();
                if p.is_empty() {
                    continue;
                }
                if !geo_emitted
                    && (rt.geo_routing.bypass_cn || rt.geo_routing.block_ads)
                    && is_catch_all_traffic_rule(tr)
                {
                    emit_xray_geo_rules(&mut rules, &mut geo_emitted);
                }
                let out_tag = if should_redirect_sub_group_rule(
                    &rt.default_outbound,
                    tr,
                    &groups_by_id,
                    &group_dispositions,
                ) {
                    default_outbound_tag.clone()
                } else {
                    outbound_index.resolve_tag(&tr.target, &rt.default_outbound, "direct", "block")
                };
                let rule_obj = match tr.kind {
                    TrafficRuleKind::Domain => json!({
                        "type": "field",
                        "domain": [format!("full:{p}")],
                        "outboundTag": out_tag
                    }),
                    TrafficRuleKind::DomainSuffix => {
                        let clean = p
                            .trim_start_matches("*.")
                            .trim_start_matches("+.")
                            .trim_start_matches('.');
                        let dom_expr = if clean.is_empty() || clean == "*" {
                            "regexp:.+".to_string()
                        } else {
                            format!("domain:{clean}")
                        };
                        json!({
                            "type": "field",
                            "domain": [dom_expr],
                            "outboundTag": out_tag
                        })
                    }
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
                    TrafficRuleKind::DomainWildcard => json!({
                        "type": "field",
                        "domain": [wildcard_domain_to_xray_regexp(p)],
                        "outboundTag": out_tag
                    }),
                    TrafficRuleKind::IpCidr => {
                        if tr.source_match {
                            json!({
                                "type": "field",
                                "source": [p],
                                "outboundTag": out_tag
                            })
                        } else {
                            json!({
                                "type": "field",
                                "ip": [p],
                                "outboundTag": out_tag
                            })
                        }
                    }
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
                    | TrafficRuleKind::IpSuffix
                    | TrafficRuleKind::ProcessName
                    | TrafficRuleKind::ProcessPath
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
                        if tr.source_match {
                            json!({
                                "type": "field",
                                "source": [format!("geoip:{slug}")],
                                "outboundTag": out_tag
                            })
                        } else {
                            json!({
                                "type": "field",
                                "ip": [format!("geoip:{slug}")],
                                "outboundTag": out_tag
                            })
                        }
                    }
                    TrafficRuleKind::DstPort => json!({
                        "type": "field",
                        "port": p.replace(':', "-"),
                        "outboundTag": out_tag
                    }),
                    TrafficRuleKind::RuleSet => {
                        // Only map explicit `geoip-*` / `geosite-*` rule sets to Xray's built-in dat entries;
                        // custom Clash `rule-providers` have no matching entry in `geosite.dat` and would
                        // crash Xray-core on startup (`entry ... not found in geosite.dat`).
                        let lower = p.to_ascii_lowercase();
                        if let Some(slug) = lower.strip_prefix("geoip-") {
                            if tr.source_match {
                                json!({
                                    "type": "field",
                                    "source": [format!("geoip:{slug}")],
                                    "outboundTag": out_tag
                                })
                            } else {
                                json!({
                                    "type": "field",
                                    "ip": [format!("geoip:{slug}")],
                                    "outboundTag": out_tag
                                })
                            }
                        } else if let Some(slug) = lower.strip_prefix("geosite-") {
                            json!({
                                "type": "field",
                                "domain": [format!("geosite:{slug}")],
                                "outboundTag": out_tag
                            })
                        } else {
                            continue;
                        }
                    }
                };
                if tcp_only_outbound_tags.contains(&out_tag) {
                    let mut rule_mut = rule_obj;
                    if let Some(net_str) = rule_mut.get("network").and_then(|v| v.as_str()) {
                        if net_str.eq_ignore_ascii_case("udp") {
                            rule_mut["outboundTag"] = json!("block");
                        }
                        rules.push(rule_mut);
                    } else {
                        let mut udp_reject = rule_mut.clone();
                        udp_reject["network"] = json!("udp");
                        udp_reject["outboundTag"] = json!("block");
                        rule_mut["network"] = json!("tcp");
                        rules.push(udp_reject);
                        rules.push(rule_mut);
                    }
                } else {
                    rules.push(rule_obj);
                }
            }

            emit_xray_geo_rules(&mut rules, &mut geo_emitted);
        }

        if tcp_only_outbound_tags.contains(&default_tag) {
            rules.push(json!({
                "type": "field",
                "network": "udp",
                "outboundTag": "block"
            }));
        }
        rules.push(json!({
            "type": "field",
            "network": "tcp,udp",
            "outboundTag": default_tag
        }));

        let remote_dns = normalize_xray_dns_server(&rt.dns.remote_dns);
        let domestic_dns = normalize_xray_dns_server(&rt.dns.domestic_dns);
        let dns_servers = if rt.routing_mode == RoutingMode::Rule && rt.geo_routing.bypass_cn {
            let essential_dns_domains: Vec<String> = ESSENTIAL_DOMESTIC_FAKE_IP_FILTER
                .iter()
                .map(|s| s.trim_start_matches("+.").trim_start_matches('.'))
                .filter(|s| !s.is_empty())
                .map(|s| format!("domain:{s}"))
                .collect();
            json!([
                {
                    "address": domestic_dns,
                    "domains": essential_dns_domains
                },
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

        let mut dns_obj = json!({
            "servers": dns_servers
        });
        if opts.disable_ipv6 {
            dns_obj["queryStrategy"] = json!("UseIPv4");
        }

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
            "dns": dns_obj,
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": rules
            }
        });

        if rt.config_override.enabled && !rt.config_override.json_patch.trim().is_empty() {
            let mut patch: Value = serde_json::from_str(rt.config_override.json_patch.trim())
                .map_err(|e| {
                    AdapterError::Compile(coreflow_ir::trf!(
                        "JSON 覆写片段解析失败: {e}",
                        "Failed to parse the JSON override: {e}"
                    ))
                })?;
            if !patch.is_object() {
                return Err(AdapterError::Compile(
                    coreflow_ir::i18n::tr(
                        "JSON 覆写片段必须是顶层对象 ({...})",
                        "The JSON override must be a top-level object ({...})",
                    )
                    .to_string(),
                ));
            }
            sanitize_json_patch_for_xray(&mut patch);
            deep_merge_json(&mut root, &patch);
        }
        if rt.config_override.js_enabled && !rt.config_override.js_script.trim().is_empty() {
            root = run_js_override(&root, &rt.config_override.js_script, "CoreFlow")?;
        }
        if !root.is_object() {
            return Err(AdapterError::Compile(
                coreflow_ir::i18n::tr(
                    "Xray JS 覆写返回值必须是顶层对象 ({...})",
                    "The Xray JS override must return a top-level object ({...})",
                )
                .to_string(),
            ));
        }

        // Strip Clash-only or SingBox-only top-level keys accidentally injected by multi-core scripts.
        if let Some(obj) = root.as_object_mut() {
            for foreign_key in [
                "proxies",
                "proxy-groups",
                "rules",
                "rule-providers",
                "mixed-port",
                "allow-lan",
                "external-controller",
                "secret",
                "mode",
                "tun",
                "sniffer",
                "experimental",
                "route",
                "ntp",
                "endpoints",
                "certificate",
                "services",
            ] {
                obj.remove(foreign_key);
            }
        }

        // Security invariant: never allow overrides to enable HandlerService, hijack api-in port,
        // or expose any inbound listener beyond loopback.
        root["api"] = json!({
            "tag": "api",
            "services": ["StatsService"]
        });
        if !root["inbounds"].is_array() {
            root["inbounds"] = json!([]);
        }
        if let Some(inbs) = root["inbounds"].as_array_mut() {
            let mut found_api_in = false;
            for inb in inbs.iter_mut() {
                if inb.get("tag").and_then(|t| t.as_str()) == Some("api-in") {
                    *inb = json!({
                        "tag": "api-in",
                        "listen": "127.0.0.1",
                        "port": rt.control_api_port,
                        "protocol": "dokodemo-door",
                        "settings": { "address": "127.0.0.1" }
                    });
                    found_api_in = true;
                    continue;
                }
                let listen_ok = inb.get("listen").and_then(|v| v.as_str()).is_some_and(|s| {
                    let t = s.trim();
                    t == "127.0.0.1" || t == "::1" || t.eq_ignore_ascii_case("localhost")
                });
                if !listen_ok {
                    inb["listen"] = json!("127.0.0.1");
                }
            }
            if !found_api_in {
                inbs.push(json!({
                    "tag": "api-in",
                    "listen": "127.0.0.1",
                    "port": rt.control_api_port,
                    "protocol": "dokodemo-door",
                    "settings": { "address": "127.0.0.1" }
                }));
            }
        }
        if !root["routing"].is_object() {
            root["routing"] = json!({ "domainStrategy": "IPIfNonMatch", "rules": [] });
        }
        if let Some(rr) = root["routing"]["rules"].as_array_mut() {
            let has_api_rule = rr.first().is_some_and(|r| {
                r.get("outboundTag").and_then(|v| v.as_str()) == Some("api")
                    && r.get("inboundTag")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("api-in")))
            });
            if !has_api_rule {
                rr.insert(
                    0,
                    json!({
                        "type": "field",
                        "inboundTag": ["api-in"],
                        "outboundTag": "api"
                    }),
                );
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

fn sanitize_json_patch_for_xray(patch: &mut Value) {
    const ALLOWED_TOP_KEYS: &[&str] = &[
        "log",
        "api",
        "dns",
        "routing",
        "policy",
        "inbounds",
        "outbounds",
        "transport",
        "stats",
        "reverse",
        "fakedns",
        "metrics",
        "observatory",
        "burstObservatory",
    ];
    let Some(obj) = patch.as_object_mut() else {
        return;
    };
    obj.retain(|k, _| ALLOWED_TOP_KEYS.contains(&k.as_str()));
    for arr_key in ["inbounds", "outbounds"] {
        let drop_whole = obj
            .get_mut(arr_key)
            .and_then(|v| v.as_array_mut())
            .is_some_and(|arr| {
                let before = arr.len();
                arr.retain(|item| !(item.get("type").is_some() && item.get("protocol").is_none()));
                before > 0 && arr.is_empty()
            });
        if drop_whole {
            obj.remove(arr_key);
        }
    }
    if let Some(dns) = obj.get("dns").and_then(|v| v.as_object())
        && (dns.contains_key("final") || dns.contains_key("rules"))
    {
        obj.remove("dns");
    }
    if let Some(log) = obj.get_mut("log").and_then(|v| v.as_object_mut()) {
        log.remove("level");
        log.remove("timestamp");
        log.remove("output");
        if log.is_empty() {
            obj.remove("log");
        }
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
            "streamSettings": build_xray_stream(&cfg.tls, &node.dial_opts, &cfg.transport)
        }),
        ProtocolConfig::Shadowsocks(cfg) => {
            if let Some(plugin) = cfg
                .plugin
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Err(AdapterError::Incompatible(coreflow_ir::trf!(
                    "Xray-core 不支持节点「{}」的 Shadowsocks SIP003 插件 `{plugin}`",
                    "Xray-core does not support the Shadowsocks SIP003 plugin `{plugin}` of node \"{}\"",
                    node.name
                )));
            }
            let mut srv = json!({
                "address": node.server,
                "port": node.port,
                "method": cfg.method,
                "password": cfg.password
            });
            if node.dial_opts.udp && node.dial_opts.udp_over_tcp {
                srv["uot"] = json!(true);
            }
            json!({
                "tag": tag,
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [srv]
                }
            })
        }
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
                "streamSettings": build_xray_stream(&tls, &node.dial_opts, &cfg.transport)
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
            let mut o = json!({
                "tag": tag,
                "protocol": "socks",
                "settings": { "servers": [server] }
            });
            if let Some(tls) = &cfg.tls
                && (tls.enabled || tls.reality.is_some())
            {
                o["streamSettings"] =
                    build_xray_stream(tls, &node.dial_opts, &TransportSettings::Tcp);
            }
            o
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
                "streamSettings": build_xray_stream(&cfg.tls, &node.dial_opts, &cfg.transport)
            })
        }
        ProtocolConfig::HttpProxy(cfg) => {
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
            let mut o = json!({
                "tag": tag,
                "protocol": "http",
                "settings": { "servers": [server] }
            });
            if cfg.tls.enabled || cfg.tls.reality.is_some() {
                o["streamSettings"] =
                    build_xray_stream(&cfg.tls, &node.dial_opts, &TransportSettings::Tcp);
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
            return Err(AdapterError::Incompatible(coreflow_ir::trf!(
                "Xray-core 不支持节点「{}」使用的协议 {}",
                "Xray-core does not support the protocol {1} used by node \"{0}\"",
                node.name,
                node.protocol_kind().display_name()
            )));
        }
    };

    if node.dial_opts.tfo {
        if !obj["streamSettings"].is_object() {
            obj["streamSettings"] = json!({});
        }
        if !obj["streamSettings"]["sockopt"].is_object() {
            obj["streamSettings"]["sockopt"] = json!({});
        }
        obj["streamSettings"]["sockopt"]["tcpFastOpen"] = json!(true);
    }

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

fn normalize_xray_sha256_pin(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .strip_prefix("sha256/")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or(raw.trim());
    let hex_candidate: String = trimmed.chars().filter(|c| *c != ':').collect();
    if hex_candidate.len() == 64 && hex_candidate.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(hex_candidate.to_ascii_lowercase());
    }
    use base64::Engine as _;
    for engine in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(decoded) = engine.decode(trimmed)
            && decoded.len() == 32
        {
            return Some(base64::engine::general_purpose::STANDARD.encode(&decoded));
        }
    }
    None
}

fn build_xray_stream(
    tls: &TlsSettings,
    dial_opts: &NodeDialOptions,
    transport: &TransportSettings,
) -> Value {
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
        let normalized_pin = tls
            .cert_sha256_pin
            .as_deref()
            .and_then(normalize_xray_sha256_pin);
        let has_unusable_pin = tls
            .cert_sha256_pin
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty())
            && normalized_pin.is_none();
        let effective_insecure = tls.insecure && !has_unusable_pin;

        let mut tls_obj = json!({
            "serverName": tls.server_name.clone().unwrap_or_default(),
            "allowInsecure": effective_insecure,
            "alpn": tls.alpn,
            "fingerprint": tls.fingerprint.clone().unwrap_or_else(|| "chrome".to_string())
        });
        if let Some(pin) = normalized_pin {
            tls_obj["pinnedPeerCertSha256"] = json!(pin);
        }
        if let (Some(cert_pem), Some(key_pem)) = (
            dial_opts
                .mtls_cert_pem
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            dial_opts
                .mtls_key_pem
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            let cert_lines: Vec<&str> = cert_pem.lines().collect();
            let key_lines: Vec<&str> = key_pem.lines().collect();
            tls_obj["certificates"] = json!([{
                "certificate": cert_lines,
                "key": key_lines,
                "usage": "encipherment"
            }]);
        }
        if dial_opts.ech_enabled {
            let ech_val = dial_opts
                .ech_config
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("cloudflare-ech.com");
            tls_obj["echConfigList"] = json!(ech_val);
        }
        stream["security"] = json!("tls");
        stream["tlsSettings"] = tls_obj;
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
