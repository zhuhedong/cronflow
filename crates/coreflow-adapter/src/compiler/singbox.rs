use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use coreflow_ir::{
    AppMatcher, ChainId, CoreKind, ESSENTIAL_DOMESTIC_FAKE_IP_FILTER, ESSENTIAL_SNIFF_SKIP_DOMAINS,
    EngineMode, GroupId, NodeDialOptions, NodeId, OutboundTarget, ProtocolConfig, ProxyGroup,
    ProxyGroupKind, RoutingMode, StandaloneNode, TlsSettings, TrafficRuleKind, TransportSettings,
    UnifiedIrBundle, normalize_ruleset_format, sanitize_ruleset_stem,
};
use serde_json::{Value, json};

use crate::compat::{collect_blocking_referenced_nodes, collect_reachable_entities};
use crate::compiler::{
    CompileOptions, CompiledArtifact, CoreCompiler, GroupDefaultDisposition, OutboundIndex,
    SINGBOX_DEFAULT_SELECTOR, active_default_outbound_sub_id,
    build_dynamic_inbound_map_with_options, chain_hop_tag, collect_group_compatible_nodes,
    group_tag, is_catch_all_traffic_rule, is_traffic_rule_active_for_default_sub, node_tag,
    resolve_dialer_tag, resolve_group_default_disposition, resolved_group_ordered_entries,
    should_redirect_sub_group_rule, singbox_clash_mode_name,
};
use crate::override_engine::{deep_merge_json, run_js_override};
use crate::sub_sync::apply_github_mirror_url;
use crate::{AdapterError, Result};

pub struct SingBoxCompiler;

impl CoreCompiler for SingBoxCompiler {
    fn kind(&self) -> CoreKind {
        CoreKind::SingBox
    }

    fn compile(
        &self,
        raw_bundle: &UnifiedIrBundle,
        opts: &CompileOptions,
    ) -> Result<CompiledArtifact> {
        if opts.control_api_secret.trim().is_empty() {
            return Err(AdapterError::Compile(
                coreflow_ir::i18n::tr(
                    "控制 API 鉴权密钥 (control_api_secret) 不能为空",
                    "The control API secret (control_api_secret) must not be empty",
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

        // Pre-resolve group memberships once so regexes and member lists are never recomputed.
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

        let use_dynamic = opts.use_dynamic_inbound_mapping
            || matches!(
                rt.engine_mode,
                EngineMode::NeAppProxy | EngineMode::WinDivert
            );

        // 1. Inbounds (sing-box 1.13+/1.14+: sniffing moved to route rule action `sniff`)
        let mut inbounds: Vec<Value> = vec![json!({
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": rt.mixed_port
        })];

        if let Some(dns_port) = opts.local_dns_listen_port.filter(|&p| p > 0) {
            inbounds.push(json!({
                "type": "direct",
                "tag": "dns-local-in",
                "listen": "127.0.0.1",
                "listen_port": dns_port
            }));
        }

        // Native sing-box utun fast path (Plan A)
        let tun_active = rt.engine_mode == EngineMode::UtunSplit && rt.tun_enabled && !use_dynamic;
        if tun_active {
            // Do NOT exclude `172.19.0.0/16` (contains TUN IPv4 `172.19.0.1/30`) or `fc00::/7`
            // (contains IPv6 Fake-IP `fc00::/18` and TUN IPv6 `fdfe:dcba:9876::1/126`).
            // When `opts.disable_ipv6` is set, omit TUN IPv6 addresses and IPv6 exclude CIDRs so
            // `utun88` installs zero IPv6 routes on IPv4-only networks.
            let tun_addresses = if opts.disable_ipv6 {
                json!(["172.19.0.1/30"])
            } else {
                json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
            };
            let route_exclude = if opts.disable_ipv6 {
                json!([
                    "127.0.0.0/8",
                    "10.0.0.0/8",
                    "172.16.0.0/15",
                    "172.18.0.0/16",
                    "172.20.0.0/14",
                    "172.24.0.0/13",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                    "224.0.0.0/4"
                ])
            } else {
                json!([
                    "127.0.0.0/8",
                    "10.0.0.0/8",
                    "172.16.0.0/15",
                    "172.18.0.0/16",
                    "172.20.0.0/14",
                    "172.24.0.0/13",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                    "224.0.0.0/4",
                    "::1/128",
                    "fe80::/10",
                    "ff00::/8"
                ])
            };
            #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
            let mut tun = json!({
                "type": "tun",
                "tag": "tun-in",
                "address": tun_addresses,
                "mtu": 1500,
                "auto_route": true,
                "strict_route": true,
                "stack": rt.tun_stack.as_str(),
                "route_exclude_address": route_exclude
            });
            #[cfg(target_os = "macos")]
            if opts.outbound_interface.is_some() {
                tun["interface_name"] = json!("utun88");
            }
            inbounds.push(tun);
        }

        // 2. Outbounds & Endpoints (WireGuard moved from `outbounds` to `endpoints` in sing-box 1.11+/1.13+;
        //    `block` and `dns` special outbounds removed in 1.13+ in favor of route rule actions)
        let mut endpoints: Vec<Value> = Vec::new();
        let mut outbounds: Vec<Value> = Vec::new();
        let mut compiled_node_ids: HashSet<NodeId> = HashSet::new();
        let mut failed_nodes: Vec<(NodeId, AdapterError)> = Vec::new();
        for node in &bundle.nodes {
            match compile_singbox_target(node, node_tag(node.id), None, None, opts.disable_ipv6) {
                Ok(SingBoxTarget::Outbound(v)) => {
                    compiled_node_ids.insert(node.id);
                    outbounds.push(v);
                }
                Ok(SingBoxTarget::Endpoint(v)) => {
                    compiled_node_ids.insert(node.id);
                    endpoints.push(v);
                }
                Err(err) => {
                    failed_nodes.push((node.id, err));
                }
            }
        }

        let blocking = collect_blocking_referenced_nodes(
            bundle,
            CoreKind::SingBox,
            &resolved_group_nodes,
            &compiled_node_ids,
        );
        if !failed_nodes.is_empty() {
            for (nid, err) in failed_nodes {
                if blocking.contains(&nid) {
                    return Err(err);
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
            CoreKind::SingBox,
            &resolved_group_nodes,
            &compiled_node_ids,
            &prelim_valid_chains,
        );

        // Track dedicated DNS resolvers for multi-hop detoured outbounds whose server is a domain
        // (prevents leaking exit-hop domains to domestic DNS while avoiding selector dependency cycles).
        let mut chain_hop_dns_servers: Vec<Value> = Vec::new();
        let mut seen_hop_dns: HashSet<String> = HashSet::new();
        let mut compiled_chain_ids: HashSet<ChainId> = HashSet::new();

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
            let mut c_eps: Vec<Value> = Vec::new();
            let mut c_dns: Vec<(String, Value)> = Vec::new();
            let mut prev_tag: Option<String> = None;
            let mut chain_err: Option<AdapterError> = None;

            for (idx, hop_target) in hop_targets.iter().enumerate() {
                let tag = chain_hop_tag(chain.id, idx);
                match hop_target {
                    OutboundTarget::Node(hop_id) => {
                        let Some(node) = nodes_by_id.get(hop_id).copied() else {
                            chain_err = Some(AdapterError::Compile(coreflow_ir::trf!(
                                "链路节点 {hop_id} 不存在",
                                "Chain hop node {hop_id} does not exist"
                            )));
                            break;
                        };
                        let (detour, domain_resolver) = if let Some(ptag) = &prev_tag {
                            let resolver_tag = if node.server.parse::<IpAddr>().is_err() {
                                let dns_tag = format!("dns-via-{ptag}");
                                if !seen_hop_dns.contains(&dns_tag)
                                    && !c_dns.iter().any(|(t, _)| t == &dns_tag)
                                {
                                    c_dns.push((
                                        dns_tag.clone(),
                                        build_singbox_dns_server(
                                            &dns_tag,
                                            &rt.dns.remote_dns,
                                            Some(ptag),
                                            opts.disable_ipv6,
                                        ),
                                    ));
                                }
                                Some(dns_tag)
                            } else {
                                None
                            };
                            (Some(ptag.clone()), resolver_tag)
                        } else {
                            (None, None)
                        };
                        match compile_singbox_target(
                            node,
                            tag.clone(),
                            detour,
                            domain_resolver.as_deref(),
                            opts.disable_ipv6,
                        ) {
                            Ok(SingBoxTarget::Outbound(v)) => c_outs.push(v),
                            Ok(SingBoxTarget::Endpoint(v)) => c_eps.push(v),
                            Err(e) => {
                                chain_err = Some(e);
                                break;
                            }
                        }
                        prev_tag = Some(tag);
                    }
                    OutboundTarget::Group(gid) => {
                        let Some(grp) = groups_by_id.get(gid).copied() else {
                            chain_err = Some(AdapterError::Compile(coreflow_ir::trf!(
                                "链路策略组 {gid} 不存在",
                                "Chain hop group {gid} does not exist"
                            )));
                            break;
                        };
                        let member_nids = collect_group_compatible_nodes(
                            *gid,
                            &groups_by_id,
                            &resolved_group_nodes,
                            &compiled_node_ids,
                        );
                        if member_nids.is_empty() {
                            chain_err = Some(AdapterError::Incompatible(coreflow_ir::trf!(
                                "链路「{}」引用的策略组「{}」没有可用节点",
                                "Group \"{1}\" in chain \"{0}\" has no compatible nodes",
                                chain.name,
                                grp.name
                            )));
                            break;
                        }
                        if let Some(ptag) = &prev_tag {
                            let mut hop_member_tags = Vec::with_capacity(member_nids.len());
                            for (mi, mnid) in member_nids.iter().enumerate() {
                                let Some(mnode) = nodes_by_id.get(mnid).copied() else {
                                    continue;
                                };
                                let mtag = format!("{tag}-m-{mi}");
                                let resolver_tag = if mnode.server.parse::<IpAddr>().is_err() {
                                    let dns_tag = format!("dns-via-{ptag}");
                                    if !seen_hop_dns.contains(&dns_tag)
                                        && !c_dns.iter().any(|(t, _)| t == &dns_tag)
                                    {
                                        c_dns.push((
                                            dns_tag.clone(),
                                            build_singbox_dns_server(
                                                &dns_tag,
                                                &rt.dns.remote_dns,
                                                Some(ptag),
                                                opts.disable_ipv6,
                                            ),
                                        ));
                                    }
                                    Some(dns_tag)
                                } else {
                                    None
                                };
                                match compile_singbox_target(
                                    mnode,
                                    mtag.clone(),
                                    Some(ptag.clone()),
                                    resolver_tag.as_deref(),
                                    opts.disable_ipv6,
                                ) {
                                    Ok(SingBoxTarget::Outbound(v)) => {
                                        hop_member_tags.push(mtag);
                                        c_outs.push(v);
                                    }
                                    Ok(SingBoxTarget::Endpoint(v)) => {
                                        hop_member_tags.push(mtag);
                                        c_eps.push(v);
                                    }
                                    Err(_) => {}
                                }
                            }
                            if hop_member_tags.is_empty() {
                                chain_err = Some(AdapterError::Incompatible(coreflow_ir::trf!(
                                    "链路「{}」第 {} 跳策略组编译为空",
                                    "Hop {1} group in chain \"{0}\" compiled to 0 members",
                                    chain.name,
                                    idx + 1
                                )));
                                break;
                            }
                            let default_mtag = grp
                                .selected
                                .as_ref()
                                .and_then(|sel| match sel {
                                    OutboundTarget::Node(snid) => member_nids
                                        .iter()
                                        .position(|id| id == snid)
                                        .and_then(|pos| hop_member_tags.get(pos).cloned()),
                                    _ => None,
                                })
                                .unwrap_or_else(|| hop_member_tags[0].clone());
                            if grp.kind == ProxyGroupKind::Select {
                                c_outs.push(json!({
                                    "type": "selector",
                                    "tag": tag,
                                    "outbounds": hop_member_tags,
                                    "default": default_mtag,
                                    "interrupt_exist_connections": true
                                }));
                            } else {
                                let test_url = if grp.test_url.trim().is_empty() {
                                    "https://www.gstatic.com/generate_204"
                                } else {
                                    grp.test_url.trim()
                                };
                                c_outs.push(json!({
                                    "type": "urltest",
                                    "tag": tag,
                                    "outbounds": hop_member_tags,
                                    "url": test_url,
                                    "interval": format!("{}s", grp.interval_secs.max(10)),
                                    "tolerance": if grp.tolerance_ms == 0 { 50 } else { grp.tolerance_ms },
                                    "idle_timeout": "30m",
                                    "interrupt_exist_connections": true
                                }));
                            }
                        } else if !grp.chains.contains(&chain.id) {
                            let gt = group_tag(*gid);
                            c_outs.push(json!({
                                "type": "selector",
                                "tag": tag,
                                "outbounds": [gt.clone()],
                                "default": gt,
                                "interrupt_exist_connections": true
                            }));
                        } else {
                            let hop_member_tags: Vec<String> =
                                member_nids.iter().map(|id| node_tag(*id)).collect();
                            let default_mtag = hop_member_tags[0].clone();
                            c_outs.push(json!({
                                "type": "selector",
                                "tag": tag,
                                "outbounds": hop_member_tags,
                                "default": default_mtag,
                                "interrupt_exist_connections": true
                            }));
                        }
                        prev_tag = Some(tag);
                    }
                    _ => {
                        chain_err = Some(AdapterError::Compile(coreflow_ir::trf!(
                            "链路「{}」包含不支持的跳类型",
                            "Chain \"{}\" contains an unsupported hop kind",
                            chain.name
                        )));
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
            for (dtag, dval) in c_dns {
                seen_hop_dns.insert(dtag);
                chain_hop_dns_servers.push(dval);
            }
            outbounds.extend(c_outs);
            endpoints.extend(c_eps);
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

        // Reject-first groups (`[REJECT]`, `[REJECT, DIRECT]` with `selected != Some(Direct)`, or
        // `selected == Some(Block)`) resolve to `"block"` (`"action": "reject"`) because sing-box 1.13+
        // removed the special `"block"` outbound from selector member lists.
        let reject_only_groups: HashSet<GroupId> = group_dispositions
            .iter()
            .filter_map(|(&gid, &disp)| (disp == GroupDefaultDisposition::Block).then_some(gid))
            .collect();

        // Mihomo `dialer-proxy` imports: recompile nodes that dial through another outbound,
        // synthesizing a remote DNS resolver over `detour` when `node.server` is a domain!
        let available_group_ids: HashSet<GroupId> = bundle
            .proxy_groups
            .iter()
            .map(|g| g.id)
            .filter(|gid| !reject_only_groups.contains(gid))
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
            let Some(detour) = resolve_dialer_tag(
                node,
                bundle,
                &compiled_node_ids,
                &compiled_chain_ids,
                &resolved_group_nodes,
                &available_group_ids,
            ) else {
                if blocking.contains(&node.id) {
                    return Err(AdapterError::Incompatible(coreflow_ir::trf!(
                        "节点「{}」的前置拨号代理 (dialer-proxy) 无效或不兼容，禁止降级为直连",
                        "Node \"{}\" has an invalid or incompatible dialer-proxy; refusing to strip it and dial directly",
                        node.name
                    )));
                }
                compiled_node_ids.remove(&node.id);
                outbounds.retain(|o| o["tag"] != tag.as_str());
                endpoints.retain(|o| o["tag"] != tag.as_str());
                continue;
            };
            let resolver_tag = if node.server.parse::<IpAddr>().is_err() {
                let dns_tag = format!("dns-via-{detour}");
                if seen_hop_dns.insert(dns_tag.clone()) {
                    chain_hop_dns_servers.push(build_singbox_dns_server(
                        &dns_tag,
                        &rt.dns.remote_dns,
                        Some(&detour),
                        opts.disable_ipv6,
                    ));
                }
                Some(dns_tag)
            } else {
                None
            };
            match compile_singbox_target(
                node,
                tag.clone(),
                Some(detour),
                resolver_tag.as_deref(),
                opts.disable_ipv6,
            )? {
                SingBoxTarget::Outbound(v) => {
                    if let Some(slot) = outbounds.iter_mut().find(|o| o["tag"] == tag.as_str()) {
                        *slot = v;
                    }
                }
                SingBoxTarget::Endpoint(v) => {
                    if let Some(slot) = endpoints.iter_mut().find(|o| o["tag"] == tag.as_str()) {
                        *slot = v;
                    }
                }
            }
        }

        let outbound_idx =
            OutboundIndex::from_compiled(bundle, &compiled_node_ids, &compiled_chain_ids);
        let mut dynamic_inbounds = if use_dynamic {
            build_dynamic_inbound_map_with_options(
                bundle,
                CoreKind::SingBox,
                &outbound_idx,
                opts.dynamic_port_base,
                "direct",
                "block",
                &opts.reuse_dynamic_inbounds,
                opts.local_dns_listen_port,
            )?
        } else {
            Vec::new()
        };
        for dyn_in in &mut dynamic_inbounds {
            let eff = match &dyn_in.target {
                OutboundTarget::DefaultOutbound => &rt.default_outbound,
                other => other,
            };
            if matches!(eff, OutboundTarget::Group(gid) if reject_only_groups.contains(gid)) {
                dyn_in.target_outbound_tag = "block".to_string();
            }
            inbounds.push(json!({
                "type": "socks",
                "tag": dyn_in.inbound_tag,
                "listen": dyn_in.listen_addr,
                "listen_port": dyn_in.listen_port,
                "users": [{
                    "username": dyn_in.socks_user,
                    "password": dyn_in.socks_pass
                }]
            }));
        }

        let group_ids: HashSet<GroupId> = bundle.proxy_groups.iter().map(|g| g.id).collect();

        // Proxy-type default outbounds are routed through the `cf-default` selector so switching the
        // default node / chain / group / Direct is a zero-restart Clash API `PUT /proxies/cf-default` call.
        let concrete_default = match &rt.default_outbound {
            OutboundTarget::Group(gid) if reject_only_groups.contains(gid) => "block".to_string(),
            other => outbound_idx.resolve_tag(other, &rt.default_outbound, "direct", "block"),
        };
        let mut default_selector_members: Vec<String> = Vec::new();
        if !use_dynamic && concrete_default != "block" {
            let mut seen_members = HashSet::new();
            let proxy_candidates: Vec<String> = bundle
                .nodes
                .iter()
                .filter(|n| compiled_node_ids.contains(&n.id))
                .map(|n| node_tag(n.id))
                .chain(
                    bundle
                        .chains
                        .iter()
                        .filter(|c| compiled_chain_ids.contains(&c.id) && c.hop_len() > 0)
                        .map(|c| chain_hop_tag(c.id, c.hop_len() - 1)),
                )
                .chain(
                    bundle
                        .proxy_groups
                        .iter()
                        .filter(|g| !reject_only_groups.contains(&g.id))
                        .map(|g| group_tag(g.id)),
                )
                .collect();
            if !proxy_candidates.is_empty() {
                for tag in proxy_candidates
                    .into_iter()
                    .chain(std::iter::once("direct".to_string()))
                {
                    if seen_members.insert(tag.clone()) {
                        default_selector_members.push(tag);
                    }
                }
                if !default_selector_members.contains(&concrete_default) {
                    default_selector_members.clear();
                }
            }
        }
        let default_ref = if default_selector_members.is_empty() {
            concrete_default.clone()
        } else {
            SINGBOX_DEFAULT_SELECTOR.to_string()
        };

        let resolve_sb_target = |target: &OutboundTarget| -> String {
            match target {
                OutboundTarget::Group(gid) if reject_only_groups.contains(gid) => {
                    "block".to_string()
                }
                OutboundTarget::DefaultOutbound => default_ref.clone(),
                other => outbound_idx.resolve_tag(other, &rt.default_outbound, "direct", "block"),
            }
        };

        for group in &bundle.proxy_groups {
            if reject_only_groups.contains(&group.id) {
                continue;
            }
            let mut member_tags: Vec<String> = Vec::new();
            let mut seen_mtags: HashSet<String> = HashSet::new();
            let ordered =
                resolved_group_ordered_entries(group, resolved_group_nodes.get(&group.id));
            for entry in ordered {
                let tag_opt = match entry {
                    OutboundTarget::Direct => Some("direct".to_string()),
                    OutboundTarget::Block => None,
                    OutboundTarget::Group(child_gid)
                        if group_ids.contains(&child_gid)
                            && child_gid != group.id
                            && !reject_only_groups.contains(&child_gid) =>
                    {
                        Some(group_tag(child_gid))
                    }
                    OutboundTarget::Node(mid) if compiled_node_ids.contains(&mid) => {
                        Some(node_tag(mid))
                    }
                    OutboundTarget::Chain(cid) if compiled_chain_ids.contains(&cid) => bundle
                        .chains
                        .iter()
                        .find(|c| c.id == cid && c.hop_len() > 0)
                        .map(|c| chain_hop_tag(c.id, c.hop_len() - 1)),
                    _ => None,
                };
                if let Some(mtag) = tag_opt
                    && seen_mtags.insert(mtag.clone())
                {
                    member_tags.push(mtag);
                }
            }
            if member_tags.is_empty() {
                member_tags.push("direct".to_string());
            }
            let g_tag = group_tag(group.id);
            match group.kind {
                ProxyGroupKind::Select => {
                    let default_member = group
                        .selected
                        .as_ref()
                        .map(&resolve_sb_target)
                        .filter(|pref_tag| member_tags.iter().any(|m| m == pref_tag))
                        .unwrap_or_else(|| member_tags[0].clone());
                    outbounds.push(json!({
                        "type": "selector",
                        "tag": g_tag,
                        "outbounds": member_tags,
                        "default": default_member,
                        "interrupt_exist_connections": true
                    }));
                }
                ProxyGroupKind::UrlTest
                | ProxyGroupKind::Fallback
                | ProxyGroupKind::LoadBalance
                | ProxyGroupKind::Smart => {
                    let test_url = if group.test_url.trim().is_empty() {
                        "https://www.gstatic.com/generate_204"
                    } else {
                        group.test_url.trim()
                    };
                    let tolerance = if group.tolerance_ms == 0 {
                        50
                    } else {
                        group.tolerance_ms
                    };
                    outbounds.push(json!({
                        "type": "urltest",
                        "tag": g_tag,
                        "outbounds": member_tags,
                        "url": test_url,
                        "interval": format!("{}s", group.interval_secs.max(10)),
                        "tolerance": tolerance,
                        "idle_timeout": "30m",
                        "interrupt_exist_connections": true
                    }));
                }
            }
        }

        if !default_selector_members.is_empty() {
            outbounds.push(json!({
                "type": "selector",
                "tag": SINGBOX_DEFAULT_SELECTOR,
                "outbounds": default_selector_members,
                "default": concrete_default,
                "interrupt_exist_connections": true
            }));
        }

        outbounds.push(json!({ "type": "direct", "tag": "direct" }));

        // Rule <-> Global switching is a zero-restart Clash API `PATCH /configs {"mode"}` call:
        // the Rule-shaped config carries `clash_mode: Global` overrides on top (native path only,
        // because the dynamic inbound / divert interception plan depends on the routing mode).
        let hot_modes = rt.routing_mode != RoutingMode::Direct && !use_dynamic;
        let rule_shape = rt.routing_mode == RoutingMode::Rule || hot_modes;

        // 3. DNS (sing-box 1.12+/1.14+ typed DNS servers + typed fakeip server;
        //    gate `remote_detour` on `has_proxy_default` so `default_outbound == Direct` never sends
        //    `1.1.1.1` or GitHub `.srs` downloads over `cf-default -> direct`!)
        let default_tag = if rt.routing_mode == RoutingMode::Direct {
            "direct".to_string()
        } else {
            default_ref.clone()
        };
        let has_proxy_default = rt.routing_mode != RoutingMode::Direct
            && concrete_default != "direct"
            && concrete_default != "block";
        let remote_detour = if has_proxy_default {
            Some(default_tag.as_str())
        } else {
            None
        };

        let mut dns_servers: Vec<Value> = vec![
            json!({ "type": "local", "tag": "local-dns" }),
            build_singbox_dns_server(
                "domestic-dns",
                &rt.dns.domestic_dns,
                None,
                opts.disable_ipv6,
            ),
            build_singbox_dns_server(
                "remote-dns",
                &rt.dns.remote_dns,
                remote_detour,
                opts.disable_ipv6,
            ),
        ];
        dns_servers.extend(chain_hop_dns_servers);

        let fakeip_enabled =
            tun_active && rt.dns.enable_fake_ip && rt.routing_mode != RoutingMode::Direct;
        if fakeip_enabled {
            let mut fip = json!({
                "type": "fakeip",
                "tag": "fakeip",
                "inet4_range": rt.dns.fake_ip_v4_range,
            });
            if !opts.disable_ipv6 {
                fip["inet6_range"] = json!(rt.dns.fake_ip_v6_range);
            }
            dns_servers.push(fip);
        }

        let mut seen_suffixes = HashSet::new();
        let mut local_suffixes: Vec<String> = Vec::new();
        let mut domestic_filter_suffixes: Vec<String> = Vec::new();
        let essential_iter: &[&str] = if rt.geo_routing.bypass_cn {
            ESSENTIAL_DOMESTIC_FAKE_IP_FILTER
        } else {
            &[]
        };
        for s in rt
            .dns
            .fake_ip_filter
            .iter()
            .map(String::as_str)
            .chain(essential_iter.iter().copied())
        {
            let clean = s
                .trim()
                .trim_start_matches("*.")
                .trim_start_matches("+.")
                .trim_start_matches('.')
                .to_string();
            if clean.is_empty() || !seen_suffixes.insert(clean.clone()) {
                continue;
            }
            let lower = clean.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "lan" | "local" | "localdomain" | "localhost" | "home.arpa"
            ) {
                local_suffixes.push(clean);
            } else {
                domestic_filter_suffixes.push(clean);
            }
        }

        let fakeip_query_types = if opts.disable_ipv6 {
            json!(["A"])
        } else {
            json!(["A", "AAAA"])
        };

        let mut dns_rules: Vec<Value> = Vec::new();
        if opts.disable_ipv6 {
            // Suppress AAAA and HTTPS (SVCB type 65 `ipv6hint`) queries immediately with NOERROR
            // so Happy Eyeballs clients never attempt dead IPv6 handshakes on IPv4-only networks.
            dns_rules.push(json!({
                "query_type": ["AAAA", "HTTPS"],
                "action": "predefined",
                "rcode": "NOERROR"
            }));
        }
        if !local_suffixes.is_empty() {
            dns_rules.push(json!({
                "domain_suffix": local_suffixes,
                "server": "local-dns"
            }));
        }
        if !domestic_filter_suffixes.is_empty() {
            dns_rules.push(json!({
                "domain_suffix": domestic_filter_suffixes,
                "server": "domestic-dns"
            }));
        }
        let dns_final = if remote_detour.is_some() {
            "remote-dns"
        } else {
            "domestic-dns"
        };
        if hot_modes {
            dns_rules.push(json!({
                "clash_mode": "Direct",
                "server": "domestic-dns"
            }));
            if fakeip_enabled {
                dns_rules.push(json!({
                    "clash_mode": "Global",
                    "inbound": ["tun-in"],
                    "query_type": fakeip_query_types.clone(),
                    "server": "fakeip"
                }));
            }
            dns_rules.push(json!({
                "clash_mode": "Global",
                "server": dns_final
            }));
        }
        if rule_shape && !rt.app_whitelist_only {
            // Honor explicit domestic domain suffixes from `nameserver_policy`
            let mut extra_domestic_suffixes: Vec<String> = Vec::new();
            for (expr, srv) in &rt.dns.nameserver_policy {
                let is_dom = srv.trim() == rt.dns.domestic_dns.trim()
                    || srv.contains("223.5.5.5")
                    || srv.contains("119.29.29.29")
                    || srv.contains("alidns")
                    || srv.contains("doh.pub");
                if !is_dom {
                    continue;
                }
                for part in expr.split(',') {
                    let tok = part.trim();
                    if let Some(dom) = tok
                        .strip_prefix("+.")
                        .or_else(|| tok.strip_prefix("*."))
                        .or_else(|| tok.strip_prefix("domain:"))
                    {
                        let clean = dom.trim().trim_start_matches('.');
                        if !clean.is_empty() && !extra_domestic_suffixes.iter().any(|s| s == clean)
                        {
                            extra_domestic_suffixes.push(clean.to_string());
                        }
                    }
                }
            }
            if !extra_domestic_suffixes.is_empty() {
                dns_rules.push(json!({
                    "domain_suffix": extra_domestic_suffixes,
                    "server": "domestic-dns"
                }));
            }
            // Route Mainland China domains through domestic DNS before Fake-IP allocation
            if rt.geo_routing.bypass_cn {
                dns_rules.push(json!({
                    "rule_set": ["geosite-cn"],
                    "server": "domestic-dns"
                }));
            }
        }
        if fakeip_enabled {
            dns_rules.push(json!({
                "inbound": ["tun-in"],
                "query_type": fakeip_query_types,
                "server": "fakeip"
            }));
        }

        let mut dns = json!({
            "servers": dns_servers,
            "rules": dns_rules,
            "final": dns_final,
            "reverse_mapping": true
        });
        if opts.disable_ipv6 {
            dns["strategy"] = json!("ipv4_only");
        }

        // 4. Route rules & remote/local/inline rule_set synthesis (sing-box 1.14+ schema)
        let mut rules: Vec<Value> = Vec::new();
        if rt.sniffer.enabled {
            let mut sniffers: Vec<&'static str> = Vec::with_capacity(3);
            if rt.sniffer.sniff_http {
                sniffers.push("http");
            }
            if rt.sniffer.sniff_tls {
                sniffers.push("tls");
            }
            if rt.sniffer.sniff_quic {
                sniffers.push("quic");
            }
            if !sniffers.is_empty() {
                // Note: `sing-box 1.13+/1.14` removed `override_destination` from `RuleActionSniff`
                // (`unknown field "override_destination"` in `sing-box check`) because `action: "sniff"`
                // is routing-only on real-IP flows, while `dns.reverse_mapping: true` restores
                // `metadata.Domain` before `route.rules` so `skip_domains` and port `5223` (Apple Push)
                // bypass the 300ms TCP sniff stall for WeChat binary MMTLS & server-speaks-first streams.
                rules.push(build_singbox_sniff_rule(
                    &sniffers,
                    &rt.sniffer.skip_domains,
                ));
            }
        }
        // `protocol: dns` needs the sniff action; the port match and `dns-local-in` inbound match
        // keep DNS hijacking (and Fake-IP / WinDivert loopback DNS) working even when sniffing is disabled.
        if opts.local_dns_listen_port.is_some_and(|p| p > 0) {
            rules.push(json!({ "inbound": ["dns-local-in"], "action": "hijack-dns" }));
        }
        rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
        rules.push(json!({ "port": 53, "action": "hijack-dns" }));

        // Always evaluate `bypass_lan` at top of routing table so LAN traffic is never hijacked by
        // proxy/app/traffic rules.
        if rt.routing_mode != RoutingMode::Direct && rt.geo_routing.bypass_lan {
            rules.push(json!({
                "ip_is_private": true,
                "outbound": "direct"
            }));
        }

        let mut rule_sets: Vec<Value> = Vec::new();
        let mut seen_rule_sets: HashSet<String> = HashSet::new();
        // Never route user traffic through unsolicited third-party mirrors when mirror is unset.
        let effective_mirror = rt.github_mirror.trim();
        let make_remote_rule_set = |tag: &str, raw_url: &str| -> Value {
            let stem = sanitize_ruleset_stem(tag);
            if let Some(local_path) = opts
                .local_ruleset_paths
                .get(tag)
                .or_else(|| opts.local_ruleset_paths.get(&stem))
                && !local_path.is_empty()
            {
                return json!({
                    "type": "local",
                    "tag": tag,
                    "format": "binary",
                    "path": local_path
                });
            }
            let mirrored_url = apply_github_mirror_url(effective_mirror, raw_url);
            let mut rs = json!({
                "type": "remote",
                "tag": tag,
                "format": "binary",
                "url": mirrored_url
            });
            if mirrored_url != raw_url {
                rs["download_detour"] = json!("direct");
            } else if let Some(detour) = remote_detour {
                rs["download_detour"] = json!(detour);
            }
            rs
        };

        if rt.routing_mode != RoutingMode::Direct {
            for dyn_in in &dynamic_inbounds {
                // In Rule mode (when `!app_whitelist_only`), unmatched apps on `DefaultOutbound`
                // must fall through `traffic_rules` / `block_ads` / `bypass_cn`.
                // When `app_whitelist_only` is true, `route.final` is `"direct"`, so whitelisted
                // apps using `DefaultOutbound` MUST explicitly route to `default_ref` here!
                if rt.routing_mode == RoutingMode::Rule
                    && !rt.app_whitelist_only
                    && dyn_in.target == OutboundTarget::DefaultOutbound
                {
                    continue;
                }
                let out_tag = resolve_sb_target(&dyn_in.target);
                rules.push(apply_route_target(
                    json!({ "inbound": [dyn_in.inbound_tag] }),
                    &out_tag,
                ));
            }
        }

        if hot_modes {
            rules.push(json!({
                "clash_mode": "Direct",
                "outbound": "direct"
            }));
            rules.push(apply_route_target(
                json!({ "clash_mode": "Global" }),
                &default_tag,
            ));
        }

        if rule_shape {
            if !use_dynamic {
                let mut sorted_rules: Vec<_> =
                    bundle.app_rules.iter().filter(|r| r.enabled).collect();
                sorted_rules.sort_by_key(|r| r.priority);
                for rule in sorted_rules {
                    let outbound = resolve_sb_target(&rule.target);
                    match &rule.matcher {
                        AppMatcher::ProcessName(name) => {
                            rules.push(apply_route_target(
                                json!({ "process_name": [name] }),
                                &outbound,
                            ));
                        }
                        AppMatcher::ExecutablePath(path) => {
                            if let Some(prefix) = path.strip_suffix('*') {
                                rules.push(apply_route_target(
                                    json!({ "process_path_regex": [format!("^{}.*", regex_escape(prefix))] }),
                                    &outbound,
                                ));
                            } else {
                                rules.push(apply_route_target(
                                    json!({ "process_path": [path] }),
                                    &outbound,
                                ));
                            }
                        }
                        AppMatcher::BundleId(bundle_id) => {
                            let key = bundle_id.to_ascii_lowercase();
                            if let Some(paths) = opts.resolved_bundle_paths.get(&key) {
                                if !paths.is_empty() {
                                    rules.push(apply_route_target(
                                        json!({ "process_path": paths }),
                                        &outbound,
                                    ));
                                }
                            } else {
                                // Fallback regex matching bundle name inside /Applications/*.app/Contents/MacOS/
                                let hint = bundle_id.rsplit('.').next().unwrap_or(bundle_id);
                                rules.push(apply_route_target(
                                    json!({ "process_path_regex": [format!("(?i)/{}\\.app/Contents/MacOS/", regex_escape(hint))] }),
                                    &outbound,
                                ));
                            }
                        }
                    }
                }
            }

            if !rt.app_whitelist_only {
                for provider in bundle.rule_providers.iter().filter(|p| p.enabled) {
                    let name = provider.name.trim();
                    if name.is_empty() {
                        continue;
                    }
                    if !provider.inline_payload.is_empty()
                        || provider.format.eq_ignore_ascii_case("inline")
                    {
                        if let Some(inline_rs) = build_inline_singbox_rule_set(
                            name,
                            &provider.behavior,
                            &provider.inline_payload,
                        ) && seen_rule_sets.insert(name.to_string())
                        {
                            rule_sets.push(inline_rs);
                        }
                        continue;
                    }
                    if let Some(fp) = provider.file_path.as_deref().map(str::trim)
                        && !fp.is_empty()
                    {
                        if normalize_ruleset_format(&provider.format, fp) == Some("srs")
                            && seen_rule_sets.insert(name.to_string())
                        {
                            rule_sets.push(json!({
                                "type": "local",
                                "tag": name,
                                "format": "binary",
                                "path": fp
                            }));
                        }
                        continue;
                    }
                    let url = provider.url.trim();
                    let is_srs = normalize_ruleset_format(&provider.format, url) == Some("srs");
                    if is_srs && !url.is_empty() && seen_rule_sets.insert(name.to_string()) {
                        rule_sets.push(make_remote_rule_set(name, url));
                    }
                }

                let fakeip_resolve_cidrs: Vec<String> = if fakeip_enabled {
                    let mut cidrs = Vec::with_capacity(2);
                    let v4 = normalize_cidr(&rt.dns.fake_ip_v4_range);
                    if !v4.is_empty() {
                        cidrs.push(v4);
                    }
                    if !opts.disable_ipv6 {
                        let v6 = normalize_cidr(&rt.dns.fake_ip_v6_range);
                        if !v6.is_empty() {
                            cidrs.push(v6);
                        }
                    }
                    cidrs
                } else {
                    Vec::new()
                };
                let mut fakeip_resolve_emitted = false;
                let mut geo_emitted = false;

                let emit_fakeip_resolve = |rules_out: &mut Vec<Value>, emitted: &mut bool| {
                    if !*emitted && !fakeip_resolve_cidrs.is_empty() {
                        *emitted = true;
                        let mut resolve_rule = json!({
                            "ip_cidr": fakeip_resolve_cidrs,
                            "action": "resolve"
                        });
                        if opts.disable_ipv6 {
                            resolve_rule["strategy"] = json!("ipv4_only");
                        }
                        rules_out.push(resolve_rule);
                    }
                };

                let emit_geo_rules = |rules_out: &mut Vec<Value>,
                                      rule_sets_out: &mut Vec<Value>,
                                      seen_rs: &mut HashSet<String>,
                                      resolve_emitted: &mut bool,
                                      done: &mut bool| {
                    if *done {
                        return;
                    }
                    *done = true;
                    if rt.geo_routing.block_ads {
                        let ads_tag = "geosite-category-ads-all";
                        if seen_rs.insert(ads_tag.to_string()) {
                            rule_sets_out.push(make_remote_rule_set(
                                ads_tag,
                                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
                            ));
                        }
                        rules_out.push(json!({
                            "rule_set": [ads_tag],
                            "action": "reject"
                        }));
                    }
                    if rt.geo_routing.bypass_cn {
                        let essential_direct: Vec<&str> = ESSENTIAL_DOMESTIC_FAKE_IP_FILTER
                            .iter()
                            .map(|s| s.trim_start_matches("+.").trim_start_matches('.'))
                            .filter(|s| !s.is_empty())
                            .collect();
                        if !essential_direct.is_empty() {
                            rules_out.push(json!({
                                "domain_suffix": essential_direct,
                                "outbound": "direct"
                            }));
                        }
                        if seen_rs.insert("geosite-cn".to_string()) {
                            rule_sets_out.push(make_remote_rule_set(
                                "geosite-cn",
                                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
                            ));
                        }
                        rules_out.push(json!({
                            "rule_set": ["geosite-cn"],
                            "outbound": "direct"
                        }));
                        emit_fakeip_resolve(rules_out, resolve_emitted);
                        if seen_rs.insert("geoip-cn".to_string()) {
                            rule_sets_out.push(make_remote_rule_set(
                                "geoip-cn",
                                "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
                            ));
                        }
                        rules_out.push(json!({
                            "rule_set": ["geoip-cn"],
                            "outbound": "direct"
                        }));
                    }
                };

                let active_default_sub = active_default_outbound_sub_id(bundle);
                let mut sorted_traffic: Vec<_> = bundle
                    .traffic_rules
                    .iter()
                    .filter(|r| is_traffic_rule_active_for_default_sub(r, active_default_sub))
                    .collect();
                sorted_traffic.sort_by_key(|r| r.priority);
                for tr in sorted_traffic {
                    let payload = tr.payload.trim();
                    if payload.is_empty() {
                        continue;
                    }
                    if !geo_emitted
                        && (rt.geo_routing.bypass_cn || rt.geo_routing.block_ads)
                        && is_catch_all_traffic_rule(tr)
                    {
                        emit_geo_rules(
                            &mut rules,
                            &mut rule_sets,
                            &mut seen_rule_sets,
                            &mut fakeip_resolve_emitted,
                            &mut geo_emitted,
                        );
                    }
                    let needs_fakeip_resolve = !tr.no_resolve
                        && !tr.source_match
                        && (matches!(tr.kind, TrafficRuleKind::IpCidr | TrafficRuleKind::GeoIp)
                            || (tr.kind == TrafficRuleKind::RuleSet
                                && payload.to_ascii_lowercase().starts_with("geoip-")));
                    if needs_fakeip_resolve {
                        emit_fakeip_resolve(&mut rules, &mut fakeip_resolve_emitted);
                    }
                    let outbound = if should_redirect_sub_group_rule(
                        &rt.default_outbound,
                        tr,
                        &groups_by_id,
                        &group_dispositions,
                    ) {
                        default_ref.clone()
                    } else {
                        resolve_sb_target(&tr.target)
                    };
                    let rule_val = match tr.kind {
                        TrafficRuleKind::Domain => Some(json!({ "domain": [payload] })),
                        TrafficRuleKind::DomainSuffix => {
                            let clean = payload
                                .trim_start_matches("*.")
                                .trim_start_matches("+.")
                                .trim_start_matches('.');
                            if clean.is_empty() || clean == "*" {
                                Some(json!({ "domain_regex": [".+"] }))
                            } else {
                                Some(json!({ "domain_suffix": [clean] }))
                            }
                        }
                        TrafficRuleKind::DomainKeyword => {
                            Some(json!({ "domain_keyword": [payload] }))
                        }
                        TrafficRuleKind::DomainRegex => Some(json!({ "domain_regex": [payload] })),
                        TrafficRuleKind::DomainWildcard => {
                            Some(json!({ "domain_regex": [wildcard_domain_to_regex(payload)] }))
                        }
                        TrafficRuleKind::IpCidr => {
                            let key = if tr.source_match {
                                "source_ip_cidr"
                            } else {
                                "ip_cidr"
                            };
                            Some(json!({ key: [normalize_cidr(payload)] }))
                        }
                        TrafficRuleKind::SrcIpCidr => {
                            Some(json!({ "source_ip_cidr": [normalize_cidr(payload)] }))
                        }
                        TrafficRuleKind::DstPort => build_singbox_port_rule(payload),
                        TrafficRuleKind::SrcPort => build_singbox_src_port_rule(payload),
                        TrafficRuleKind::Network => {
                            Some(json!({ "network": [payload.to_ascii_lowercase()] }))
                        }
                        TrafficRuleKind::ProcessName => Some(json!({ "process_name": [payload] })),
                        TrafficRuleKind::ProcessPath => {
                            if let Some(prefix) = payload.strip_suffix('*') {
                                Some(json!({
                                    "process_path_regex": [format!("^{}.*", regex_escape(prefix))]
                                }))
                            } else {
                                Some(json!({ "process_path": [payload] }))
                            }
                        }
                        TrafficRuleKind::IpAsn | TrafficRuleKind::IpSuffix => None,
                        TrafficRuleKind::LogicalAnd
                        | TrafficRuleKind::LogicalOr
                        | TrafficRuleKind::LogicalNot => build_singbox_logical_rule(
                            tr.kind,
                            payload,
                            &mut rule_sets,
                            &mut seen_rule_sets,
                            &make_remote_rule_set,
                        ),
                        TrafficRuleKind::GeoSite => ensure_singbox_geo_ruleset(
                            false,
                            payload,
                            &mut rule_sets,
                            &mut seen_rule_sets,
                            &make_remote_rule_set,
                        )
                        .map(|tag| json!({ "rule_set": [tag] })),
                        TrafficRuleKind::GeoIp => ensure_singbox_geo_ruleset(
                            true,
                            payload,
                            &mut rule_sets,
                            &mut seen_rule_sets,
                            &make_remote_rule_set,
                        )
                        .map(|tag| {
                            if tr.source_match {
                                json!({
                                    "rule_set": [tag],
                                    "rule_set_ip_cidr_match_source": true
                                })
                            } else {
                                json!({ "rule_set": [tag] })
                            }
                        }),
                        TrafficRuleKind::RuleSet => {
                            let tag = payload.to_string();
                            if !seen_rule_sets.contains(&tag) {
                                let lower = tag.to_ascii_lowercase();
                                if let Some(slug) = lower.strip_prefix("geosite-") {
                                    if !slug.is_empty() && seen_rule_sets.insert(tag.clone()) {
                                        let raw_url = format!(
                                            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-{slug}.srs"
                                        );
                                        rule_sets.push(make_remote_rule_set(&tag, &raw_url));
                                    }
                                } else if let Some(slug) = lower.strip_prefix("geoip-")
                                    && !slug.is_empty()
                                    && seen_rule_sets.insert(tag.clone())
                                {
                                    let raw_url = format!(
                                        "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-{slug}.srs"
                                    );
                                    rule_sets.push(make_remote_rule_set(&tag, &raw_url));
                                }
                            }
                            if seen_rule_sets.contains(&tag) {
                                if tr.source_match {
                                    Some(json!({
                                        "rule_set": [tag],
                                        "rule_set_ip_cidr_match_source": true
                                    }))
                                } else {
                                    Some(json!({ "rule_set": [tag] }))
                                }
                            } else {
                                None
                            }
                        }
                    };
                    if let Some(rv) = rule_val {
                        rules.push(apply_route_target(rv, &outbound));
                    }
                }

                emit_geo_rules(
                    &mut rules,
                    &mut rule_sets,
                    &mut seen_rule_sets,
                    &mut fakeip_resolve_emitted,
                    &mut geo_emitted,
                );
            }
        }

        let desired_final = match rt.routing_mode {
            RoutingMode::Direct => "direct".to_string(),
            RoutingMode::Global if !hot_modes => default_tag,
            RoutingMode::Rule | RoutingMode::Global => {
                if rt.app_whitelist_only {
                    "direct".to_string()
                } else {
                    default_tag
                }
            }
        };

        let final_outbound = if desired_final == "block" {
            // `block` outbound was removed in sing-box 1.13+; use explicit reject rule instead
            rules.push(json!({
                "network": ["tcp", "udp"],
                "action": "reject"
            }));
            "direct".to_string()
        } else {
            desired_final
        };

        let mut route = json!({
            "default_domain_resolver": build_domain_resolver_value("domestic-dns", opts.disable_ipv6),
            "rules": rules,
            "final": final_outbound
        });
        if !rule_sets.is_empty() {
            route["rule_set"] = json!(rule_sets);
        }
        let external_utun = rt.engine_mode == EngineMode::UtunSplit && !tun_active;
        if (use_dynamic || external_utun)
            && let Some(iface) = &opts.outbound_interface
        {
            route["default_interface"] = json!(iface);
        } else {
            route["auto_detect_interface"] = json!(true);
        }

        let control_api_addr = format!("127.0.0.1:{}", rt.control_api_port);
        let mut root = json!({
            "log": {
                "level": "info",
                "timestamp": true
            },
            "dns": dns,
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": route,
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "path": "cache.db",
                    "store_fakeip": true
                },
                "clash_api": {
                    "external_controller": control_api_addr,
                    "secret": opts.control_api_secret
                }
            }
        });
        if hot_modes {
            root["experimental"]["clash_api"]["default_mode"] =
                json!(singbox_clash_mode_name(rt.routing_mode));
        }
        if !endpoints.is_empty() {
            root["endpoints"] = json!(endpoints);
        }
        if rt.config_override.ntp_enabled {
            let ntp_server = if rt.config_override.ntp_server.trim().is_empty() {
                "time.apple.com"
            } else {
                rt.config_override.ntp_server.trim()
            };
            root["ntp"] = json!({
                "enabled": true,
                "server": ntp_server,
                "server_port": 123
            });
        }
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
            sanitize_json_patch_for_singbox(&mut patch);
            deep_merge_json(&mut root, &patch);
        }
        if rt.config_override.js_enabled && !rt.config_override.js_script.trim().is_empty() {
            let mutated = run_js_override(&root, &rt.config_override.js_script, "CoreFlow")?;
            if mutated
                .get("outbounds")
                .and_then(|v| v.as_array())
                .is_some()
                && mutated.get("route").and_then(|v| v.as_object()).is_some()
            {
                root = mutated;
                // Strip Clash-only top-level keys that Clash scripts may have attached so `sing-box check` succeeds.
                if let Some(obj) = root.as_object_mut() {
                    for clash_key in [
                        "proxies",
                        "proxy-groups",
                        "rule-providers",
                        "rules",
                        "mixed-port",
                        "allow-lan",
                        "external-controller",
                        "secret",
                        "mode",
                    ] {
                        obj.remove(clash_key);
                    }
                }
            }
        }

        // Security invariant: unconditionally lock `external_controller`, `secret`, and loopback
        // inbound listeners so overrides can never hijack controller auth or expose LAN proxies.
        if !root["experimental"].is_object() {
            root["experimental"] = json!({});
        }
        if !root["experimental"]["clash_api"].is_object() {
            root["experimental"]["clash_api"] = json!({});
        }
        root["experimental"]["clash_api"]["external_controller"] = json!(control_api_addr);
        root["experimental"]["clash_api"]["secret"] = json!(opts.control_api_secret);

        if let Some(inbs) = root.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
            for inb in inbs {
                if inb.get("type").and_then(|t| t.as_str()) == Some("tun") {
                    continue;
                }
                let listen_ok = inb
                    .get("listen")
                    .and_then(|v| v.as_str())
                    .is_some_and(is_loopback_listen_host);
                if !listen_ok {
                    inb["listen"] = json!("127.0.0.1");
                }
            }
        }

        let config_content = serde_json::to_string_pretty(&root)
            .map_err(|e| AdapterError::Compile(e.to_string()))?;

        Ok(CompiledArtifact {
            core_kind: CoreKind::SingBox,
            config_filename: "sing-box.json".to_string(),
            control_api_addr,
            control_api_secret: opts.control_api_secret.clone(),
            config_content,
            dynamic_inbounds,
            diagnostics: Vec::new(),
        })
    }
}

fn sanitize_json_patch_for_singbox(patch: &mut Value) {
    const ALLOWED_TOP_KEYS: &[&str] = &[
        "$schema",
        "log",
        "dns",
        "ntp",
        "certificate",
        "endpoints",
        "inbounds",
        "outbounds",
        "route",
        "services",
        "experimental",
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
                arr.retain(|item| !(item.get("protocol").is_some() && item.get("type").is_none()));
                before > 0 && arr.is_empty()
            });
        if drop_whole {
            obj.remove(arr_key);
        }
    }
    if let Some(dns) = obj.get("dns").and_then(|v| v.as_object()) {
        let xray_shaped_dns = dns
            .get("servers")
            .and_then(|s| s.as_array())
            .is_some_and(|arr| {
                arr.iter().any(|item| {
                    item.is_string()
                        || (item.get("address").is_some() && item.get("type").is_none())
                })
            });
        if xray_shaped_dns {
            obj.remove("dns");
        }
    }
    if let Some(log) = obj.get_mut("log").and_then(|v| v.as_object_mut()) {
        log.remove("loglevel");
        log.remove("access");
        log.remove("error");
        if log.is_empty() {
            obj.remove("log");
        }
    }
}

fn is_loopback_listen_host(s: &str) -> bool {
    let t = s.trim();
    t == "127.0.0.1" || t == "::1" || t.eq_ignore_ascii_case("localhost")
}

enum SingBoxTarget {
    Outbound(Value),
    Endpoint(Value),
}

fn ensure_singbox_geo_ruleset<F>(
    is_geoip: bool,
    raw_payload: &str,
    rule_sets: &mut Vec<Value>,
    seen_rule_sets: &mut HashSet<String>,
    make_remote: &F,
) -> Option<String>
where
    F: Fn(&str, &str) -> Value,
{
    let lower = raw_payload.trim().to_ascii_lowercase();
    let prefix = if is_geoip { "geoip-" } else { "geosite-" };
    let slug = lower.strip_prefix(prefix).unwrap_or(&lower);
    let slug = slug.split(',').next().unwrap_or("").trim();
    if slug.is_empty()
        || !slug
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '@'))
    {
        return None;
    }
    let tag = format!("{prefix}{slug}");
    if seen_rule_sets.insert(tag.clone()) {
        let repo = if is_geoip {
            "sing-geoip"
        } else {
            "sing-geosite"
        };
        let raw_url =
            format!("https://raw.githubusercontent.com/SagerNet/{repo}/rule-set/{tag}.srs");
        rule_sets.push(make_remote(&tag, &raw_url));
    }
    Some(tag)
}

fn build_inline_singbox_rule_set(tag: &str, behavior: &str, entries: &[String]) -> Option<Value> {
    let mut domains = Vec::new();
    let mut suffixes = Vec::new();
    let mut keywords = Vec::new();
    let mut regexes = Vec::new();
    let mut cidrs = Vec::new();
    let mut extra_rules = Vec::new();
    let beh = behavior.trim().to_ascii_lowercase();

    for raw in entries {
        let line = raw
            .trim()
            .trim_start_matches('-')
            .trim()
            .trim_matches(|c| c == '\'' || c == '"');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if beh == "ipcidr" || beh == "ip-cidr" {
            let addr = line.split(',').next().unwrap_or(line).trim();
            if !addr.is_empty() {
                cidrs.push(normalize_cidr(addr));
            }
        } else if beh == "classical" {
            if let Some((kind_s, rest)) = line.split_once(',') {
                let val = rest.split(',').next().unwrap_or(rest).trim();
                if val.is_empty() {
                    continue;
                }
                match kind_s.trim().to_ascii_uppercase().as_str() {
                    "DOMAIN" => domains.push(val.to_string()),
                    "DOMAIN-SUFFIX" => suffixes.push(val.trim_start_matches('.').to_string()),
                    "DOMAIN-KEYWORD" => keywords.push(val.to_string()),
                    "DOMAIN-REGEX" => regexes.push(val.to_string()),
                    "DOMAIN-WILDCARD" => regexes.push(wildcard_domain_to_regex(val)),
                    "IP-CIDR" | "IP-CIDR6" => cidrs.push(normalize_cidr(val)),
                    "DST-PORT" => {
                        if let Some(pr) = build_singbox_port_rule(val) {
                            extra_rules.push(pr);
                        }
                    }
                    _ => {}
                }
            }
        } else if let Some(rest) = line.strip_prefix("+.").or_else(|| line.strip_prefix("*.")) {
            let clean = rest.trim_start_matches('.');
            if !clean.is_empty() {
                suffixes.push(clean.to_string());
            }
        } else if let Some(rest) = line.strip_prefix('.') {
            if !rest.is_empty() {
                suffixes.push(rest.to_string());
            }
        } else if line.contains('*') {
            regexes.push(wildcard_domain_to_regex(line));
        } else {
            domains.push(line.to_string());
        }
    }

    let mut rules = Vec::new();
    let mut main_rule = serde_json::Map::new();
    if !domains.is_empty() {
        main_rule.insert("domain".to_string(), json!(domains));
    }
    if !suffixes.is_empty() {
        main_rule.insert("domain_suffix".to_string(), json!(suffixes));
    }
    if !keywords.is_empty() {
        main_rule.insert("domain_keyword".to_string(), json!(keywords));
    }
    if !regexes.is_empty() {
        main_rule.insert("domain_regex".to_string(), json!(regexes));
    }
    if !cidrs.is_empty() {
        main_rule.insert("ip_cidr".to_string(), json!(cidrs));
    }
    if !main_rule.is_empty() {
        rules.push(Value::Object(main_rule));
    }
    rules.extend(extra_rules);
    if rules.is_empty() {
        return None;
    }
    Some(json!({
        "type": "inline",
        "tag": tag,
        "rules": rules
    }))
}

fn parse_valid_port_range(tok: &str) -> Option<String> {
    let (a, b) = tok.split_once('-').or_else(|| tok.split_once(':'))?;
    let start: u16 = a.trim().parse().ok()?;
    let end: u16 = b.trim().parse().ok()?;
    if start > 0 && end >= start {
        Some(format!("{start}:{end}"))
    } else {
        None
    }
}

fn build_singbox_port_rule(payload: &str) -> Option<Value> {
    let mut ports: Vec<u16> = Vec::new();
    let mut ranges: Vec<String> = Vec::new();
    for part in payload.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        if tok.contains('-') || tok.contains(':') {
            if let Some(valid) = parse_valid_port_range(tok) {
                ranges.push(valid);
            }
        } else if let Ok(p) = tok.parse::<u16>()
            && p > 0
        {
            ports.push(p);
        }
    }
    if ports.is_empty() && ranges.is_empty() {
        return None;
    }
    let mut obj = json!({});
    if !ports.is_empty() {
        obj["port"] = json!(ports);
    }
    if !ranges.is_empty() {
        obj["port_range"] = json!(ranges);
    }
    Some(obj)
}

fn build_singbox_src_port_rule(payload: &str) -> Option<Value> {
    let mut ports: Vec<u16> = Vec::new();
    let mut ranges: Vec<String> = Vec::new();
    for part in payload.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        if tok.contains('-') || tok.contains(':') {
            if let Some(valid) = parse_valid_port_range(tok) {
                ranges.push(valid);
            }
        } else if let Ok(p) = tok.parse::<u16>()
            && p > 0
        {
            ports.push(p);
        }
    }
    if ports.is_empty() && ranges.is_empty() {
        return None;
    }
    let mut obj = json!({});
    if !ports.is_empty() {
        obj["source_port"] = json!(ports);
    }
    if !ranges.is_empty() {
        obj["source_port_range"] = json!(ranges);
    }
    Some(obj)
}

/// Extracts top-level parenthesized sub-clauses from a Clash compound expression such as
/// `((NETWORK,udp), (DST-PORT,443))` or `((OR,((DST-PORT,80),(DST-PORT,443))),(NETWORK,tcp))`.
fn split_balanced_clash_clauses(expr: &str) -> Option<Vec<&str>> {
    let mut s = expr.trim();
    // Unwrap outer grouping parentheses if a single pair encloses the entire expression.
    while s.starts_with('(') && s.ends_with(')') {
        let inner = &s[1..s.len() - 1];
        let mut depth = 0i32;
        let mut wraps_all = true;
        for ch in inner.chars() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && depth == 0 && inner.trim_start().starts_with('(') {
            s = inner.trim();
        } else {
            break;
        }
    }

    let mut clauses = Vec::new();
    let mut depth = 0i32;
    let mut start_idx: Option<usize> = None;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => {
                if depth == 0 {
                    start_idx = Some(idx + 1);
                }
                depth += 1;
            }
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
                if depth == 0
                    && let Some(st) = start_idx.take()
                {
                    clauses.push(s[st..idx].trim());
                }
            }
            ',' | ' ' | '\t' | '\r' | '\n' if depth == 0 => {}
            _ if depth == 0 => {
                // Single unparenthesized clause like `DOMAIN,example.com`
                if clauses.is_empty() && !s.contains('(') {
                    return Some(vec![s]);
                }
                return None;
            }
            _ => {}
        }
    }
    if depth != 0 || clauses.is_empty() {
        return None;
    }
    Some(clauses)
}

fn strip_rule_modifiers(raw: &str) -> (&str, bool) {
    let mut val = raw.trim();
    let mut is_src = false;
    while let Some((left, right)) = val.rsplit_once(',') {
        let r = right.trim();
        if r.eq_ignore_ascii_case("no-resolve") {
            val = left.trim();
        } else if r.eq_ignore_ascii_case("src") {
            is_src = true;
            val = left.trim();
        } else {
            break;
        }
    }
    (val, is_src)
}

fn build_singbox_logical_rule<F>(
    kind: TrafficRuleKind,
    expr: &str,
    rule_sets: &mut Vec<Value>,
    seen_rule_sets: &mut HashSet<String>,
    make_remote: &F,
) -> Option<Value>
where
    F: Fn(&str, &str) -> Value,
{
    build_singbox_logical_rule_depth(kind, expr, rule_sets, seen_rule_sets, make_remote, 0)
}

fn build_singbox_logical_rule_depth<F>(
    kind: TrafficRuleKind,
    expr: &str,
    rule_sets: &mut Vec<Value>,
    seen_rule_sets: &mut HashSet<String>,
    make_remote: &F,
    depth: usize,
) -> Option<Value>
where
    F: Fn(&str, &str) -> Value,
{
    if depth > 8 {
        return None;
    }
    let clauses = split_balanced_clash_clauses(expr)?;
    let mut sub_rules = Vec::with_capacity(clauses.len());

    for item in clauses {
        let (k, raw_v) = item.split_once(',')?;
        let k_up = k.trim().to_ascii_uppercase();
        let sub = match k_up.as_str() {
            "AND" => build_singbox_logical_rule_depth(
                TrafficRuleKind::LogicalAnd,
                raw_v,
                rule_sets,
                seen_rule_sets,
                make_remote,
                depth + 1,
            ),
            "OR" => build_singbox_logical_rule_depth(
                TrafficRuleKind::LogicalOr,
                raw_v,
                rule_sets,
                seen_rule_sets,
                make_remote,
                depth + 1,
            ),
            "NOT" => build_singbox_logical_rule_depth(
                TrafficRuleKind::LogicalNot,
                raw_v,
                rule_sets,
                seen_rule_sets,
                make_remote,
                depth + 1,
            ),
            _ => {
                let (val, is_src) = strip_rule_modifiers(raw_v);
                if val.is_empty() {
                    return None;
                }
                match k_up.as_str() {
                    "NETWORK" => {
                        let net = val.to_ascii_lowercase();
                        if matches!(net.as_str(), "tcp" | "udp") {
                            Some(json!({ "network": [net] }))
                        } else {
                            None
                        }
                    }
                    "DST-PORT" => build_singbox_port_rule(val),
                    "SRC-PORT" => build_singbox_src_port_rule(val),
                    "DOMAIN" => Some(json!({ "domain": [val] })),
                    "DOMAIN-SUFFIX" => {
                        Some(json!({ "domain_suffix": [val.trim_start_matches('.')] }))
                    }
                    "DOMAIN-KEYWORD" => Some(json!({ "domain_keyword": [val] })),
                    "DOMAIN-REGEX" => Some(json!({ "domain_regex": [val] })),
                    "DOMAIN-WILDCARD" => {
                        Some(json!({ "domain_regex": [wildcard_domain_to_regex(val)] }))
                    }
                    "IP-CIDR" | "IP-CIDR6" => {
                        let norm = normalize_cidr(val);
                        if norm.parse::<Ipv4Addr>().is_err()
                            && norm.parse::<Ipv6Addr>().is_err()
                            && !is_valid_cidr_syntax(&norm)
                        {
                            None
                        } else if is_src {
                            Some(json!({ "source_ip_cidr": [norm] }))
                        } else {
                            Some(json!({ "ip_cidr": [norm] }))
                        }
                    }
                    "SRC-IP-CIDR" => {
                        let norm = normalize_cidr(val);
                        if is_valid_cidr_syntax(&norm) {
                            Some(json!({ "source_ip_cidr": [norm] }))
                        } else {
                            None
                        }
                    }
                    "PROCESS-NAME" => Some(json!({ "process_name": [val] })),
                    "PROCESS-PATH" => Some(json!({ "process_path": [val] })),
                    "GEOSITE" => ensure_singbox_geo_ruleset(
                        false,
                        val,
                        rule_sets,
                        seen_rule_sets,
                        make_remote,
                    )
                    .map(|tag| json!({ "rule_set": [tag] })),
                    "GEOIP" => ensure_singbox_geo_ruleset(
                        true,
                        val,
                        rule_sets,
                        seen_rule_sets,
                        make_remote,
                    )
                    .map(|tag| {
                        if is_src {
                            json!({
                                "rule_set": [tag],
                                "rule_set_ip_cidr_match_source": true
                            })
                        } else {
                            json!({ "rule_set": [tag] })
                        }
                    }),
                    "RULE-SET" => {
                        if seen_rule_sets.contains(val) {
                            Some(json!({ "rule_set": [val] }))
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
        };
        // Fail closed for ALL logical rule kinds (AND / OR / NOT) when any sub-clause is invalid or unsupported.
        sub_rules.push(sub?);
    }

    if sub_rules.is_empty() {
        return None;
    }
    let mode = match kind {
        TrafficRuleKind::LogicalOr => "or",
        _ => "and",
    };
    let mut obj = json!({
        "type": "logical",
        "mode": mode,
        "rules": sub_rules
    });
    if kind == TrafficRuleKind::LogicalNot {
        obj["invert"] = json!(true);
    }
    Some(obj)
}

fn is_valid_cidr_syntax(s: &str) -> bool {
    let Some((ip_part, prefix_part)) = s.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_part.parse::<u8>() else {
        return false;
    };
    match ip_part.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => prefix <= 32,
        Ok(IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

fn wildcard_domain_to_regex(pat: &str) -> String {
    let trimmed = pat.trim();
    if let Some(rest) = trimmed.strip_prefix("+.") {
        return format!("(^|\\.){}$", regex_escape(rest));
    }
    let mut out = String::from("^");
    for ch in trimmed.chars() {
        match ch {
            '*' => out.push_str("[^.]*"),
            '?' => out.push_str("[^.]"),
            _ => {
                if matches!(
                    ch,
                    '.' | '+' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
                ) {
                    out.push('\\');
                }
                out.push(ch);
            }
        }
    }
    out.push('$');
    out
}

fn apply_route_target(mut rule: Value, target_tag: &str) -> Value {
    if target_tag == "block" {
        rule["action"] = json!("reject");
    } else {
        rule["outbound"] = json!(target_tag);
    }
    rule
}

fn build_domain_resolver_value(server_tag: &str, disable_ipv6: bool) -> Value {
    if disable_ipv6 {
        json!({
            "server": server_tag,
            "strategy": "ipv4_only"
        })
    } else {
        json!(server_tag)
    }
}

fn build_singbox_sniff_rule(sniffers: &[&'static str], skip_domains: &[String]) -> Value {
    let mut seen = HashSet::new();
    let mut exact_domains: Vec<String> = Vec::new();
    let mut suffixes: Vec<String> = Vec::new();
    let mut regexes: Vec<String> = Vec::new();

    for raw in skip_domains
        .iter()
        .map(String::as_str)
        .chain(ESSENTIAL_SNIFF_SKIP_DOMAINS.iter().copied())
    {
        let pat = raw.trim();
        if pat.is_empty() || !seen.insert(pat.to_string()) {
            continue;
        }
        if let Some(rest) = pat.strip_prefix("+.").or_else(|| pat.strip_prefix('.')) {
            let clean = rest.trim_start_matches('.');
            if !clean.is_empty() && !suffixes.iter().any(|s| s == clean) {
                suffixes.push(clean.to_string());
            }
        } else if pat.contains('*') || pat.contains('?') {
            let rx = wildcard_domain_to_regex(pat);
            if !regexes.iter().any(|r| r == &rx) {
                regexes.push(rx);
            }
        } else if !exact_domains.iter().any(|d| d == pat) {
            exact_domains.push(pat.to_string());
        }
    }

    let mut skip_sub_rules: Vec<Value> = vec![json!({ "port": [5223] })];
    if !exact_domains.is_empty() {
        skip_sub_rules.push(json!({ "domain": exact_domains }));
    }
    if !suffixes.is_empty() {
        skip_sub_rules.push(json!({ "domain_suffix": suffixes }));
    }
    if !regexes.is_empty() {
        skip_sub_rules.push(json!({ "domain_regex": regexes }));
    }

    json!({
        "type": "logical",
        "mode": "or",
        "invert": true,
        "rules": skip_sub_rules,
        "action": "sniff",
        "sniffer": sniffers,
        "timeout": "300ms"
    })
}

fn build_singbox_dns_server(
    tag: &str,
    raw_addr: &str,
    detour: Option<&str>,
    disable_ipv6: bool,
) -> Value {
    let trimmed = raw_addr.trim().split('#').next().unwrap_or("").trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("local")
        || trimmed.eq_ignore_ascii_case("system")
    {
        return json!({ "type": "local", "tag": tag });
    }

    let (scheme, rest) = if let Some((s, r)) = trimmed.split_once("://") {
        (s.to_ascii_lowercase(), r)
    } else {
        ("udp".to_string(), trimmed)
    };

    if scheme == "dhcp" {
        let mut obj = json!({ "type": "dhcp", "tag": tag });
        let iface = rest.trim().trim_matches('/');
        if !iface.is_empty() && !iface.eq_ignore_ascii_case("auto") {
            obj["interface"] = json!(iface);
        }
        return obj;
    }

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], Some(&rest[idx..])),
        None => (rest, None),
    };

    let (host, port) = split_host_port(authority);
    let server = if host.is_empty() { "1.1.1.1" } else { host };

    let (server_type, default_port, has_path) = match scheme.as_str() {
        "https" | "doh" => ("https", 443u16, true),
        "h3" => ("h3", 443u16, true),
        "tls" | "dot" => ("tls", 853u16, false),
        "quic" | "doq" => ("quic", 853u16, false),
        "tcp" => ("tcp", 53u16, false),
        _ => ("udp", 53u16, false),
    };

    let mut obj = json!({
        "type": server_type,
        "tag": tag,
        "server": server,
        "server_port": port.unwrap_or(default_port),
    });

    if has_path {
        let p = path.filter(|p| !p.is_empty()).unwrap_or("/dns-query");
        obj["path"] = json!(p);
    }

    if server.parse::<IpAddr>().is_err() {
        obj["domain_resolver"] = build_domain_resolver_value("local-dns", disable_ipv6);
    }

    if let Some(d) = detour
        && !d.is_empty()
        && d != "direct"
        && d != "block"
    {
        obj["detour"] = json!(d);
    }

    obj
}

fn split_host_port(authority: &str) -> (&str, Option<u16>) {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        return (host, port);
    }
    if authority.parse::<IpAddr>().is_ok() {
        return (authority, None);
    }
    if let Some((host, port_str)) = authority.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host, Some(port));
    }
    (authority, None)
}

fn normalize_cidr(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.contains('/') {
        return trimmed.to_string();
    }
    if trimmed.parse::<Ipv4Addr>().is_ok() {
        format!("{trimmed}/32")
    } else if trimmed.parse::<Ipv6Addr>().is_ok() {
        format!("{trimmed}/128")
    } else {
        trimmed.to_string()
    }
}

/// Normalizes a 32-byte SHA-256 certificate/SPKI pin (`AA:BB:...`, 64-hex, or `sha256/...` Base64)
/// into standard Base64 expected by Go/sing-box `certificate_public_key_sha256`.
fn normalize_singbox_sha256_pin(raw: &str) -> Option<String> {
    let stripped = raw
        .trim()
        .strip_prefix("sha256/")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or(raw.trim())
        .trim();
    if stripped.is_empty() {
        return None;
    }
    let hex_compact: String = stripped
        .chars()
        .filter(|c| *c != ':' && *c != '-' && !c.is_ascii_whitespace())
        .collect();
    if hex_compact.len() == 64
        && hex_compact.chars().all(|c| c.is_ascii_hexdigit())
        && let Ok(bytes) = hex::decode(&hex_compact)
        && bytes.len() == 32
    {
        return Some(base64::engine::general_purpose::STANDARD.encode(bytes));
    }
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD
        .decode(stripped)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(stripped))
        && bytes.len() == 32
    {
        return Some(base64::engine::general_purpose::STANDARD.encode(bytes));
    }
    None
}

fn compile_singbox_target(
    node: &StandaloneNode,
    tag: String,
    detour: Option<String>,
    domain_resolver: Option<&str>,
    disable_ipv6: bool,
) -> Result<SingBoxTarget> {
    if let ProtocolConfig::WireGuard(cfg) = &node.protocol {
        let addresses: Vec<String> = if cfg.local_addresses.is_empty() {
            vec!["10.0.0.2/32".to_string()]
        } else {
            cfg.local_addresses
                .iter()
                .map(|a| normalize_cidr(a))
                .collect()
        };
        let mut peer = json!({
            "address": node.server,
            "port": node.port,
            "public_key": cfg.peer_public_key,
            "allowed_ips": ["0.0.0.0/0", "::/0"]
        });
        if let Some(psk) = &cfg.preshared_key
            && !psk.is_empty()
        {
            peer["pre_shared_key"] = json!(psk);
        }
        if let Some(reserved) = cfg.reserved {
            peer["reserved"] = json!(reserved);
        }
        let mut ep = json!({
            "type": "wireguard",
            "tag": tag,
            "address": addresses,
            "private_key": cfg.private_key,
            "mtu": cfg.mtu,
            "peers": [peer]
        });
        if let Some(detour_tag) = detour {
            ep["detour"] = json!(detour_tag);
        }
        if let Some(dr) = domain_resolver {
            ep["domain_resolver"] = build_domain_resolver_value(dr, disable_ipv6);
        }
        return Ok(SingBoxTarget::Endpoint(ep));
    }

    let mut obj = match &node.protocol {
        ProtocolConfig::Vless(cfg) => {
            let mut o = json!({
                "type": "vless",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "uuid": cfg.uuid
            });
            if let Some(flow) = &cfg.flow
                && !flow.is_empty()
            {
                o["flow"] = json!(flow);
            }
            if cfg.tls.enabled || cfg.tls.reality.is_some() {
                o["tls"] = build_singbox_tls(&cfg.tls, &node.dial_opts, false, false);
            }
            if let Some(t) = build_singbox_transport(&cfg.transport, &node.name)? {
                o["transport"] = t;
            }
            o
        }
        ProtocolConfig::Hysteria2(cfg) => {
            if let Some(hop) = &cfg.port_hopping
                && hop.end_port < hop.start_port
            {
                return Err(AdapterError::Incompatible(coreflow_ir::trf!(
                    "节点「{}」Hysteria2 端口跳跃范围无效 ({}-{})",
                    "Node \"{}\" has an invalid Hysteria2 port-hopping range ({}-{})",
                    node.name,
                    hop.start_port,
                    hop.end_port
                )));
            }
            let mut o = json!({
                "type": "hysteria2",
                "tag": tag,
                "server": node.server,
                "password": cfg.password,
                "tls": build_singbox_tls(&cfg.tls, &node.dial_opts, true, false)
            });
            if let Some(hop) = &cfg.port_hopping {
                o["server_ports"] = json!([format!("{}:{}", hop.start_port, hop.end_port)]);
                o["hop_interval"] = json!(format!("{}s", hop.hop_interval_secs.max(5)));
            } else {
                o["server_port"] = json!(node.port);
            }
            if let Some(up) = cfg.up_mbps {
                o["up_mbps"] = json!(up);
            }
            if let Some(down) = cfg.down_mbps {
                o["down_mbps"] = json!(down);
            }
            if let Some(obfs) = &cfg.obfs {
                o["obfs"] = json!({
                    "type": obfs.obfs_type,
                    "password": obfs.password
                });
            }
            o
        }
        ProtocolConfig::TuicV5(cfg) => json!({
            "type": "tuic",
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
            "uuid": cfg.uuid,
            "password": cfg.password,
            "congestion_control": cfg.congestion_control,
            "udp_relay_mode": cfg.udp_relay_mode,
            "zero_rtt_handshake": cfg.zero_rtt,
            "tls": build_singbox_tls(&cfg.tls, &node.dial_opts, true, cfg.disable_sni)
        }),
        ProtocolConfig::AnyTls(cfg) => {
            let mut o = json!({
                "type": "anytls",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "password": cfg.password,
                "tls": build_singbox_tls(&cfg.tls, &node.dial_opts, false, false)
            });
            if let Some(check) = cfg.idle_session_check_interval_secs {
                o["idle_session_check_interval"] = json!(format!("{check}s"));
            }
            if let Some(timeout) = cfg.idle_session_timeout_secs {
                o["idle_session_timeout"] = json!(format!("{timeout}s"));
            }
            if let Some(min_idle) = cfg.min_idle_session {
                o["min_idle_session"] = json!(min_idle);
            }
            o
        }
        ProtocolConfig::Shadowsocks(cfg) => {
            let mut o = json!({
                "type": "shadowsocks",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "method": cfg.method,
                "password": cfg.password
            });
            if let Some(plugin) = &cfg.plugin
                && !plugin.trim().is_empty()
            {
                o["plugin"] = json!(plugin);
                if let Some(opts) = &cfg.plugin_opts {
                    o["plugin_opts"] = json!(opts);
                }
            }
            if node.dial_opts.udp && node.dial_opts.udp_over_tcp && !node.dial_opts.mux_enabled {
                o["udp_over_tcp"] = json!(true);
            }
            o
        }
        ProtocolConfig::WireGuard(_) => unreachable!(),
        ProtocolConfig::Trojan(cfg) => {
            let mut o = json!({
                "type": "trojan",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "password": cfg.password,
                "tls": build_singbox_tls(&cfg.tls, &node.dial_opts, false, false)
            });
            if let Some(t) = build_singbox_transport(&cfg.transport, &node.name)? {
                o["transport"] = t;
            }
            o
        }
        ProtocolConfig::Socks5(cfg) => {
            if cfg.tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(AdapterError::Incompatible(coreflow_ir::trf!(
                    "sing-box 不支持节点「{}」的 SOCKS5 TLS 加密，已拒绝降级为明文传输",
                    "sing-box does not support SOCKS5 over TLS for node \"{}\"; refusing to downgrade to plaintext",
                    node.name
                )));
            }
            let mut o = json!({
                "type": "socks",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "version": "5"
            });
            if let Some(u) = &cfg.username
                && !u.is_empty()
            {
                o["username"] = json!(u);
            }
            if let Some(p) = &cfg.password
                && !p.is_empty()
            {
                o["password"] = json!(p);
            }
            if node.dial_opts.udp && node.dial_opts.udp_over_tcp {
                o["udp_over_tcp"] = json!(true);
            }
            o
        }
        ProtocolConfig::Vmess(cfg) => {
            let sec = if cfg.security.trim().is_empty() {
                "auto"
            } else {
                cfg.security.trim()
            };
            let mut o = json!({
                "type": "vmess",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "uuid": cfg.uuid,
                "security": sec,
                "alter_id": cfg.alter_id
            });
            if cfg.tls.enabled || cfg.tls.reality.is_some() {
                o["tls"] = build_singbox_tls(&cfg.tls, &node.dial_opts, false, false);
            }
            if let Some(t) = build_singbox_transport(&cfg.transport, &node.name)? {
                o["transport"] = t;
            }
            o
        }
        ProtocolConfig::HttpProxy(cfg) => {
            let mut o = json!({
                "type": "http",
                "tag": tag,
                "server": node.server,
                "server_port": node.port
            });
            if let Some(u) = &cfg.username
                && !u.is_empty()
            {
                o["username"] = json!(u);
            }
            if let Some(p) = &cfg.password
                && !p.is_empty()
            {
                o["password"] = json!(p);
            }
            if cfg.tls.enabled || cfg.tls.reality.is_some() {
                o["tls"] = build_singbox_tls(&cfg.tls, &node.dial_opts, false, false);
            }
            o
        }
        ProtocolConfig::Ssh(cfg) => {
            let user = if cfg.user.trim().is_empty() {
                "root"
            } else {
                cfg.user.trim()
            };
            let mut o = json!({
                "type": "ssh",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "user": user
            });
            if let Some(p) = &cfg.password
                && !p.is_empty()
            {
                o["password"] = json!(p);
            }
            if let Some(pk) = &cfg.private_key
                && !pk.trim().is_empty()
            {
                o["private_key"] = json!(pk);
            }
            if let Some(pp) = &cfg.private_key_passphrase
                && !pp.is_empty()
            {
                o["private_key_passphrase"] = json!(pp);
            }
            if let Some(hk) = &cfg.host_key
                && !hk.trim().is_empty()
            {
                o["host_key"] = json!([hk.trim()]);
            }
            o
        }
        ProtocolConfig::Hysteria(cfg) => {
            if !cfg.protocol.trim().is_empty() && !cfg.protocol.trim().eq_ignore_ascii_case("udp") {
                return Err(AdapterError::Incompatible(coreflow_ir::trf!(
                    "sing-box 不支持节点「{}」的 Hysteria v1 `{}` 传输，请切换至 Mihomo",
                    "sing-box does not support the Hysteria v1 `{1}` transport of node \"{0}\"; switch to Mihomo",
                    node.name,
                    cfg.protocol.trim()
                )));
            }
            let mut o = json!({
                "type": "hysteria",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "auth_str": cfg.auth_str,
                "up_mbps": cfg.up_mbps.unwrap_or(50),
                "down_mbps": cfg.down_mbps.unwrap_or(200),
                "tls": build_singbox_tls(&cfg.tls, &node.dial_opts, true, false)
            });
            if let Some(obfs) = &cfg.obfs
                && !obfs.is_empty()
            {
                o["obfs"] = json!(obfs);
            }
            o
        }
        ProtocolConfig::Ssr(_) | ProtocolConfig::Snell(_) | ProtocolConfig::Mieru(_) => {
            return Err(AdapterError::Incompatible(coreflow_ir::trf!(
                "sing-box 不支持节点「{}」使用的 {} 协议，请切换至 Mihomo 内核",
                "sing-box does not support the {1} protocol of node \"{0}\"; switch to the Mihomo core",
                node.name,
                node.protocol_kind().display_name()
            )));
        }
    };

    if !node.dial_opts.udp
        && matches!(
            &node.protocol,
            ProtocolConfig::Vless(_)
                | ProtocolConfig::Vmess(_)
                | ProtocolConfig::Trojan(_)
                | ProtocolConfig::Shadowsocks(_)
                | ProtocolConfig::Socks5(_)
                | ProtocolConfig::Hysteria2(_)
                | ProtocolConfig::TuicV5(_)
                | ProtocolConfig::Hysteria(_)
        )
    {
        obj["network"] = json!("tcp");
    }

    obj["tcp_keep_alive"] = json!("2m");
    obj["tcp_keep_alive_interval"] = json!("30s");

    if node.dial_opts.tfo {
        obj["tcp_fast_open"] = json!(true);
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
        let mut mux = json!({
            "enabled": true,
            "protocol": node.dial_opts.mux_protocol.clone().unwrap_or_else(|| "h2mux".to_string())
        });
        if let Some(ms) = node.dial_opts.mux_max_streams {
            mux["max_streams"] = json!(ms);
        }
        obj["multiplex"] = mux;
    }

    if let Some(detour_tag) = detour {
        obj["detour"] = json!(detour_tag);
    }
    if let Some(dr) = domain_resolver {
        obj["domain_resolver"] = build_domain_resolver_value(dr, disable_ipv6);
    }
    Ok(SingBoxTarget::Outbound(obj))
}

fn build_singbox_tls(
    tls: &TlsSettings,
    dial_opts: &NodeDialOptions,
    is_quic: bool,
    disable_sni: bool,
) -> Value {
    let normalized_pin = tls
        .cert_sha256_pin
        .as_deref()
        .and_then(normalize_singbox_sha256_pin);
    // Never leave `insecure: true` unverified if a pin was requested by the user but malformed.
    let has_unusable_pin = tls
        .cert_sha256_pin
        .as_deref()
        .is_some_and(|p| !p.trim().is_empty())
        && normalized_pin.is_none();
    let effective_insecure = tls.insecure && !has_unusable_pin;

    let mut obj = json!({
        "enabled": true,
        "insecure": effective_insecure
    });
    if disable_sni {
        obj["disable_sni"] = json!(true);
    } else if let Some(sni) = &tls.server_name
        && !sni.is_empty()
    {
        obj["server_name"] = json!(sni);
    }
    if !tls.alpn.is_empty() {
        obj["alpn"] = json!(tls.alpn);
    }
    if let Some(pin_b64) = normalized_pin {
        obj["certificate_public_key_sha256"] = json!([pin_b64]);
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
        obj["client_certificate"] = json!([cert_pem]);
        obj["client_key"] = json!([key_pem]);
    }
    if dial_opts.ech_enabled {
        let mut ech = json!({ "enabled": true });
        if let Some(cfg) = dial_opts
            .ech_config
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            ech["config"] = json!([cfg]);
        }
        obj["ech"] = ech;
    }
    if !is_quic {
        if let Some(fp) = &tls.fingerprint
            && !fp.is_empty()
        {
            obj["utls"] = json!({ "enabled": true, "fingerprint": fp });
        } else if tls.reality.is_some() {
            // sing-box requires uTLS to be enabled whenever Reality is configured.
            obj["utls"] = json!({ "enabled": true, "fingerprint": "chrome" });
        }
    }
    if let Some(reality) = &tls.reality {
        obj["reality"] = json!({
            "enabled": true,
            "public_key": reality.public_key,
            "short_id": reality.short_id
        });
    }
    obj
}

fn build_singbox_transport(
    transport: &TransportSettings,
    node_name: &str,
) -> Result<Option<Value>> {
    match transport {
        TransportSettings::Tcp => Ok(None),
        TransportSettings::Ws { path, host } => {
            let mut o = json!({ "type": "ws", "path": path });
            if let Some(h) = host {
                o["headers"] = json!({ "Host": h });
            }
            Ok(Some(o))
        }
        TransportSettings::Grpc { service_name } => Ok(Some(
            json!({ "type": "grpc", "service_name": service_name }),
        )),
        TransportSettings::HttpUpgrade { path, host } => {
            let mut o = json!({ "type": "httpupgrade", "path": path });
            if let Some(h) = host {
                o["host"] = json!(h);
            }
            Ok(Some(o))
        }
        TransportSettings::Xhttp { .. } => Err(AdapterError::Incompatible(coreflow_ir::trf!(
            "sing-box 不支持节点「{node_name}」的 XHTTP (SplitHTTP) 传输层，请切换至 Xray-core",
            "sing-box does not support the XHTTP (SplitHTTP) transport of node \"{node_name}\"; switch to Xray-core"
        ))),
    }
}

fn regex_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        if matches!(
            ch,
            '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}
