use std::collections::{HashMap, HashSet};

use coreflow_ir::{
    ChainId, CompatDiagnostic, CoreKind, DiagnosticSeverity, EngineMode, GroupId, NodeId,
    OutboundTarget, ProtocolConfig, ProtocolKind, ProxyChain, ProxyGroup, ProxyGroupKind,
    RoutingMode, RuleProvider, StandaloneNode, TrafficRuleKind, TransportSettings, UnifiedIrBundle,
    node_is_tcp_only_relay, node_requires_udp_dial, normalize_ruleset_format,
};

use crate::compiler::{
    GroupDefaultDisposition, active_default_outbound_sub_id, collect_group_compatible_nodes,
    is_traffic_rule_active_for_default_sub, resolve_group_default_disposition,
    should_redirect_sub_group_rule,
};

/// Returns whether a standalone node can be natively compiled into `target_core` without
/// protocol mismatch, unsupported transport (`Xhttp`), or TLS/plugin stripping.
pub fn is_node_compatible_with_core(node: &StandaloneNode, target_core: CoreKind) -> bool {
    if let ProtocolConfig::Hysteria2(hy2) = &node.protocol
        && let Some(hop) = &hy2.port_hopping
        && hop.end_port < hop.start_port
    {
        return false;
    }

    if let ProtocolConfig::Socks5(s5) = &node.protocol
        && s5.tls.as_ref().is_some_and(|t| t.enabled)
        && target_core == CoreKind::SingBox
    {
        return false;
    }

    if let ProtocolConfig::Shadowsocks(ss) = &node.protocol
        && target_core == CoreKind::Xray
        && ss.plugin.as_deref().is_some_and(|p| !p.trim().is_empty())
    {
        return false;
    }

    if let ProtocolConfig::Hysteria(hy1) = &node.protocol
        && target_core == CoreKind::SingBox
        && !hy1.protocol.trim().is_empty()
        && !hy1.protocol.trim().eq_ignore_ascii_case("udp")
    {
        return false;
    }

    if matches!(target_core, CoreKind::SingBox | CoreKind::Mihomo) && node_uses_xhttp(node) {
        return false;
    }

    !matches!(
        (target_core, &node.protocol),
        (
            CoreKind::Xray,
            ProtocolConfig::Hysteria2(_)
                | ProtocolConfig::Hysteria(_)
                | ProtocolConfig::TuicV5(_)
                | ProtocolConfig::AnyTls(_)
                | ProtocolConfig::Ssh(_)
                | ProtocolConfig::Ssr(_)
                | ProtocolConfig::Snell(_)
                | ProtocolConfig::Mieru(_),
        ) | (
            CoreKind::SingBox,
            ProtocolConfig::Ssr(_) | ProtocolConfig::Snell(_) | ProtocolConfig::Mieru(_),
        )
    )
}

fn node_uses_xhttp(node: &StandaloneNode) -> bool {
    match &node.protocol {
        ProtocolConfig::Vless(cfg) => matches!(cfg.transport, TransportSettings::Xhttp { .. }),
        ProtocolConfig::Vmess(cfg) => matches!(cfg.transport, TransportSettings::Xhttp { .. }),
        ProtocolConfig::Trojan(cfg) => matches!(cfg.transport, TransportSettings::Xhttp { .. }),
        _ => false,
    }
}

fn node_supports_tls_dial_opts(node: &StandaloneNode) -> bool {
    match &node.protocol {
        ProtocolConfig::Vless(c) => c.tls.enabled || c.tls.reality.is_some(),
        ProtocolConfig::Vmess(c) => c.tls.enabled || c.tls.reality.is_some(),
        ProtocolConfig::Trojan(_)
        | ProtocolConfig::Hysteria2(_)
        | ProtocolConfig::Hysteria(_)
        | ProtocolConfig::TuicV5(_)
        | ProtocolConfig::AnyTls(_) => true,
        ProtocolConfig::HttpProxy(c) => c.tls.enabled,
        ProtocolConfig::Socks5(c) => c.tls.as_ref().is_some_and(|t| t.enabled),
        _ => false,
    }
}

/// Checks whether a `RuleProvider` can be loaded natively by `SingBoxCompiler`
/// (`.srs` / `format: binary`, `type: inline`, or local `.srs` file).
pub fn is_singbox_supported_rule_provider(provider: &RuleProvider) -> bool {
    if provider.format.eq_ignore_ascii_case("inline") || !provider.inline_payload.is_empty() {
        return true;
    }
    let hint = provider
        .file_path
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(provider.url.as_str());
    normalize_ruleset_format(&provider.format, hint) == Some("srs")
}

#[derive(Debug, Clone)]
pub(crate) enum DialerValidationIssue {
    Cycle,
    InvalidTargetKind,
    MissingTarget(String),
    XrayWireGuardUnsupported,
    TargetIncompatible(String, Option<CoreKind>),
    TransportMismatch {
        relay_name: String,
        relay_proto: String,
    },
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_node_dialer(
    node: &StandaloneNode,
    target_core: CoreKind,
    node_map: &HashMap<NodeId, &StandaloneNode>,
    group_map: &HashMap<GroupId, &ProxyGroup>,
    chain_map: &HashMap<ChainId, &ProxyChain>,
    resolved_group_nodes: &HashMap<GroupId, Vec<NodeId>>,
    core_compatible_nodes: &HashSet<NodeId>,
    valid_chain_ids: &HashSet<ChainId>,
    group_dispositions: &HashMap<GroupId, GroupDefaultDisposition>,
) -> Option<DialerValidationIssue> {
    let dialer = node.dial_opts.dialer.as_ref()?;

    if target_core == CoreKind::Xray && matches!(node.protocol, ProtocolConfig::WireGuard(_)) {
        return Some(DialerValidationIssue::XrayWireGuardUnsupported);
    }

    // Detect node -> node dialer cycles
    if let &OutboundTarget::Node(mut cur) = dialer {
        if cur == node.id {
            return Some(DialerValidationIssue::Cycle);
        }
        let mut seen = HashSet::new();
        seen.insert(node.id);
        while seen.insert(cur) {
            if let Some(next_node) = node_map.get(&cur)
                && let Some(OutboundTarget::Node(next_id)) = next_node.dial_opts.dialer
            {
                if next_id == node.id {
                    return Some(DialerValidationIssue::Cycle);
                }
                cur = next_id;
            } else {
                break;
            }
        }
    }

    let rec_for_node = |n: &StandaloneNode| -> CoreKind {
        if matches!(
            n.protocol_kind(),
            ProtocolKind::Ssr | ProtocolKind::Snell | ProtocolKind::Mieru
        ) {
            CoreKind::Mihomo
        } else if node_uses_xhttp(n) {
            CoreKind::Xray
        } else {
            CoreKind::SingBox
        }
    };

    match dialer {
        OutboundTarget::Direct | OutboundTarget::Block | OutboundTarget::DefaultOutbound => {
            Some(DialerValidationIssue::InvalidTargetKind)
        }
        OutboundTarget::Node(dn_id) => {
            let Some(dnode) = node_map.get(dn_id) else {
                return Some(DialerValidationIssue::MissingTarget(dn_id.to_string()));
            };
            if !core_compatible_nodes.contains(dn_id) {
                return Some(DialerValidationIssue::TargetIncompatible(
                    dnode.name.clone(),
                    Some(rec_for_node(dnode)),
                ));
            }
            if node_is_tcp_only_relay(dnode) && node_requires_udp_dial(node) {
                return Some(DialerValidationIssue::TransportMismatch {
                    relay_name: dnode.name.clone(),
                    relay_proto: dnode.protocol_kind().display_name().to_string(),
                });
            }
            None
        }
        OutboundTarget::Chain(dc_id) => {
            let Some(dchain) = chain_map.get(dc_id) else {
                return Some(DialerValidationIssue::MissingTarget(dc_id.to_string()));
            };
            if dchain.contains_node(&node.id) {
                return Some(DialerValidationIssue::Cycle);
            }
            if !valid_chain_ids.contains(dc_id) {
                return Some(DialerValidationIssue::TargetIncompatible(
                    dchain.name.clone(),
                    Some(CoreKind::SingBox),
                ));
            }
            None
        }
        OutboundTarget::Group(dg_id) => {
            let Some(dgrp) = group_map.get(dg_id) else {
                return Some(DialerValidationIssue::MissingTarget(dg_id.to_string()));
            };
            if resolved_group_nodes
                .get(dg_id)
                .is_some_and(|m| m.contains(&node.id))
            {
                return Some(DialerValidationIssue::Cycle);
            }
            let disp = group_dispositions
                .get(dg_id)
                .copied()
                .unwrap_or(GroupDefaultDisposition::Direct);
            let proxy_nodes = collect_group_compatible_nodes(
                *dg_id,
                group_map,
                resolved_group_nodes,
                core_compatible_nodes,
            );
            let has_valid_chain = dgrp.chains.iter().any(|cid| valid_chain_ids.contains(cid));
            let unusable = if target_core == CoreKind::Xray {
                // On Xray, a group statically resolves to a single outbound; dialing `Direct` or
                // `Block` would either fail or bypass the intended relay.
                disp != GroupDefaultDisposition::Proxy
                    || (proxy_nodes.is_empty() && !has_valid_chain)
            } else {
                disp == GroupDefaultDisposition::Block
                    || (proxy_nodes.is_empty() && !has_valid_chain && !dgrp.include_direct)
            };
            if unusable {
                return Some(DialerValidationIssue::TargetIncompatible(
                    dgrp.name.clone(),
                    Some(CoreKind::SingBox),
                ));
            }
            None
        }
    }
}

/// Computes `(blocking_nodes, reachable_chains, reachable_groups)` strictly scoped to entities
/// reachable in `bundle.runtime.routing_mode` across enabled subscriptions.
pub(crate) fn collect_reachable_entities(
    bundle: &UnifiedIrBundle,
    target_core: CoreKind,
    resolved_group_nodes: &HashMap<GroupId, Vec<NodeId>>,
    usable_node_ids: &HashSet<NodeId>,
    valid_chain_ids: &HashSet<ChainId>,
) -> (HashSet<NodeId>, HashSet<ChainId>, HashSet<GroupId>) {
    let mut hard_nodes: HashSet<NodeId> = HashSet::new();
    let mut ref_chains: HashSet<ChainId> = HashSet::new();
    let mut ref_groups: HashSet<GroupId> = HashSet::new();

    if bundle.runtime.routing_mode == RoutingMode::Direct {
        return (hard_nodes, ref_chains, ref_groups);
    }

    let node_map: HashMap<NodeId, &StandaloneNode> =
        bundle.nodes.iter().map(|n| (n.id, n)).collect();
    let group_map: HashMap<GroupId, &ProxyGroup> =
        bundle.proxy_groups.iter().map(|g| (g.id, g)).collect();
    let chain_map: HashMap<ChainId, &ProxyChain> =
        bundle.chains.iter().map(|c| (c.id, c)).collect();

    let group_dispositions: HashMap<GroupId, GroupDefaultDisposition> = bundle
        .proxy_groups
        .iter()
        .map(|g| {
            let mut vis = HashSet::new();
            (
                g.id,
                resolve_group_default_disposition(
                    g.id,
                    &group_map,
                    resolved_group_nodes,
                    usable_node_ids,
                    valid_chain_ids,
                    &mut vis,
                ),
            )
        })
        .collect();

    let mut visit_target = |t: &OutboundTarget| match t {
        OutboundTarget::Node(nid) => {
            hard_nodes.insert(*nid);
        }
        OutboundTarget::Group(gid) => {
            ref_groups.insert(*gid);
        }
        OutboundTarget::Chain(cid) => {
            ref_chains.insert(*cid);
        }
        OutboundTarget::DefaultOutbound => match &bundle.runtime.default_outbound {
            OutboundTarget::Node(nid) => {
                hard_nodes.insert(*nid);
            }
            OutboundTarget::Group(gid) => {
                ref_groups.insert(*gid);
            }
            OutboundTarget::Chain(cid) => {
                ref_chains.insert(*cid);
            }
            _ => {}
        },
        _ => {}
    };

    match bundle.runtime.routing_mode {
        RoutingMode::Direct => return (hard_nodes, ref_chains, ref_groups),
        RoutingMode::Global => {
            visit_target(&bundle.runtime.default_outbound);
        }
        RoutingMode::Rule => {
            let any_app_uses_default = bundle
                .app_rules
                .iter()
                .any(|r| r.enabled && r.target == OutboundTarget::DefaultOutbound);
            if !bundle.runtime.app_whitelist_only || any_app_uses_default {
                visit_target(&bundle.runtime.default_outbound);
            }
            for r in bundle.app_rules.iter().filter(|r| r.enabled) {
                visit_target(&r.target);
            }
            if !bundle.runtime.app_whitelist_only {
                let active_default_sub = active_default_outbound_sub_id(bundle);
                for r in bundle
                    .traffic_rules
                    .iter()
                    .filter(|r| is_traffic_rule_active_for_default_sub(r, active_default_sub))
                {
                    if should_redirect_sub_group_rule(
                        &bundle.runtime.default_outbound,
                        r,
                        &group_map,
                        &group_dispositions,
                    ) {
                        visit_target(&bundle.runtime.default_outbound);
                    } else {
                        visit_target(&r.target);
                    }
                }
            }
        }
    }

    // Fixed-point transitive expansion across groups, chains, and `node.dial_opts.dialer`.
    loop {
        let prev_counts = (hard_nodes.len(), ref_chains.len(), ref_groups.len());

        let cur_groups: Vec<GroupId> = ref_groups.iter().copied().collect();
        for gid in cur_groups {
            let Some(grp) = group_map.get(&gid) else {
                continue;
            };
            if let Some(sel) = &grp.selected {
                match sel {
                    OutboundTarget::Node(sel_nid) => {
                        hard_nodes.insert(*sel_nid);
                    }
                    OutboundTarget::Group(sel_gid) => {
                        ref_groups.insert(*sel_gid);
                    }
                    OutboundTarget::Chain(sel_cid) => {
                        ref_chains.insert(*sel_cid);
                    }
                    _ => {}
                }
            }
            for child in &grp.sub_groups {
                ref_groups.insert(*child);
            }

            let members = resolved_group_nodes.get(&gid);
            let has_usable_node =
                members.is_some_and(|m| m.iter().any(|mid| usable_node_ids.contains(mid)));
            let has_valid_chain = grp.chains.iter().any(|cid| valid_chain_ids.contains(cid));
            let has_valid_sub = grp.sub_groups.iter().any(|sg| {
                group_dispositions
                    .get(sg)
                    .is_some_and(|d| *d == GroupDefaultDisposition::Proxy)
                    || group_map
                        .get(sg)
                        .is_some_and(|cg| cg.include_direct || cg.include_reject)
            });

            if let Some(OutboundTarget::Chain(first_cid)) = grp.effective_ordered_entries().first()
                && grp.selected.is_none()
                && !has_usable_node
                && !grp.include_direct
                && !grp.include_reject
            {
                ref_chains.insert(*first_cid);
            }

            if !has_usable_node
                && !has_valid_chain
                && !has_valid_sub
                && !grp.include_direct
                && !grp.include_reject
            {
                if let Some(m) = members {
                    hard_nodes.extend(m.iter().copied());
                }
                ref_chains.extend(grp.chains.iter().copied());
            }
        }

        let cur_chains: Vec<ChainId> = ref_chains.iter().copied().collect();
        for cid in cur_chains {
            if let Some(chain) = chain_map.get(&cid) {
                for hop in chain.effective_hop_targets() {
                    match hop {
                        OutboundTarget::Node(nid) => {
                            hard_nodes.insert(nid);
                        }
                        OutboundTarget::Group(gid) => {
                            ref_groups.insert(gid);
                        }
                        _ => {}
                    }
                }
            }
        }

        let cur_nodes: Vec<NodeId> = hard_nodes.iter().copied().collect();
        for nid in cur_nodes {
            if let Some(node) = node_map.get(&nid)
                && let Some(dialer) = &node.dial_opts.dialer
            {
                match dialer {
                    OutboundTarget::Node(dn) => {
                        hard_nodes.insert(*dn);
                    }
                    OutboundTarget::Group(dg) => {
                        ref_groups.insert(*dg);
                    }
                    OutboundTarget::Chain(dc) => {
                        ref_chains.insert(*dc);
                    }
                    _ => {}
                }
            }
        }

        if (hard_nodes.len(), ref_chains.len(), ref_groups.len()) == prev_counts {
            break;
        }
    }

    // Raw capability check when routing has not been configured yet at all
    // (`default_outbound == Direct` and zero rules/groups/chains).
    let unconfigured_routing = bundle.runtime.default_outbound == OutboundTarget::Direct
        && bundle.app_rules.is_empty()
        && bundle.traffic_rules.is_empty()
        && bundle.proxy_groups.is_empty()
        && bundle.chains.is_empty();
    if !bundle.nodes.is_empty() && unconfigured_routing {
        for n in &bundle.nodes {
            if !usable_node_ids.contains(&n.id) || !is_node_compatible_with_core(n, target_core) {
                hard_nodes.insert(n.id);
            }
        }
    }

    (hard_nodes, ref_chains, ref_groups)
}

/// Collects the set of `NodeId`s whose incompatibility must block compilation (`Error`) rather than
/// gracefully skipping with a `Warning`.
pub fn collect_blocking_referenced_nodes(
    bundle: &UnifiedIrBundle,
    target_core: CoreKind,
    resolved_group_nodes: &HashMap<GroupId, Vec<NodeId>>,
    compatible_node_ids: &HashSet<NodeId>,
) -> HashSet<NodeId> {
    let active = bundle.without_disabled_subscriptions();
    let node_map: HashMap<NodeId, &StandaloneNode> =
        active.nodes.iter().map(|n| (n.id, n)).collect();
    let group_map: HashMap<GroupId, &ProxyGroup> =
        active.proxy_groups.iter().map(|g| (g.id, g)).collect();
    let chain_map: HashMap<ChainId, &ProxyChain> =
        active.chains.iter().map(|c| (c.id, c)).collect();

    let valid_chain_ids: HashSet<ChainId> = active
        .chains
        .iter()
        .filter(|c| {
            c.validate_ref(&node_map).is_ok()
                && c.effective_hop_targets().iter().all(|t| match t {
                    OutboundTarget::Node(nid) => compatible_node_ids.contains(nid),
                    OutboundTarget::Group(gid) => !collect_group_compatible_nodes(
                        *gid,
                        &group_map,
                        resolved_group_nodes,
                        compatible_node_ids,
                    )
                    .is_empty(),
                    _ => false,
                })
        })
        .map(|c| c.id)
        .collect();

    let prelim_dispositions: HashMap<GroupId, GroupDefaultDisposition> = active
        .proxy_groups
        .iter()
        .map(|g| {
            let mut vis = HashSet::new();
            (
                g.id,
                resolve_group_default_disposition(
                    g.id,
                    &group_map,
                    resolved_group_nodes,
                    compatible_node_ids,
                    &valid_chain_ids,
                    &mut vis,
                ),
            )
        })
        .collect();

    let usable_node_ids: HashSet<NodeId> = active
        .nodes
        .iter()
        .filter(|n| {
            compatible_node_ids.contains(&n.id)
                && validate_node_dialer(
                    n,
                    target_core,
                    &node_map,
                    &group_map,
                    &chain_map,
                    resolved_group_nodes,
                    compatible_node_ids,
                    &valid_chain_ids,
                    &prelim_dispositions,
                )
                .is_none()
        })
        .map(|n| n.id)
        .collect();

    collect_reachable_entities(
        &active,
        target_core,
        resolved_group_nodes,
        &usable_node_ids,
        &valid_chain_ids,
    )
    .0
}

/// Evaluates static compatibility of all nodes, chains, proxy groups, and rules against the target proxy core.
pub fn check_compatibility(
    raw_bundle: &UnifiedIrBundle,
    target_core: CoreKind,
) -> Vec<CompatDiagnostic> {
    let active_bundle = raw_bundle.without_disabled_subscriptions();
    let bundle = &active_bundle;

    let mut diagnostics = Vec::new();
    let node_map: HashMap<NodeId, &StandaloneNode> =
        bundle.nodes.iter().map(|n| (n.id, n)).collect();
    let group_map: HashMap<GroupId, &ProxyGroup> =
        bundle.proxy_groups.iter().map(|g| (g.id, g)).collect();
    let chain_map: HashMap<ChainId, &ProxyChain> =
        bundle.chains.iter().map(|c| (c.id, c)).collect();
    let name_index: HashMap<NodeId, &str> = bundle
        .nodes
        .iter()
        .map(|n| (n.id, n.name.as_str()))
        .collect();

    let compatible_node_ids: HashSet<NodeId> = bundle
        .nodes
        .iter()
        .filter(|n| is_node_compatible_with_core(n, target_core))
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

    let valid_chain_ids: HashSet<ChainId> = bundle
        .chains
        .iter()
        .filter(|c| {
            c.validate_ref(&node_map).is_ok()
                && c.effective_hop_targets().iter().all(|t| match t {
                    OutboundTarget::Node(nid) => compatible_node_ids.contains(nid),
                    OutboundTarget::Group(gid) => !collect_group_compatible_nodes(
                        *gid,
                        &group_map,
                        &resolved_group_nodes,
                        &compatible_node_ids,
                    )
                    .is_empty(),
                    _ => false,
                })
        })
        .map(|c| c.id)
        .collect();

    let group_dispositions: HashMap<GroupId, GroupDefaultDisposition> = bundle
        .proxy_groups
        .iter()
        .map(|g| {
            let mut vis = HashSet::new();
            (
                g.id,
                resolve_group_default_disposition(
                    g.id,
                    &group_map,
                    &resolved_group_nodes,
                    &compatible_node_ids,
                    &valid_chain_ids,
                    &mut vis,
                ),
            )
        })
        .collect();

    let usable_node_ids: HashSet<NodeId> = bundle
        .nodes
        .iter()
        .filter(|n| {
            compatible_node_ids.contains(&n.id)
                && validate_node_dialer(
                    n,
                    target_core,
                    &node_map,
                    &group_map,
                    &chain_map,
                    &resolved_group_nodes,
                    &compatible_node_ids,
                    &valid_chain_ids,
                    &group_dispositions,
                )
                .is_none()
        })
        .map(|n| n.id)
        .collect();

    let (blocking_nodes, reachable_chains, _reachable_groups) = collect_reachable_entities(
        bundle,
        target_core,
        &resolved_group_nodes,
        &usable_node_ids,
        &valid_chain_ids,
    );

    let sev_for = |nid: NodeId| -> DiagnosticSeverity {
        if blocking_nodes.contains(&nid) {
            DiagnosticSeverity::Error
        } else {
            DiagnosticSeverity::Warning
        }
    };

    for node in &bundle.nodes {
        let node_sev = sev_for(node.id);
        let skip_suffix = if node_sev == DiagnosticSeverity::Warning {
            coreflow_ir::i18n::tr(
                "（当前未被活跃规则直接引用，编译时将自动跳过）",
                " (not referenced by any active rule; it will be skipped when compiling)",
            )
        } else {
            ""
        };

        match (target_core, &node.protocol) {
            (CoreKind::Xray, ProtocolConfig::Hysteria2(_)) => {
                diagnostics.push(CompatDiagnostic {
                    severity: node_sev,
                    node_id: Some(node.id),
                    chain_id: None,
                    code: "XRAY_NO_HYSTERIA2".to_string(),
                    message: coreflow_ir::trf!(
                        "节点「{}」使用 Hysteria2，Xray-core 不支持该协议，建议一键切换至 sing-box 或 Mihomo。{skip_suffix}",
"Node \"{}\" uses Hysteria2, which Xray-core does not support; switch to sing-box or Mihomo.{skip_suffix}",
                        node.name,
                    ),
                    recommended_core: Some(CoreKind::SingBox),
                });
            }
            (CoreKind::Xray, ProtocolConfig::Hysteria(_)) => {
                diagnostics.push(CompatDiagnostic {
                    severity: node_sev,
                    node_id: Some(node.id),
                    chain_id: None,
                    code: "XRAY_NO_HYSTERIA".to_string(),
                    message: coreflow_ir::trf!(
                        "节点「{}」使用 Hysteria v1，Xray-core 不支持该协议，建议一键切换至 sing-box 或 Mihomo。{skip_suffix}",
"Node \"{}\" uses Hysteria v1, which Xray-core does not support; switch to sing-box or Mihomo.{skip_suffix}",
                        node.name,
                    ),
                    recommended_core: Some(CoreKind::SingBox),
                });
            }
            (CoreKind::Xray, ProtocolConfig::TuicV5(_)) => {
                diagnostics.push(CompatDiagnostic {
                    severity: node_sev,
                    node_id: Some(node.id),
                    chain_id: None,
                    code: "XRAY_NO_TUIC".to_string(),
                    message: coreflow_ir::trf!(
                        "节点「{}」使用 TUIC v5，Xray-core 不支持该协议，建议一键切换至 sing-box。{skip_suffix}",
"Node \"{}\" uses TUIC v5, which Xray-core does not support; switch to sing-box.{skip_suffix}",
                        node.name
                    ),
                    recommended_core: Some(CoreKind::SingBox),
                });
            }
            (CoreKind::Xray, ProtocolConfig::AnyTls(_)) => {
                diagnostics.push(CompatDiagnostic {
                    severity: node_sev,
                    node_id: Some(node.id),
                    chain_id: None,
                    code: "XRAY_NO_ANYTLS".to_string(),
                    message: coreflow_ir::trf!(
                        "节点「{}」使用 AnyTLS，Xray-core 不原生支持该协议，建议一键切换至 sing-box 或 Mihomo。{skip_suffix}",
"Node \"{}\" uses AnyTLS, which Xray-core does not support natively; switch to sing-box or Mihomo.{skip_suffix}",
                        node.name
                    ),
                    recommended_core: Some(CoreKind::SingBox),
                });
            }
            (CoreKind::Xray, ProtocolConfig::Ssh(_)) => {
                diagnostics.push(CompatDiagnostic {
                    severity: node_sev,
                    node_id: Some(node.id),
                    chain_id: None,
                    code: "XRAY_NO_SSH".to_string(),
                    message: coreflow_ir::trf!(
                        "节点「{}」使用 SSH 隧道协议，Xray-core 不支持该协议，建议一键切换至 sing-box。{skip_suffix}",
"Node \"{}\" uses an SSH tunnel, which Xray-core does not support; switch to sing-box.{skip_suffix}",
                        node.name
                    ),
                    recommended_core: Some(CoreKind::SingBox),
                });
            }
            (
                CoreKind::SingBox | CoreKind::Xray,
                ProtocolConfig::Ssr(_) | ProtocolConfig::Snell(_) | ProtocolConfig::Mieru(_),
            ) => {
                diagnostics.push(CompatDiagnostic {
                    severity: node_sev,
                    node_id: Some(node.id),
                    chain_id: None,
                    code: "CORE_REQUIRES_MIHOMO".to_string(),
                    message: coreflow_ir::trf!(
                        "节点「{}」使用 {} 协议，{} 不支持该协议，请一键切换至 Mihomo 内核。{skip_suffix}",
"Node \"{}\" uses the {} protocol, which {} does not support; switch to the Mihomo core.{skip_suffix}",
                        node.name,
                        node.protocol_kind().display_name(),
                        target_core.display_name()
                    ),
                    recommended_core: Some(CoreKind::Mihomo),
                });
            }
            _ => {}
        }

        if matches!(target_core, CoreKind::SingBox | CoreKind::Mihomo) && node_uses_xhttp(node) {
            diagnostics.push(CompatDiagnostic {
                severity: node_sev,
                node_id: Some(node.id),
                chain_id: None,
                code: "XHTTP_PREFER_XRAY".to_string(),
                message: coreflow_ir::trf!(
                    "节点「{}」使用 XHTTP (SplitHTTP) 传输层，{} 不支持 XHTTP 握手协议，请切换至 Xray-core。{skip_suffix}",
"Node \"{}\" uses the XHTTP (SplitHTTP) transport, which {} does not support; switch to Xray-core.{skip_suffix}",
                    node.name,
                    target_core.display_name()
                ),
                recommended_core: Some(CoreKind::Xray),
            });
        }

        if let ProtocolConfig::Hysteria(hy1) = &node.protocol
            && target_core == CoreKind::SingBox
            && !hy1.protocol.trim().is_empty()
            && !hy1.protocol.trim().eq_ignore_ascii_case("udp")
        {
            diagnostics.push(CompatDiagnostic {
                severity: node_sev,
                node_id: Some(node.id),
                chain_id: None,
                code: "SINGBOX_HY1_NON_UDP".to_string(),
                message: coreflow_ir::trf!(
                    "节点「{}」使用 Hysteria v1 `{}` 传输，sing-box 仅支持标准 UDP，建议切换至 Mihomo。{skip_suffix}",
"Node \"{}\" uses the Hysteria v1 `{}` transport; sing-box only supports plain UDP, so switch to Mihomo.{skip_suffix}",
                    node.name,
                    hy1.protocol.trim()
                ),
                recommended_core: Some(CoreKind::Mihomo),
            });
        }

        if let ProtocolConfig::Shadowsocks(ss) = &node.protocol
            && target_core == CoreKind::Xray
            && ss.plugin.as_deref().is_some_and(|p| !p.trim().is_empty())
        {
            diagnostics.push(CompatDiagnostic {
                severity: node_sev,
                node_id: Some(node.id),
                chain_id: None,
                code: "XRAY_NO_SS_PLUGIN".to_string(),
                message: coreflow_ir::trf!(
                    "节点「{}」启用了 Shadowsocks SIP003 插件 ({})，Xray-core 不支持外置插件，建议切换至 sing-box 或 Mihomo。{skip_suffix}",
"Node \"{}\" enables the Shadowsocks SIP003 plugin ({}); Xray-core does not support external plugins, so switch to sing-box or Mihomo.{skip_suffix}",
                    node.name,
                    ss.plugin.as_deref().unwrap_or_default()
                ),
                recommended_core: Some(CoreKind::SingBox),
            });
        }

        if let ProtocolConfig::Hysteria2(hy2) = &node.protocol
            && let Some(hop) = &hy2.port_hopping
            && hop.end_port < hop.start_port
        {
            diagnostics.push(CompatDiagnostic {
                severity: node_sev,
                node_id: Some(node.id),
                chain_id: None,
                code: "INVALID_PORT_HOPPING".to_string(),
                message: coreflow_ir::trf!(
                    "节点「{}」端口跳跃范围无效。{skip_suffix}",
                    "Node \"{}\" has an invalid port-hopping range.{skip_suffix}",
                    node.name
                ),
                recommended_core: None,
            });
        }

        if let ProtocolConfig::Socks5(s5) = &node.protocol
            && s5.tls.as_ref().is_some_and(|t| t.enabled)
            && target_core == CoreKind::SingBox
        {
            diagnostics.push(CompatDiagnostic {
                severity: node_sev,
                node_id: Some(node.id),
                chain_id: None,
                code: "SOCKS5_TLS_UNSUPPORTED".to_string(),
                message: coreflow_ir::trf!(
                    "节点「{}」启用了 SOCKS5 over TLS，sing-box 不支持 SOCKS5 TLS 加密（禁止降级明文传输），请切换至 Mihomo 或 Xray-core。{skip_suffix}",
"Node \"{}\" enables SOCKS5 over TLS; sing-box cannot encrypt SOCKS5 with TLS (refusing to downgrade to plaintext), so switch to Mihomo or Xray-core.{skip_suffix}",
                    node.name,
                ),
                recommended_core: Some(CoreKind::Mihomo),
            });
        }

        if let Some(issue) = validate_node_dialer(
            node,
            target_core,
            &node_map,
            &group_map,
            &chain_map,
            &resolved_group_nodes,
            &compatible_node_ids,
            &valid_chain_ids,
            &group_dispositions,
        ) {
            match issue {
                DialerValidationIssue::Cycle => {
                    diagnostics.push(CompatDiagnostic {
                        severity: node_sev,
                        node_id: Some(node.id),
                        chain_id: None,
                        code: "DIALER_PROXY_CYCLE".to_string(),
                        message: coreflow_ir::trf!(
                            "节点「{}」的前置拨号代理 (dialer-proxy) 存在自引用或环路。{skip_suffix}",
                            "Node \"{}\" has a self-referencing or cyclic dialer-proxy.{skip_suffix}",
                            node.name
                        ),
                        recommended_core: None,
                    });
                }
                DialerValidationIssue::InvalidTargetKind => {
                    diagnostics.push(CompatDiagnostic {
                        severity: node_sev,
                        node_id: Some(node.id),
                        chain_id: None,
                        code: "DIALER_TARGET_INVALID".to_string(),
                        message: coreflow_ir::trf!(
                            "节点「{}」的前置拨号代理目标类型无效（仅支持有效节点、策略组或链路，禁止剥离降级为直连）。{skip_suffix}",
                            "Node \"{}\" has an invalid dialer-proxy target kind (only valid nodes, groups, or chains are allowed; refusing to strip to Direct).{skip_suffix}",
                            node.name
                        ),
                        recommended_core: None,
                    });
                }
                DialerValidationIssue::MissingTarget(missing_id) => {
                    diagnostics.push(CompatDiagnostic {
                        severity: node_sev,
                        node_id: Some(node.id),
                        chain_id: None,
                        code: "DIALER_TARGET_MISSING".to_string(),
                        message: coreflow_ir::trf!(
                            "节点「{}」引用的前置拨号代理 ({missing_id}) 不存在或所属订阅已禁用（禁止静默剥离直连）。{skip_suffix}",
                            "Node \"{}\" references a missing or disabled dialer-proxy ({missing_id}); refusing to strip it and dial directly.{skip_suffix}",
                            node.name
                        ),
                        recommended_core: None,
                    });
                }
                DialerValidationIssue::XrayWireGuardUnsupported => {
                    diagnostics.push(CompatDiagnostic {
                        severity: node_sev,
                        node_id: Some(node.id),
                        chain_id: None,
                        code: "XRAY_WIREGUARD_DIALER_UNSUPPORTED".to_string(),
                        message: coreflow_ir::trf!(
                            "节点「{}」为 WireGuard 且配置了前置拨号代理 (dialer-proxy)，Xray-core 的 WireGuard 出站不支持 sockopt.dialerProxy，请切换至 sing-box 或 Mihomo。{skip_suffix}",
                            "Node \"{}\" is a WireGuard outbound with dialer-proxy, which Xray-core does not support; switch to sing-box or Mihomo.{skip_suffix}",
                            node.name
                        ),
                        recommended_core: Some(CoreKind::SingBox),
                    });
                }
                DialerValidationIssue::TargetIncompatible(target_name, rec) => {
                    diagnostics.push(CompatDiagnostic {
                        severity: node_sev,
                        node_id: Some(node.id),
                        chain_id: None,
                        code: "DIALER_TARGET_INCOMPATIBLE".to_string(),
                        message: coreflow_ir::trf!(
                            "节点「{}」的前置拨号代理「{target_name}」在 {} 下不可用或不兼容（禁止静默剥离直连）。{skip_suffix}",
                            "Node \"{}\" uses dialer-proxy \"{target_name}\", which is unavailable or incompatible with {} (refusing to strip to Direct).{skip_suffix}",
                            node.name,
                            target_core.display_name()
                        ),
                        recommended_core: rec,
                    });
                }
                DialerValidationIssue::TransportMismatch {
                    relay_name,
                    relay_proto,
                } => {
                    diagnostics.push(CompatDiagnostic {
                        severity: node_sev,
                        node_id: Some(node.id),
                        chain_id: None,
                        code: "DIALER_TRANSPORT_MISMATCH".to_string(),
                        message: coreflow_ir::trf!(
                            "节点「{}」({}) 需要 UDP/QUIC 承载，但其前置拨号代理「{relay_name}」({relay_proto}) 仅支持 TCP。{skip_suffix}",
                            "Node \"{}\" ({}) requires UDP/QUIC, but its dialer-proxy \"{relay_name}\" ({relay_proto}) only forwards TCP.{skip_suffix}",
                            node.name,
                            node.protocol_kind().display_name()
                        ),
                        recommended_core: None,
                    });
                }
            }
        }

        let uot_unsupported = node.dial_opts.udp_over_tcp
            && (target_core == CoreKind::Xray
                || (target_core == CoreKind::SingBox
                    && !matches!(
                        node.protocol_kind(),
                        ProtocolKind::Shadowsocks | ProtocolKind::Socks5
                    )));
        let tls_opts_without_tls = (node.dial_opts.ech_enabled
            || node.dial_opts.mtls_cert_pem.is_some()
            || node.dial_opts.mtls_key_pem.is_some())
            && !node_supports_tls_dial_opts(node);
        if uot_unsupported || tls_opts_without_tls {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Warning,
                node_id: Some(node.id),
                chain_id: None,
                code: "DIAL_OPTS_PARTIAL".to_string(),
                message: coreflow_ir::trf!(
                    "节点「{}」配置了当前协议或 {} 不完全支持的拨号参数（UoT / 非 TLS 协议上的 ECH·mTLS），不受支持项将被忽略。",
"Node \"{}\" sets dial options that this protocol or {} does not fully support (UoT, or ECH/mTLS on a non-TLS protocol); unsupported options are ignored.",
                    node.name,
                    target_core.display_name()
                ),
                recommended_core: None,
            });
        }
    }

    // Validate chains (including adjacent-hop TCP-relay -> UDP/QUIC check via `validate_ref` and `[Group/Node, ...]`)
    for chain in &bundle.chains {
        let is_reachable_chain = reachable_chains.contains(&chain.id);
        let dag_sev = if bundle.runtime.routing_mode == RoutingMode::Direct {
            DiagnosticSeverity::Warning
        } else if is_reachable_chain
            || (bundle.runtime.routing_mode == RoutingMode::Rule && chain.source_sub_id.is_none())
        {
            DiagnosticSeverity::Error
        } else {
            DiagnosticSeverity::Warning
        };
        if let Err(err) = chain.validate_ref(&node_map) {
            diagnostics.push(CompatDiagnostic {
                severity: dag_sev,
                node_id: None,
                chain_id: Some(chain.id),
                code: "INVALID_CHAIN_DAG".to_string(),
                message: coreflow_ir::trf!(
                    "链式代理「{}」校验失败：{}",
                    "Proxy chain \"{}\" failed validation: {}",
                    chain.name,
                    err
                ),
                recommended_core: None,
            });
            continue;
        }
        let hop_sev = if is_reachable_chain {
            DiagnosticSeverity::Error
        } else {
            DiagnosticSeverity::Warning
        };
        for hop_target in chain.effective_hop_targets() {
            match hop_target {
                OutboundTarget::Node(hop_id) => {
                    if let Some(hop) = node_map.get(&hop_id)
                        && !is_node_compatible_with_core(hop, target_core)
                    {
                        let rec = if matches!(
                            hop.protocol_kind(),
                            ProtocolKind::Ssr | ProtocolKind::Snell | ProtocolKind::Mieru
                        ) {
                            CoreKind::Mihomo
                        } else if node_uses_xhttp(hop) {
                            CoreKind::Xray
                        } else {
                            CoreKind::SingBox
                        };
                        diagnostics.push(CompatDiagnostic {
                            severity: hop_sev,
                            node_id: Some(hop.id),
                            chain_id: Some(chain.id),
                            code: "CHAIN_HOP_INCOMPATIBLE".to_string(),
                            message: coreflow_ir::trf!(
                                "链式代理「{}」包含与 {} 不兼容的节点「{}」({})。",
                                "Proxy chain \"{}\" contains node \"{2}\" ({3}), which is incompatible with {1}.",
                                chain.name,
                                target_core.display_name(),
                                hop.name,
                                hop.protocol_kind().display_name(),
                            ),
                            recommended_core: Some(rec),
                        });
                    }
                }
                OutboundTarget::Group(gid) => {
                    let grp_nodes = collect_group_compatible_nodes(
                        gid,
                        &group_map,
                        &resolved_group_nodes,
                        &compatible_node_ids,
                    );
                    if grp_nodes.is_empty() {
                        let gname = group_map
                            .get(&gid)
                            .map(|g| g.name.as_str())
                            .unwrap_or("unknown");
                        diagnostics.push(CompatDiagnostic {
                            severity: hop_sev,
                            node_id: None,
                            chain_id: Some(chain.id),
                            code: "CHAIN_HOP_INCOMPATIBLE".to_string(),
                            message: coreflow_ir::trf!(
                                "链式代理「{}」引用的策略组「{gname}」在 {} 下没有可用兼容节点。",
                                "Proxy chain \"{}\" references group \"{gname}\", which has no compatible nodes for {}.",
                                chain.name,
                                target_core.display_name(),
                            ),
                            recommended_core: Some(CoreKind::SingBox),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    // Validate nested proxy group DAG & member availability.
    if let Err(err) = ProxyGroup::validate_dag(&bundle.proxy_groups) {
        let cycle_sev = if bundle.runtime.routing_mode == RoutingMode::Direct {
            DiagnosticSeverity::Warning
        } else {
            DiagnosticSeverity::Error
        };
        diagnostics.push(CompatDiagnostic {
            severity: cycle_sev,
            node_id: None,
            chain_id: None,
            code: "PROXY_GROUP_CYCLE".to_string(),
            message: err.to_string(),
            recommended_core: None,
        });
    }

    let group_id_set: HashSet<_> = bundle.proxy_groups.iter().map(|g| g.id).collect();
    for group in &bundle.proxy_groups {
        if group.kind == ProxyGroupKind::Smart && target_core != CoreKind::Mihomo {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Info,
                node_id: None,
                chain_id: None,
                code: "SMART_GROUP_FALLBACK_URLTEST".to_string(),
                message: coreflow_ir::trf!(
                    "策略组「{}」为 Smart 智能优选组，在 {} 下将自动映射为自动测速 (URL-Test)；如需 LightGBM 权重模型可切换至 Mihomo。",
"Group \"{}\" is a Smart group; under {} it runs as URL-Test. Switch to Mihomo for the LightGBM model.",
                    group.name,
                    target_core.display_name()
                ),
                recommended_core: Some(CoreKind::Mihomo),
            });
        } else if group.kind == ProxyGroupKind::Smart && target_core == CoreKind::Mihomo {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Info,
                node_id: None,
                chain_id: None,
                code: "MIHOMO_SMART_FORK_NOTICE".to_string(),
                message: {
                    let name = group.name.as_str();
                    coreflow_ir::trf!(
                        "策略组「{name}」是 Smart (LightGBM) 组：官方 Mihomo 内核不支持该类型，将按自动测速 (URL-Test) 运行；检测到支持 Smart 的 Mihomo 分支内核时才保留 Smart 模型。",
                        "Group \"{name}\" is a Smart (LightGBM) group: official Mihomo builds do not support it, so it runs as URL-Test; the Smart model is kept only with a Smart-capable Mihomo fork."
                    )
                },
                recommended_core: None,
            });
        } else if target_core == CoreKind::SingBox
            && matches!(
                group.kind,
                ProxyGroupKind::Fallback | ProxyGroupKind::LoadBalance
            )
        {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Info,
                node_id: None,
                chain_id: None,
                code: "SINGBOX_GROUP_FALLBACK_URLTEST".to_string(),
                message: coreflow_ir::trf!(
                    "策略组「{}」({}) 在 sing-box 下将映射为自动测速 (urltest)；如需严格故障转移或一致性哈希负载均衡可切换至 Mihomo。",
"Group \"{}\" ({}) runs as urltest under sing-box; switch to Mihomo for strict fallback or consistent-hashing load balancing.",
                    group.name,
                    group.kind.display_name()
                ),
                recommended_core: Some(CoreKind::Mihomo),
            });
        }

        if target_core == CoreKind::Xray
            && matches!(
                group.kind,
                ProxyGroupKind::UrlTest
                    | ProxyGroupKind::Fallback
                    | ProxyGroupKind::LoadBalance
                    | ProxyGroupKind::Smart
            )
        {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Info,
                node_id: None,
                chain_id: None,
                code: "XRAY_GROUP_STATIC_ONLY".to_string(),
                message: coreflow_ir::trf!(
                    "策略组「{}」在 Xray-core 下仅会静态展开为首个可用节点，不执行内核级自动测速或故障转移。",
"Group \"{}\" is statically expanded to its first usable node under Xray-core, without core-level latency tests or fallback.",
                    group.name
                ),
                recommended_core: Some(CoreKind::SingBox),
            });
        }

        let valid_nodes = resolved_group_nodes
            .get(&group.id)
            .map(|v| v.iter().filter(|id| usable_node_ids.contains(id)).count())
            .unwrap_or(0);
        let valid_subs = group
            .sub_groups
            .iter()
            .filter(|gid| group_id_set.contains(gid))
            .count();
        let valid_chains = group
            .chains
            .iter()
            .filter(|cid| valid_chain_ids.contains(cid))
            .count();
        if valid_nodes == 0
            && valid_subs == 0
            && valid_chains == 0
            && !group.include_direct
            && !group.include_reject
        {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Warning,
                node_id: None,
                chain_id: None,
                code: "EMPTY_PROXY_GROUP".to_string(),
                message: coreflow_ir::trf!(
                    "策略组「{}」当前包含 0 个有效成员，运行期将自动回退至直连 (Direct)。",
                    "Group \"{}\" has no usable members and falls back to Direct at runtime.",
                    group.name
                ),
                recommended_core: None,
            });
        }
    }

    let active_default_sub = active_default_outbound_sub_id(bundle);

    if bundle.runtime.routing_mode != RoutingMode::Direct {
        let chain_id_set: HashSet<ChainId> = bundle.chains.iter().map(|c| c.id).collect();
        let mut missing_groups = HashSet::new();
        let mut missing_nodes = HashSet::new();
        let mut missing_chains = HashSet::new();

        let default_is_blocking = bundle.runtime.routing_mode == RoutingMode::Global
            || (bundle.runtime.routing_mode == RoutingMode::Rule
                && !bundle.runtime.app_whitelist_only);

        let mut active_targets: Vec<(&OutboundTarget, bool)> =
            vec![(&bundle.runtime.default_outbound, default_is_blocking)];
        if bundle.runtime.routing_mode == RoutingMode::Rule {
            active_targets.extend(
                bundle
                    .app_rules
                    .iter()
                    .filter(|r| r.enabled)
                    .map(|r| (&r.target, false)),
            );
            if !bundle.runtime.app_whitelist_only {
                active_targets.extend(
                    bundle
                        .traffic_rules
                        .iter()
                        .filter(|r| is_traffic_rule_active_for_default_sub(r, active_default_sub))
                        .map(|r| (&r.target, false)),
                );
            }
        }

        for (target, is_blocking_default) in active_targets {
            let sev = if is_blocking_default {
                DiagnosticSeverity::Error
            } else {
                DiagnosticSeverity::Warning
            };
            match target {
                OutboundTarget::Group(gid)
                    if !group_id_set.contains(gid) && missing_groups.insert(*gid) =>
                {
                    let message = if is_blocking_default {
                        coreflow_ir::trf!(
                            "当前默认出口引用的策略组 ({gid}) 不存在或所属订阅已禁用，已阻止降级为直连；请重新选择有效出口或启用对应订阅。",
                            "The default outbound references a missing or disabled group ({gid}); refusing to fall back to Direct. Pick an active outbound or re-enable that subscription."
                        )
                    } else {
                        coreflow_ir::trf!(
                            "引用的策略组 ({gid}) 不存在或已禁用，将自动回退至直连。",
                            "The referenced group ({gid}) does not exist or is disabled; falling back to Direct."
                        )
                    };
                    diagnostics.push(CompatDiagnostic {
                        severity: sev,
                        node_id: None,
                        chain_id: None,
                        code: "MISSING_PROXY_GROUP".to_string(),
                        message,
                        recommended_core: None,
                    });
                }
                OutboundTarget::Node(nid)
                    if !node_map.contains_key(nid) && missing_nodes.insert(*nid) =>
                {
                    let message = if is_blocking_default {
                        coreflow_ir::trf!(
                            "当前默认出口引用的节点 ({nid}) 不存在或所属订阅已禁用，已阻止降级为直连；请重新选择有效节点或启用对应订阅。",
                            "The default outbound references a missing or disabled node ({nid}); refusing to fall back to Direct. Pick an active node or re-enable that subscription."
                        )
                    } else {
                        coreflow_ir::trf!(
                            "引用的节点 ({nid}) 不存在或已禁用，将自动回退至直连。",
                            "The referenced node ({nid}) does not exist or is disabled; falling back to Direct."
                        )
                    };
                    diagnostics.push(CompatDiagnostic {
                        severity: sev,
                        node_id: Some(*nid),
                        chain_id: None,
                        code: "MISSING_TARGET_NODE".to_string(),
                        message,
                        recommended_core: None,
                    });
                }
                OutboundTarget::Chain(cid)
                    if !chain_id_set.contains(cid) && missing_chains.insert(*cid) =>
                {
                    let message = if is_blocking_default {
                        coreflow_ir::trf!(
                            "当前默认出口引用的链式代理 ({cid}) 不存在或所属订阅已禁用，已阻止降级为直连；请重新选择有效出口或启用对应订阅。",
                            "The default outbound references a missing or disabled proxy chain ({cid}); refusing to fall back to Direct. Pick an active outbound or re-enable that subscription."
                        )
                    } else {
                        coreflow_ir::trf!(
                            "引用的链式代理 ({cid}) 不存在或已禁用，将自动回退至直连。",
                            "The referenced proxy chain ({cid}) does not exist or is disabled; falling back to Direct."
                        )
                    };
                    diagnostics.push(CompatDiagnostic {
                        severity: sev,
                        node_id: None,
                        chain_id: Some(*cid),
                        code: "MISSING_PROXY_CHAIN".to_string(),
                        message,
                        recommended_core: None,
                    });
                }
                _ => {}
            }
        }
    }

    // RuleProviders compatibility per target core
    match target_core {
        CoreKind::SingBox => {
            let unsupported_count = bundle
                .rule_providers
                .iter()
                .filter(|p| p.enabled && !is_singbox_supported_rule_provider(p))
                .count();
            if unsupported_count > 0 {
                diagnostics.push(CompatDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    node_id: None,
                    chain_id: None,
                    code: "RULESET_FORMAT_UNSUPPORTED".to_string(),
                    message: coreflow_ir::trf!(
                        "检测到 {unsupported_count} 个非 .srs / inline 格式的规则集（YAML/MRS/TXT），sing-box 无法直接加载远程非二进制规则集，相关 RULE-SET 规则将被安全跳过；建议切换至 Mihomo 或使用 .srs 规则集。",
"{unsupported_count} rule set(s) are not .srs or inline (YAML/MRS/TXT); sing-box cannot load remote non-binary rule sets, so those RULE-SET rules are skipped. Switch to Mihomo or use .srs rule sets.",
                    ),
                    recommended_core: Some(CoreKind::Mihomo),
                });
            }
        }
        CoreKind::Xray => {
            let enabled_providers = bundle.rule_providers.iter().filter(|p| p.enabled).count();
            if enabled_providers > 0 {
                diagnostics.push(CompatDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    node_id: None,
                    chain_id: None,
                    code: "RULESET_FORMAT_UNSUPPORTED".to_string(),
                    message: coreflow_ir::trf!(
                        "检测到 {enabled_providers} 个外部规则集 (rule-providers)，Xray-core 不支持加载外部规则集（含 .srs/.yaml/.mrs），自定义 RULE-SET 规则将被跳过；建议切换至 Mihomo 或 sing-box。",
"{enabled_providers} external rule provider(s) found; Xray-core cannot load external rule sets (.srs/.yaml/.mrs), so custom RULE-SET rules are skipped. Switch to Mihomo or sing-box.",
                    ),
                    recommended_core: Some(CoreKind::Mihomo),
                });
            }
        }
        CoreKind::Mihomo => {}
    }

    // Unsupported TrafficRule kinds on SingBox & Xray
    if target_core == CoreKind::SingBox {
        let unsupported_sb_rules = bundle
            .traffic_rules
            .iter()
            .filter(|r| {
                is_traffic_rule_active_for_default_sub(r, active_default_sub)
                    && matches!(r.kind, TrafficRuleKind::IpAsn | TrafficRuleKind::IpSuffix)
            })
            .count();
        if unsupported_sb_rules > 0 {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Warning,
                node_id: None,
                chain_id: None,
                code: "SINGBOX_UNSUPPORTED_RULE".to_string(),
                message: coreflow_ir::trf!(
                    "检测到 {unsupported_sb_rules} 条 IP-ASN / IP-SUFFIX 规则，sing-box 编译器将跳过该类规则；建议切换至 Mihomo。",
"{unsupported_sb_rules} IP-ASN / IP-SUFFIX rule(s) found; the sing-box compiler skips them. Switch to Mihomo.",
                ),
                recommended_core: Some(CoreKind::Mihomo),
            });
        }
    } else if target_core == CoreKind::Xray {
        let unsupported_rules = bundle
            .traffic_rules
            .iter()
            .filter(|r| {
                is_traffic_rule_active_for_default_sub(r, active_default_sub)
                    && matches!(
                        r.kind,
                        TrafficRuleKind::IpAsn
                            | TrafficRuleKind::IpSuffix
                            | TrafficRuleKind::ProcessName
                            | TrafficRuleKind::ProcessPath
                            | TrafficRuleKind::LogicalAnd
                            | TrafficRuleKind::LogicalOr
                            | TrafficRuleKind::LogicalNot
                    )
            })
            .count();
        if unsupported_rules > 0 {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Warning,
                node_id: None,
                chain_id: None,
                code: "XRAY_UNSUPPORTED_RULE".to_string(),
                message: coreflow_ir::trf!(
                    "检测到 {unsupported_rules} 条 IP-ASN、IP-SUFFIX、进程或逻辑复合规则，Xray-core 不支持该类流量规则并将跳过。",
"{unsupported_rules} IP-ASN, IP-SUFFIX, process or logical rule(s) found; Xray-core does not support them and skips them.",
                ),
                recommended_core: Some(CoreKind::Mihomo),
            });
        }
    }

    // Local port collision validation
    let mixed = bundle.runtime.mixed_port;
    let ctrl = bundle.runtime.control_api_port;
    let mut used_ports: HashMap<u16, &'static str> = HashMap::new();
    used_ports.insert(
        mixed,
        coreflow_ir::i18n::tr("混合代理端口 (mixed_port)", "mixed proxy port (mixed_port)"),
    );
    if let Some(conflict) = used_ports.insert(
        ctrl,
        coreflow_ir::i18n::tr(
            "控制 API 端口 (control_api_port)",
            "control API port (control_api_port)",
        ),
    ) {
        diagnostics.push(CompatDiagnostic {
            severity: DiagnosticSeverity::Error,
            node_id: None,
            chain_id: None,
            code: "PORT_COLLISION".to_string(),
            message: coreflow_ir::trf!(
                "端口 {ctrl} 冲突：{conflict} 与 控制 API 端口 (control_api_port) 相同。",
                "Port {ctrl} conflict: {conflict} equals the control API port (control_api_port)."
            ),
            recommended_core: None,
        });
    }
    if target_core == CoreKind::Xray {
        let http_port = mixed.saturating_add(1);
        if let Some(conflict) = used_ports.insert(
            http_port,
            coreflow_ir::i18n::tr(
                "Xray HTTP 入站端口 (mixed_port + 1)",
                "Xray HTTP inbound port (mixed_port + 1)",
            ),
        ) {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Error,
                node_id: None,
                chain_id: None,
                code: "PORT_COLLISION".to_string(),
                message: coreflow_ir::trf!(
                    "端口 {http_port} 冲突：{conflict} 与 Xray HTTP 端口冲突。",
                    "Port {http_port} conflict: {conflict} collides with the Xray HTTP port."
                ),
                recommended_core: None,
            });
        }
        if let Some(conflict) = used_ports.insert(
            23953,
            coreflow_ir::i18n::tr("Xray DNS 劫持端口 (23953)", "Xray DNS hijack port (23953)"),
        ) {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Error,
                node_id: None,
                chain_id: None,
                code: "PORT_COLLISION".to_string(),
                message: coreflow_ir::trf!(
                    "端口 23953 冲突：{conflict} 与 Xray DNS 端口 (23953) 冲突。",
                    "Port 23953 conflict: {conflict} collides with the Xray DNS port (23953)."
                ),
                recommended_core: None,
            });
        }
    }

    let enabled_rules = bundle.app_rules.iter().filter(|r| r.enabled).count();
    if target_core == CoreKind::Xray && enabled_rules > 0 {
        diagnostics.push(CompatDiagnostic {
            severity: DiagnosticSeverity::Info,
            node_id: None,
            chain_id: None,
            code: "XRAY_DYNAMIC_INBOUND_ACTIVE".to_string(),
            message: coreflow_ir::trf!(
                "Xray-core 已自动启用动态本地 SOCKS5 入站映射机制，为 {} 条应用分流规则提供多应用独立出口能力。",
"Xray-core uses dynamic local SOCKS5 inbound mapping to give {} app rule(s) independent outbounds.",
                enabled_rules
            ),
            recommended_core: None,
        });
    }

    if bundle.runtime.engine_mode == EngineMode::SystemProxy && enabled_rules > 0 {
        diagnostics.push(CompatDiagnostic {
            severity: DiagnosticSeverity::Warning,
            node_id: None,
            chain_id: None,
            code: "SYSTEM_PROXY_NO_PER_APP".to_string(),
            message: coreflow_ir::i18n::tr("当前处于「轻量系统代理」模式，无法按进程/BundleId 精确隔离流量；请切换至「方案 A · TUN 虚拟网卡分流」以使应用规则完全生效。", "System Proxy mode cannot isolate traffic per process / bundle ID; switch to TUN mode for app rules to take full effect.").to_string(),
            recommended_core: None,
        });
    }

    diagnostics
}

pub fn has_blocking_errors(diags: &[CompatDiagnostic]) -> bool {
    diags
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Error)
}
