use std::collections::{HashMap, HashSet};

use coreflow_ir::{
    CompatDiagnostic, CoreKind, DiagnosticSeverity, EngineMode, GroupId, NodeId, OutboundTarget,
    ProtocolConfig, ProtocolKind, ProxyGroup, ProxyGroupKind, RuleProvider, StandaloneNode,
    TrafficRuleKind, TransportSettings, UnifiedIrBundle, normalize_ruleset_format,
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

/// Collects the set of `NodeId`s whose incompatibility must block compilation (`Error`) rather than
/// gracefully skipping with a `Warning`:
/// - Direct `OutboundTarget::Node` in `default_outbound`, enabled `AppRule`s, or enabled `TrafficRule`s
/// - Any hop inside a `ProxyChain`
/// - Explicit `ProxyGroup.selected == Some(Node(id))` on a referenced group
/// - Every member of a referenced `ProxyGroup` that has 0 compatible alternative members
pub fn collect_blocking_referenced_nodes(
    bundle: &UnifiedIrBundle,
    target_core: CoreKind,
    resolved_group_nodes: &HashMap<GroupId, Vec<NodeId>>,
    compatible_node_ids: &HashSet<NodeId>,
) -> HashSet<NodeId> {
    let mut hard_nodes = HashSet::new();
    let mut ref_groups = HashSet::new();

    let mut visit_target = |t: &OutboundTarget| match t {
        OutboundTarget::Node(nid) => {
            hard_nodes.insert(*nid);
        }
        OutboundTarget::Group(gid) => {
            ref_groups.insert(*gid);
        }
        _ => {}
    };

    visit_target(&bundle.runtime.default_outbound);
    for r in bundle.app_rules.iter().filter(|r| r.enabled) {
        visit_target(&r.target);
    }
    for r in bundle.traffic_rules.iter().filter(|r| r.enabled) {
        visit_target(&r.target);
    }
    for chain in &bundle.chains {
        hard_nodes.extend(chain.hops.iter().copied());
    }

    // Transitively expand referenced sub_groups
    let group_map: HashMap<GroupId, &ProxyGroup> =
        bundle.proxy_groups.iter().map(|g| (g.id, g)).collect();
    let mut queue: Vec<GroupId> = ref_groups.iter().copied().collect();
    while let Some(gid) = queue.pop() {
        if let Some(grp) = group_map.get(&gid) {
            if let Some(OutboundTarget::Node(sel_nid)) = &grp.selected {
                hard_nodes.insert(*sel_nid);
            } else if let Some(OutboundTarget::Group(sel_gid)) = &grp.selected
                && ref_groups.insert(*sel_gid)
            {
                queue.push(*sel_gid);
            }
            for child in &grp.sub_groups {
                if ref_groups.insert(*child) {
                    queue.push(*child);
                }
            }
        }
    }

    // If a referenced group has >=1 resolved member(s) and NONE of them are compatible,
    // mark those members blocking so the user gets an explicit Error instead of silent Direct fallback.
    for gid in &ref_groups {
        if let Some(grp) = group_map.get(gid)
            && let Some(members) = resolved_group_nodes.get(gid)
            && !members.is_empty()
            && !grp.include_direct
            && !grp.include_reject
            && !members.iter().any(|mid| compatible_node_ids.contains(mid))
        {
            hard_nodes.extend(members.iter().copied());
        }
    }

    // If the entire non-empty node pool has 0 compatible nodes for `target_core`, or no explicit
    // routing target (`default_outbound`, rules, chains) has been configured yet (raw capability check),
    // treat incompatible nodes as blocking.
    let unconfigured_routing = hard_nodes.is_empty()
        && ref_groups.is_empty()
        && bundle.runtime.routing_mode != coreflow_ir::RoutingMode::Direct;
    if !bundle.nodes.is_empty() && (compatible_node_ids.is_empty() || unconfigured_routing) {
        for n in &bundle.nodes {
            if !is_node_compatible_with_core(n, target_core) {
                hard_nodes.insert(n.id);
            }
        }
    }

    hard_nodes
}

/// Evaluates static compatibility of all nodes, chains, proxy groups, and rules against the target proxy core.
pub fn check_compatibility(
    bundle: &UnifiedIrBundle,
    target_core: CoreKind,
) -> Vec<CompatDiagnostic> {
    let mut diagnostics = Vec::new();
    let node_map: HashMap<NodeId, &StandaloneNode> =
        bundle.nodes.iter().map(|n| (n.id, n)).collect();
    let name_index: HashMap<NodeId, &str> =
        bundle.nodes.iter().map(|n| (n.id, n.name.as_str())).collect();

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

    let blocking_nodes = collect_blocking_referenced_nodes(
        bundle,
        target_core,
        &resolved_group_nodes,
        &compatible_node_ids,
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
            "（当前未被活跃规则直接引用，编译时将自动跳过）"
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
                    message: format!(
                        "节点「{}」使用 Hysteria2，Xray-core 不支持该协议，建议一键切换至 sing-box 或 Mihomo。{skip_suffix}",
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
                    message: format!(
                        "节点「{}」使用 Hysteria v1，Xray-core 不支持该协议，建议一键切换至 sing-box 或 Mihomo。{skip_suffix}",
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
                    message: format!(
                        "节点「{}」使用 TUIC v5，Xray-core 不支持该协议，建议一键切换至 sing-box。{skip_suffix}",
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
                    message: format!(
                        "节点「{}」使用 AnyTLS，Xray-core 不原生支持该协议，建议一键切换至 sing-box 或 Mihomo。{skip_suffix}",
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
                    message: format!(
                        "节点「{}」使用 SSH 隧道协议，Xray-core 不支持该协议，建议一键切换至 sing-box。{skip_suffix}",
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
                    message: format!(
                        "节点「{}」使用 {} 协议，{} 不支持该协议，请一键切换至 Mihomo 内核。{skip_suffix}",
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
                message: format!(
                    "节点「{}」使用 XHTTP (SplitHTTP) 传输层，{} 不支持 XHTTP 握手协议，请切换至 Xray-core。{skip_suffix}",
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
                message: format!(
                    "节点「{}」使用 Hysteria v1 `{}` 传输，sing-box 仅支持标准 UDP，建议切换至 Mihomo。{skip_suffix}",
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
                message: format!(
                    "节点「{}」启用了 Shadowsocks SIP003 插件 ({})，Xray-core 不支持外置插件，建议切换至 sing-box 或 Mihomo。{skip_suffix}",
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
                message: format!("节点「{}」端口跳跃范围无效。{skip_suffix}", node.name),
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
                message: format!(
                    "节点「{}」启用了 SOCKS5 over TLS，sing-box 不支持 SOCKS5 TLS 加密（禁止降级明文传输），请切换至 Mihomo 或 Xray-core。{skip_suffix}",
                    node.name,
                ),
                recommended_core: Some(CoreKind::Mihomo),
            });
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
                message: format!(
                    "节点「{}」配置了当前协议或 {} 不完全支持的拨号参数（UoT / 非 TLS 协议上的 ECH·mTLS），不受支持项将被忽略。",
                    node.name,
                    target_core.display_name()
                ),
                recommended_core: None,
            });
        }
    }

    // Validate chains (including adjacent-hop TCP-relay -> UDP/QUIC check via `validate_ref`) without cloning nodes.
    for chain in &bundle.chains {
        if let Err(err) = chain.validate_ref(&node_map) {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Error,
                node_id: None,
                chain_id: Some(chain.id),
                code: "INVALID_CHAIN_DAG".to_string(),
                message: format!("链式代理「{}」校验失败：{}", chain.name, err),
                recommended_core: None,
            });
            continue;
        }
        for hop_id in &chain.hops {
            if let Some(hop) = node_map.get(hop_id)
                && !is_node_compatible_with_core(hop, target_core)
            {
                let rec = if matches!(
                    hop.protocol_kind(),
                    ProtocolKind::Ssr | ProtocolKind::Snell | ProtocolKind::Mieru
                ) {
                    CoreKind::Mihomo
                } else {
                    CoreKind::SingBox
                };
                diagnostics.push(CompatDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    node_id: Some(hop.id),
                    chain_id: Some(chain.id),
                    code: "CHAIN_HOP_INCOMPATIBLE".to_string(),
                    message: format!(
                        "链式代理「{}」包含与 {} 不兼容的节点「{}」({})。",
                        chain.name,
                        target_core.display_name(),
                        hop.name,
                        hop.protocol_kind().display_name(),
                    ),
                    recommended_core: Some(rec),
                });
            }
        }
    }

    // Validate nested proxy group DAG & member availability.
    if let Err(err) = ProxyGroup::validate_dag(&bundle.proxy_groups) {
        diagnostics.push(CompatDiagnostic {
            severity: DiagnosticSeverity::Error,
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
                message: format!(
                    "策略组「{}」为 Smart 智能优选组，在 {} 下将自动映射为自动测速 (URL-Test)；如需 LightGBM 权重模型可切换至 Mihomo。",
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
                message: format!(
                    "策略组「{}」使用了 Mihomo Smart (LightGBM) 特性，需搭配支持 Smart 的 Mihomo 分支内核方可完整生效。",
                    group.name
                ),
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
                message: format!(
                    "策略组「{}」({}) 在 sing-box 下将映射为自动测速 (urltest)；如需严格故障转移或一致性哈希负载均衡可切换至 Mihomo。",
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
                message: format!(
                    "策略组「{}」在 Xray-core 下仅会静态展开为首个可用节点，不执行内核级自动测速或故障转移。",
                    group.name
                ),
                recommended_core: Some(CoreKind::SingBox),
            });
        }

        let valid_nodes = resolved_group_nodes
            .get(&group.id)
            .map(|v| v.iter().filter(|id| compatible_node_ids.contains(id)).count())
            .unwrap_or(0);
        let valid_subs = group
            .sub_groups
            .iter()
            .filter(|gid| group_id_set.contains(gid))
            .count();
        if valid_nodes == 0 && valid_subs == 0 && !group.include_direct && !group.include_reject {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Warning,
                node_id: None,
                chain_id: None,
                code: "EMPTY_PROXY_GROUP".to_string(),
                message: format!(
                    "策略组「{}」当前包含 0 个有效成员，运行期将自动回退至直连 (Direct)。",
                    group.name
                ),
                recommended_core: None,
            });
        }
    }

    let mut missing_groups = HashSet::new();
    let targets_iter = std::iter::once(&bundle.runtime.default_outbound)
        .chain(bundle.app_rules.iter().filter(|r| r.enabled).map(|r| &r.target))
        .chain(
            bundle
                .traffic_rules
                .iter()
                .filter(|r| r.enabled)
                .map(|r| &r.target),
        );
    for target in targets_iter {
        if let OutboundTarget::Group(gid) = target
            && !group_id_set.contains(gid)
            && missing_groups.insert(*gid)
        {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Warning,
                node_id: None,
                chain_id: None,
                code: "MISSING_PROXY_GROUP".to_string(),
                message: format!("引用的策略组 ({gid}) 不存在，将自动回退至直连。"),
                recommended_core: None,
            });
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
                    message: format!(
                        "检测到 {unsupported_count} 个非 .srs / inline 格式的规则集（YAML/MRS/TXT），sing-box 无法直接加载远程非二进制规则集，相关 RULE-SET 规则将被安全跳过；建议切换至 Mihomo 或使用 .srs 规则集。",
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
                    message: format!(
                        "检测到 {enabled_providers} 个外部规则集 (rule-providers)，Xray-core 不支持加载外部规则集（含 .srs/.yaml/.mrs），自定义 RULE-SET 规则将被跳过；建议切换至 Mihomo 或 sing-box。",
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
                r.enabled && matches!(r.kind, TrafficRuleKind::IpAsn | TrafficRuleKind::IpSuffix)
            })
            .count();
        if unsupported_sb_rules > 0 {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Warning,
                node_id: None,
                chain_id: None,
                code: "SINGBOX_UNSUPPORTED_RULE".to_string(),
                message: format!(
                    "检测到 {unsupported_sb_rules} 条 IP-ASN / IP-SUFFIX 规则，sing-box 编译器将跳过该类规则；建议切换至 Mihomo。",
                ),
                recommended_core: Some(CoreKind::Mihomo),
            });
        }
    } else if target_core == CoreKind::Xray {
        let unsupported_rules = bundle
            .traffic_rules
            .iter()
            .filter(|r| {
                r.enabled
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
                message: format!(
                    "检测到 {unsupported_rules} 条 IP-ASN、IP-SUFFIX、进程或逻辑复合规则，Xray-core 不支持该类流量规则并将跳过。",
                ),
                recommended_core: Some(CoreKind::Mihomo),
            });
        }
    }

    // Local port collision validation
    let mixed = bundle.runtime.mixed_port;
    let ctrl = bundle.runtime.control_api_port;
    let mut used_ports: HashMap<u16, &'static str> = HashMap::new();
    used_ports.insert(mixed, "混合代理端口 (mixed_port)");
    if let Some(conflict) = used_ports.insert(ctrl, "控制 API 端口 (control_api_port)") {
        diagnostics.push(CompatDiagnostic {
            severity: DiagnosticSeverity::Error,
            node_id: None,
            chain_id: None,
            code: "PORT_COLLISION".to_string(),
            message: format!("端口 {ctrl} 冲突：{conflict} 与 控制 API 端口 (control_api_port) 相同。"),
            recommended_core: None,
        });
    }
    if target_core == CoreKind::Xray {
        let http_port = mixed.saturating_add(1);
        if let Some(conflict) = used_ports.insert(http_port, "Xray HTTP 入站端口 (mixed_port + 1)") {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Error,
                node_id: None,
                chain_id: None,
                code: "PORT_COLLISION".to_string(),
                message: format!("端口 {http_port} 冲突：{conflict} 与 Xray HTTP 端口冲突。"),
                recommended_core: None,
            });
        }
        if let Some(conflict) = used_ports.insert(23953, "Xray DNS 劫持端口 (23953)") {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Error,
                node_id: None,
                chain_id: None,
                code: "PORT_COLLISION".to_string(),
                message: format!("端口 23953 冲突：{conflict} 与 Xray DNS 端口 (23953) 冲突。"),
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
            message: format!(
                "Xray-core 已自动启用动态本地 SOCKS5 入站映射机制，为 {} 条应用分流规则提供多应用独立出口能力。",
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
            message: "当前处于「轻量系统代理」模式，无法按进程/BundleId 精确隔离流量；请切换至「方案 A · TUN 虚拟网卡分流」以使应用规则完全生效。".to_string(),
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
