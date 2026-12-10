use std::collections::{HashMap, HashSet};

use coreflow_ir::{
    CompatDiagnostic, CoreKind, DiagnosticSeverity, EngineMode, NodeId, OutboundTarget,
    ProtocolConfig, ProtocolKind, ProxyGroup, ProxyGroupKind, StandaloneNode, TrafficRuleKind,
    UnifiedIrBundle,
};

/// Evaluates static compatibility of all nodes, chains, proxy groups, and rules against the target proxy core.
pub fn check_compatibility(
    bundle: &UnifiedIrBundle,
    target_core: CoreKind,
) -> Vec<CompatDiagnostic> {
    let mut diagnostics = Vec::new();
    let node_map: HashMap<NodeId, &StandaloneNode> =
        bundle.nodes.iter().map(|n| (n.id, n)).collect();

    for node in &bundle.nodes {
        match (target_core, &node.protocol) {
            (CoreKind::Xray, ProtocolConfig::Hysteria2(_)) => {
                diagnostics.push(CompatDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    node_id: Some(node.id),
                    chain_id: None,
                    code: "XRAY_NO_HYSTERIA2".to_string(),
                    message: format!(
                        "节点「{}」使用 Hysteria2，Xray-core 不支持该协议，建议一键切换至 sing-box 或 Mihomo。",
                        node.name,
                    ),
                    recommended_core: Some(CoreKind::SingBox),
                });
            }
            (CoreKind::Xray, ProtocolConfig::Hysteria(_)) => {
                diagnostics.push(CompatDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    node_id: Some(node.id),
                    chain_id: None,
                    code: "XRAY_NO_HYSTERIA".to_string(),
                    message: format!(
                        "节点「{}」使用 Hysteria v1，Xray-core 不支持该协议，建议一键切换至 sing-box 或 Mihomo。",
                        node.name,
                    ),
                    recommended_core: Some(CoreKind::SingBox),
                });
            }
            (CoreKind::Xray, ProtocolConfig::TuicV5(_)) => {
                diagnostics.push(CompatDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    node_id: Some(node.id),
                    chain_id: None,
                    code: "XRAY_NO_TUIC".to_string(),
                    message: format!(
                        "节点「{}」使用 TUIC v5，Xray-core 不支持该协议，建议一键切换至 sing-box。",
                        node.name
                    ),
                    recommended_core: Some(CoreKind::SingBox),
                });
            }
            (CoreKind::Xray, ProtocolConfig::AnyTls(_)) => {
                diagnostics.push(CompatDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    node_id: Some(node.id),
                    chain_id: None,
                    code: "XRAY_NO_ANYTLS".to_string(),
                    message: format!(
                        "节点「{}」使用 AnyTLS，Xray-core 不原生支持该协议，建议一键切换至 sing-box 或 Mihomo。",
                        node.name
                    ),
                    recommended_core: Some(CoreKind::SingBox),
                });
            }
            (CoreKind::Xray, ProtocolConfig::Ssh(_)) => {
                diagnostics.push(CompatDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    node_id: Some(node.id),
                    chain_id: None,
                    code: "XRAY_NO_SSH".to_string(),
                    message: format!(
                        "节点「{}」使用 SSH 隧道协议，Xray-core 不支持该协议，建议一键切换至 sing-box。",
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
                    severity: DiagnosticSeverity::Error,
                    node_id: Some(node.id),
                    chain_id: None,
                    code: "CORE_REQUIRES_MIHOMO".to_string(),
                    message: format!(
                        "节点「{}」使用 {} 协议，{} 不支持该协议，请一键切换至 Mihomo 内核。",
                        node.name,
                        node.protocol_kind().display_name(),
                        target_core.display_name()
                    ),
                    recommended_core: Some(CoreKind::Mihomo),
                });
            }
            (CoreKind::SingBox | CoreKind::Mihomo, ProtocolConfig::Vless(vless)) => {
                if matches!(vless.transport, coreflow_ir::TransportSettings::Xhttp { .. }) {
                    diagnostics.push(CompatDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        node_id: Some(node.id),
                        chain_id: None,
                        code: "XHTTP_PREFER_XRAY".to_string(),
                        message: format!(
                            "节点「{}」使用 XHTTP 传输层，{} 仅以 HTTP 模式近似兼容，如需完整特性建议使用 Xray-core。",
                            node.name,
                            target_core.display_name()
                        ),
                        recommended_core: Some(CoreKind::Xray),
                    });
                }
            }
            (CoreKind::SingBox | CoreKind::Mihomo, ProtocolConfig::Vmess(vmess)) => {
                if matches!(vmess.transport, coreflow_ir::TransportSettings::Xhttp { .. }) {
                    diagnostics.push(CompatDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        node_id: Some(node.id),
                        chain_id: None,
                        code: "XHTTP_PREFER_XRAY".to_string(),
                        message: format!(
                            "节点「{}」使用 XHTTP 传输层，{} 仅以 HTTP 模式近似兼容，如需完整特性建议使用 Xray-core。",
                            node.name,
                            target_core.display_name()
                        ),
                        recommended_core: Some(CoreKind::Xray),
                    });
                }
            }
            _ => {}
        }

        if let ProtocolConfig::Hysteria2(hy2) = &node.protocol
            && let Some(hop) = &hy2.port_hopping
            && hop.end_port < hop.start_port
        {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Error,
                node_id: Some(node.id),
                chain_id: None,
                code: "INVALID_PORT_HOPPING".to_string(),
                message: format!("节点「{}」端口跳跃范围无效。", node.name),
                recommended_core: None,
            });
        }

        if let ProtocolConfig::Socks5(s5) = &node.protocol
            && s5.tls.as_ref().is_some_and(|t| t.enabled)
            && matches!(target_core, CoreKind::SingBox | CoreKind::Xray)
        {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Warning,
                node_id: Some(node.id),
                chain_id: None,
                code: "SOCKS5_TLS_UNSUPPORTED".to_string(),
                message: format!(
                    "节点「{}」启用了 SOCKS5 over TLS，{} 不支持该选项，建议切换至 Mihomo。",
                    node.name,
                    target_core.display_name()
                ),
                recommended_core: Some(CoreKind::Mihomo),
            });
        }

        if node.dial_opts.ech_enabled
            || node.dial_opts.mtls_cert_pem.is_some()
            || node.dial_opts.mtls_key_pem.is_some()
            || (node.dial_opts.udp_over_tcp && target_core == CoreKind::Xray)
        {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Warning,
                node_id: Some(node.id),
                chain_id: None,
                code: "DIAL_OPTS_PARTIAL".to_string(),
                message: format!(
                    "节点「{}」配置了高级拨号参数（ECH / mTLS / UoT），当前 {} 编译器暂未透传其中部分选项。",
                    node.name,
                    target_core.display_name()
                ),
                recommended_core: None,
            });
        }
    }

    // Validate chains & check whether any chain references an incompatible hop.
    let owned_map: HashMap<NodeId, StandaloneNode> =
        bundle.nodes.iter().map(|n| (n.id, n.clone())).collect();
    for chain in &bundle.chains {
        if let Err(err) = chain.validate(&owned_map) {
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
                && target_core == CoreKind::Xray
                    && matches!(
                        hop.protocol_kind(),
                        ProtocolKind::Hysteria2
                            | ProtocolKind::Hysteria
                            | ProtocolKind::TuicV5
                            | ProtocolKind::AnyTls
                            | ProtocolKind::Ssh
                            | ProtocolKind::Ssr
                            | ProtocolKind::Snell
                            | ProtocolKind::Mieru
                    )
                {
                    diagnostics.push(CompatDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        node_id: Some(hop.id),
                        chain_id: Some(chain.id),
                        code: "CHAIN_HOP_INCOMPATIBLE".to_string(),
                        message: format!(
                            "链式代理「{}」包含 {} 节点「{}」，与 Xray-core 不兼容。",
                            chain.name,
                            hop.protocol_kind().display_name(),
                            hop.name
                        ),
                        recommended_core: Some(CoreKind::Mihomo),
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

        let valid_nodes = group.resolve_matching_nodes(&bundle.nodes).len();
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
            && !group_id_set.contains(gid) && missing_groups.insert(*gid) {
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

    // Non-.srs RuleProviders on sing-box / Xray
    if matches!(target_core, CoreKind::SingBox | CoreKind::Xray) {
        let non_srs_count = bundle
            .rule_providers
            .iter()
            .filter(|p| {
                p.enabled
                    && !p.format.eq_ignore_ascii_case("srs")
                    && !p.url.trim().to_ascii_lowercase().ends_with(".srs")
            })
            .count();
        if non_srs_count > 0 {
            diagnostics.push(CompatDiagnostic {
                severity: DiagnosticSeverity::Warning,
                node_id: None,
                chain_id: None,
                code: "RULESET_FORMAT_UNSUPPORTED".to_string(),
                message: format!(
                    "检测到 {non_srs_count} 个非 .srs 格式的规则集（YAML/MRS/TXT），{} 无法直接加载，相关 RULE-SET 规则将被安全跳过；建议切换至 Mihomo 或使用 .srs 规则集。",
                    target_core.display_name()
                ),
                recommended_core: Some(CoreKind::Mihomo),
            });
        }
    }

    // Xray unsupported TrafficRule kinds
    if target_core == CoreKind::Xray {
        let unsupported_rules = bundle
            .traffic_rules
            .iter()
            .filter(|r| {
                r.enabled
                    && matches!(
                        r.kind,
                        TrafficRuleKind::IpAsn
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
                    "检测到 {unsupported_rules} 条 IP-ASN 或逻辑组合规则，Xray-core 不支持该类规则并将跳过。",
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
