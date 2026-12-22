use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use coreflow_ir::{
    AppMatcher, ChainId, CoreKind, ESSENTIAL_DOMESTIC_FAKE_IP_FILTER, ESSENTIAL_SNIFF_SKIP_DOMAINS,
    EngineMode, GroupId, NodeDialOptions, NodeId, OutboundTarget, ProtocolConfig, ProxyGroup,
    ProxyGroupKind, RoutingMode, StandaloneNode, TlsSettings, TrafficRuleKind, TransportSettings,
    UnifiedIrBundle, normalize_ruleset_behavior, normalize_ruleset_format, sanitize_ruleset_stem,
};
use serde_yaml::{Mapping, Value};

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
use crate::override_engine::{apply_js_override_to_yaml, apply_yaml_deep_merge};
use crate::sub_sync::apply_github_mirror_url;
use crate::{AdapterError, Result};

pub struct MihomoCompiler;

impl CoreCompiler for MihomoCompiler {
    fn kind(&self) -> CoreKind {
        CoreKind::Mihomo
    }

    fn compile(
        &self,
        raw_bundle: &UnifiedIrBundle,
        opts: &CompileOptions,
    ) -> Result<CompiledArtifact> {
        if opts.control_api_secret.trim().is_empty() {
            return Err(AdapterError::Compile(
                coreflow_ir::i18n::tr(
                    "Mihomo 控制 API 密钥不能为空",
                    "The Mihomo control API secret must not be empty",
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
        let group_ids: HashSet<GroupId> = bundle.proxy_groups.iter().map(|g| g.id).collect();

        let compatible_node_ids: HashSet<NodeId> = bundle
            .nodes
            .iter()
            .filter(|n| is_node_compatible_with_core(n, CoreKind::Mihomo))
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
            CoreKind::Mihomo,
            &resolved_group_nodes,
            &compatible_node_ids,
        );

        let use_dynamic = opts.use_dynamic_inbound_mapping
            || matches!(
                rt.engine_mode,
                EngineMode::NeAppProxy | EngineMode::WinDivert
            );

        let mode_str = match rt.routing_mode {
            RoutingMode::Rule => "rule",
            RoutingMode::Global => "global",
            RoutingMode::Direct => "direct",
        };
        let mut root = Mapping::new();
        insert_kv(&mut root, "mixed-port", Value::Number(rt.mixed_port.into()));
        insert_kv(&mut root, "allow-lan", Value::Bool(false));
        insert_kv(
            &mut root,
            "bind-address",
            Value::String("127.0.0.1".to_string()),
        );
        insert_kv(&mut root, "ipv6", Value::Bool(!opts.disable_ipv6));
        insert_kv(&mut root, "mode", Value::String(mode_str.to_string()));
        insert_kv(&mut root, "log-level", Value::String("info".to_string()));
        insert_kv(&mut root, "unified-delay", Value::Bool(true));
        insert_kv(&mut root, "tcp-concurrent", Value::Bool(true));
        insert_kv(&mut root, "keep-alive-interval", Value::Number(30.into()));

        let mut profile = Mapping::new();
        insert_kv(&mut profile, "store-selected", Value::Bool(false));
        insert_kv(&mut profile, "store-fake-ip", Value::Bool(true));
        insert_kv(&mut root, "profile", Value::Mapping(profile));

        let control_api_addr = format!("127.0.0.1:{}", rt.control_api_port);
        insert_kv(
            &mut root,
            "external-controller",
            Value::String(control_api_addr.clone()),
        );
        insert_kv(
            &mut root,
            "secret",
            Value::String(opts.control_api_secret.clone()),
        );

        let tun_active = rt.engine_mode == EngineMode::UtunSplit && rt.tun_enabled && !use_dynamic;
        let external_utun = rt.engine_mode == EngineMode::UtunSplit && !tun_active;
        if (use_dynamic || external_utun)
            && let Some(iface) = opts.outbound_interface.as_deref().filter(|s| !s.is_empty())
        {
            insert_kv(
                &mut root,
                "interface-name",
                Value::String(iface.to_string()),
            );
        }

        // Native Mihomo TUN config (`system` / `gvisor` / `mixed` selectable)
        if tun_active {
            #[cfg(target_os = "macos")]
            let tun_device = "utun88";
            #[cfg(not(target_os = "macos"))]
            let tun_device = "CoreFlowTun";

            let mut tun = Mapping::new();
            insert_kv(&mut tun, "enable", Value::Bool(true));
            insert_kv(&mut tun, "device", Value::String(tun_device.to_string()));
            insert_kv(
                &mut tun,
                "stack",
                Value::String(rt.tun_stack.as_str().to_string()),
            );
            insert_kv(&mut tun, "auto-route", Value::Bool(true));
            insert_kv(&mut tun, "auto-detect-interface", Value::Bool(true));
            insert_kv(&mut tun, "strict-route", Value::Bool(true));
            insert_kv(
                &mut tun,
                "dns-hijack",
                Value::Sequence(vec![Value::String("any:53".to_string())]),
            );
            insert_kv(&mut root, "tun", Value::Mapping(tun));
        }

        // Domain Sniffer (`sniffer` block)
        if rt.sniffer.enabled {
            let mut sniffer = Mapping::new();
            insert_kv(&mut sniffer, "enable", Value::Bool(true));
            insert_kv(&mut sniffer, "force-dns-mapping", Value::Bool(true));
            insert_kv(&mut sniffer, "parse-pure-ip", Value::Bool(true));
            insert_kv(
                &mut sniffer,
                "override-destination",
                Value::Bool(rt.sniffer.override_destination),
            );
            let mut sniff_map = Mapping::new();
            if rt.sniffer.sniff_http {
                let mut h = Mapping::new();
                insert_kv(
                    &mut h,
                    "ports",
                    Value::Sequence(vec![
                        Value::Number(80.into()),
                        Value::String("8080-8880".to_string()),
                    ]),
                );
                insert_kv(&mut sniff_map, "HTTP", Value::Mapping(h));
            }
            if rt.sniffer.sniff_tls {
                let mut t = Mapping::new();
                insert_kv(
                    &mut t,
                    "ports",
                    Value::Sequence(vec![Value::Number(443.into()), Value::Number(8443.into())]),
                );
                insert_kv(&mut sniff_map, "TLS", Value::Mapping(t));
            }
            if rt.sniffer.sniff_quic {
                let mut q = Mapping::new();
                insert_kv(
                    &mut q,
                    "ports",
                    Value::Sequence(vec![Value::Number(443.into()), Value::Number(8443.into())]),
                );
                insert_kv(&mut sniff_map, "QUIC", Value::Mapping(q));
            }
            insert_kv(&mut sniffer, "sniff", Value::Mapping(sniff_map));
            let mut seen_skip = HashSet::new();
            let mut skip_seq: Vec<Value> = Vec::new();
            for s in rt
                .sniffer
                .skip_domains
                .iter()
                .map(String::as_str)
                .chain(ESSENTIAL_SNIFF_SKIP_DOMAINS.iter().copied())
            {
                let trimmed = s.trim();
                if !trimmed.is_empty() && seen_skip.insert(trimmed.to_string()) {
                    skip_seq.push(Value::String(trimmed.to_string()));
                }
            }
            if !skip_seq.is_empty() {
                insert_kv(&mut sniffer, "skip-domain", Value::Sequence(skip_seq));
            }
            insert_kv(&mut root, "sniffer", Value::Mapping(sniffer));
        }

        // DNS + `nameserver-policy` (remote DoH/DoT as primary `nameserver`, domestic as `direct-nameserver`
        // & `proxy-server-nameserver`, without legacy `fallback` dual-query CN leak).
        let fakeip_active =
            tun_active && rt.dns.enable_fake_ip && rt.routing_mode != RoutingMode::Direct;
        let mut dns = Mapping::new();
        insert_kv(&mut dns, "enable", Value::Bool(true));
        if let Some(dns_port) = opts.local_dns_listen_port.filter(|&p| p > 0) {
            insert_kv(
                &mut dns,
                "listen",
                Value::String(format!("127.0.0.1:{dns_port}")),
            );
        }
        insert_kv(&mut dns, "ipv6", Value::Bool(!opts.disable_ipv6));
        insert_kv(&mut dns, "respect-rules", Value::Bool(true));
        insert_kv(
            &mut dns,
            "enhanced-mode",
            Value::String(if fakeip_active {
                "fake-ip".to_string()
            } else {
                "redir-host".to_string()
            }),
        );
        insert_kv(
            &mut dns,
            "fake-ip-range",
            Value::String(rt.dns.fake_ip_v4_range.clone()),
        );
        if !opts.disable_ipv6 {
            insert_kv(
                &mut dns,
                "fake-ip-range6",
                Value::String(rt.dns.fake_ip_v6_range.clone()),
            );
        }
        let mut seen_fip_filter = HashSet::new();
        let mut fip_filter_seq: Vec<Value> = Vec::new();
        let extra_fip: &[&str] = if rt.geo_routing.bypass_cn {
            ESSENTIAL_DOMESTIC_FAKE_IP_FILTER
        } else {
            &[]
        };
        for s in rt
            .dns
            .fake_ip_filter
            .iter()
            .map(String::as_str)
            .chain(extra_fip.iter().copied())
        {
            let trimmed = s.trim();
            if !trimmed.is_empty() && seen_fip_filter.insert(trimmed.to_string()) {
                fip_filter_seq.push(Value::String(trimmed.to_string()));
            }
        }
        insert_kv(&mut dns, "fake-ip-filter", Value::Sequence(fip_filter_seq));
        insert_kv(
            &mut dns,
            "default-nameserver",
            Value::Sequence(vec![
                Value::String("223.5.5.5".to_string()),
                Value::String("119.29.29.29".to_string()),
            ]),
        );
        insert_kv(
            &mut dns,
            "proxy-server-nameserver",
            Value::Sequence(vec![Value::String(rt.dns.domestic_dns.clone())]),
        );
        insert_kv(
            &mut dns,
            "direct-nameserver",
            Value::Sequence(vec![Value::String(rt.dns.domestic_dns.clone())]),
        );
        let primary_ns = if rt.routing_mode == RoutingMode::Direct {
            rt.dns.domestic_dns.clone()
        } else {
            rt.dns.remote_dns.clone()
        };
        insert_kv(
            &mut dns,
            "nameserver",
            Value::Sequence(vec![Value::String(primary_ns)]),
        );

        let mut ns_policy = Mapping::new();
        if rt.routing_mode == RoutingMode::Rule && !rt.app_whitelist_only {
            if rt.geo_routing.bypass_cn {
                insert_kv(
                    &mut ns_policy,
                    "geosite:cn,private",
                    Value::String(rt.dns.domestic_dns.clone()),
                );
                insert_kv(
                    &mut ns_policy,
                    &ESSENTIAL_DOMESTIC_FAKE_IP_FILTER.join(","),
                    Value::String(rt.dns.domestic_dns.clone()),
                );
            }
            for (expr, srv) in &rt.dns.nameserver_policy {
                let k = expr.trim();
                let v = srv.trim();
                if k.is_empty() || v.is_empty() {
                    continue;
                }
                let is_cn_default_key = k.eq_ignore_ascii_case("geosite:cn,private")
                    || k.eq_ignore_ascii_case("geosite:cn");
                if is_cn_default_key {
                    if !rt.geo_routing.bypass_cn {
                        continue;
                    }
                    // Keep stock default `nameserver_policy` entry synchronized with `rt.dns.domestic_dns`
                    // while honoring an explicit non-default override on that key.
                    let effective_srv = if v == "https://223.5.5.5/dns-query" {
                        rt.dns.domestic_dns.trim()
                    } else {
                        v
                    };
                    insert_kv(&mut ns_policy, k, Value::String(effective_srv.to_string()));
                } else {
                    insert_kv(&mut ns_policy, k, Value::String(v.to_string()));
                }
            }
        }
        if !ns_policy.is_empty() {
            insert_kv(&mut dns, "nameserver-policy", Value::Mapping(ns_policy));
        }
        insert_kv(&mut root, "dns", Value::Mapping(dns));

        // Proxies (standalone + subscription nodes + dialer-proxy chained hops)
        let mut proxies: Vec<Value> = Vec::new();
        let mut compiled_node_ids: HashSet<NodeId> = HashSet::new();
        for node in &bundle.nodes {
            match compile_mihomo_proxy(node, node_tag(node.id), None) {
                Ok(p) => {
                    compiled_node_ids.insert(node.id);
                    proxies.push(p);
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
            CoreKind::Mihomo,
            &resolved_group_nodes,
            &compiled_node_ids,
            &prelim_valid_chains,
        );

        let mut compiled_chain_ids: HashSet<ChainId> = HashSet::new();
        let mut chain_extra_groups: Vec<Value> = Vec::new();
        let mut extra_human_aliases: Vec<(String, String)> = Vec::new();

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

            let mut c_proxies: Vec<Value> = Vec::new();
            let mut c_groups: Vec<Value> = Vec::new();
            let mut c_aliases: Vec<(String, String)> = Vec::new();
            let mut prev_tag: Option<String> = None;
            let mut chain_err: Option<AdapterError> = None;

            for (idx, hop_target) in hop_targets.iter().enumerate() {
                let name = chain_hop_tag(chain.id, idx);
                match hop_target {
                    OutboundTarget::Node(hop_id) => {
                        let Some(node) = nodes_by_id.get(hop_id).copied() else {
                            chain_err = Some(AdapterError::Compile(coreflow_ir::trf!(
                                "链路节点 {hop_id} 不存在",
                                "Chain hop node {hop_id} does not exist"
                            )));
                            break;
                        };
                        match compile_mihomo_proxy(node, name.clone(), prev_tag.clone()) {
                            Ok(p) => c_proxies.push(p),
                            Err(e) => {
                                chain_err = Some(e);
                                break;
                            }
                        }
                        prev_tag = Some(name);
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
                            let mut hop_members: Vec<Value> = Vec::with_capacity(member_nids.len());
                            for (mi, mnid) in member_nids.iter().enumerate() {
                                let Some(mnode) = nodes_by_id.get(mnid).copied() else {
                                    continue;
                                };
                                let mtag = format!("{name}-m-{mi}");
                                if let Ok(mp) =
                                    compile_mihomo_proxy(mnode, mtag.clone(), Some(ptag.clone()))
                                {
                                    c_aliases.push((
                                        mtag.clone(),
                                        format!("{} [{} -> {}]", chain.name, idx + 1, mnode.name),
                                    ));
                                    hop_members.push(Value::String(mtag));
                                    c_proxies.push(mp);
                                }
                            }
                            if hop_members.is_empty() {
                                chain_err = Some(AdapterError::Incompatible(coreflow_ir::trf!(
                                    "链路「{}」第 {} 跳策略组编译为空",
                                    "Hop {1} group in chain \"{0}\" compiled to 0 members",
                                    chain.name,
                                    idx + 1
                                )));
                                break;
                            }
                            if grp.kind == ProxyGroupKind::Select
                                && let Some(OutboundTarget::Node(snid)) = &grp.selected
                                && let Some(pos) = member_nids.iter().position(|id| id == snid)
                                && pos > 0
                                && pos < hop_members.len()
                            {
                                let chosen = hop_members.remove(pos);
                                hop_members.insert(0, chosen);
                            }
                            let mut gm = Mapping::new();
                            insert_kv(&mut gm, "name", Value::String(name.clone()));
                            let g_type = match grp.kind {
                                ProxyGroupKind::Select => "select",
                                ProxyGroupKind::Fallback => "fallback",
                                ProxyGroupKind::LoadBalance => "load-balance",
                                _ => "url-test",
                            };
                            insert_kv(&mut gm, "type", Value::String(g_type.to_string()));
                            insert_kv(&mut gm, "proxies", Value::Sequence(hop_members));
                            if g_type != "select" {
                                let test_url = if grp.test_url.trim().is_empty() {
                                    "https://www.gstatic.com/generate_204"
                                } else {
                                    grp.test_url.trim()
                                };
                                insert_kv(&mut gm, "url", Value::String(test_url.to_string()));
                                insert_kv(
                                    &mut gm,
                                    "interval",
                                    Value::Number(grp.interval_secs.max(10).into()),
                                );
                            }
                            c_groups.push(Value::Mapping(gm));
                        } else {
                            let mut gm = Mapping::new();
                            insert_kv(&mut gm, "name", Value::String(name.clone()));
                            insert_kv(&mut gm, "type", Value::String("select".to_string()));
                            let hop_members = if !grp.chains.contains(&chain.id) {
                                vec![Value::String(group_tag(*gid))]
                            } else {
                                member_nids
                                    .iter()
                                    .map(|id| Value::String(node_tag(*id)))
                                    .collect()
                            };
                            insert_kv(&mut gm, "proxies", Value::Sequence(hop_members));
                            c_groups.push(Value::Mapping(gm));
                        }
                        prev_tag = Some(name);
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
            proxies.extend(c_proxies);
            chain_extra_groups.extend(c_groups);
            extra_human_aliases.extend(c_aliases);
            compiled_chain_ids.insert(chain.id);
        }

        // Mihomo `dialer-proxy` imports: the node dials through another node, group or chain.
        let all_group_ids: HashSet<GroupId> = bundle.proxy_groups.iter().map(|g| g.id).collect();
        let dial_candidate_ids: Vec<NodeId> = bundle
            .nodes
            .iter()
            .filter(|n| compiled_node_ids.contains(&n.id) && n.dial_opts.dialer.is_some())
            .map(|n| n.id)
            .collect();
        for nid in dial_candidate_ids {
            let node = nodes_by_id[&nid];
            let name = node_tag(node.id);
            let Some(dialer) = resolve_dialer_tag(
                node,
                bundle,
                &compiled_node_ids,
                &compiled_chain_ids,
                &resolved_group_nodes,
                &all_group_ids,
            ) else {
                if blocking_nodes.contains(&node.id) {
                    return Err(AdapterError::Incompatible(coreflow_ir::trf!(
                        "节点「{}」的前置拨号代理 (dialer-proxy) 无效或不兼容，禁止降级为直连",
                        "Node \"{}\" has an invalid or incompatible dialer-proxy; refusing to strip it and dial directly",
                        node.name
                    )));
                }
                compiled_node_ids.remove(&node.id);
                proxies.retain(|p| p.get("name").and_then(|v| v.as_str()) != Some(name.as_str()));
                continue;
            };
            let compiled = compile_mihomo_proxy(node, name.clone(), Some(dialer))?;
            if let Some(slot) = proxies
                .iter_mut()
                .find(|p| p.get("name").and_then(|v| v.as_str()) == Some(name.as_str()))
            {
                *slot = compiled;
            }
        }
        insert_kv(&mut root, "proxies", Value::Sequence(proxies));

        let outbound_index =
            OutboundIndex::from_compiled(bundle, &compiled_node_ids, &compiled_chain_ids);
        let dynamic_inbounds = if use_dynamic {
            build_dynamic_inbound_map_with_options(
                bundle,
                CoreKind::Mihomo,
                &outbound_index,
                opts.dynamic_port_base,
                "DIRECT",
                "REJECT",
                &opts.reuse_dynamic_inbounds,
                opts.local_dns_listen_port,
            )?
        } else {
            Vec::new()
        };

        // Dynamic loopback SOCKS5 listeners (Mihomo listeners section)
        if !dynamic_inbounds.is_empty() {
            let listeners: Vec<Value> = dynamic_inbounds
                .iter()
                .map(|entry| {
                    let mut m = Mapping::new();
                    insert_kv(&mut m, "name", Value::String(entry.inbound_tag.clone()));
                    insert_kv(&mut m, "type", Value::String("socks".to_string()));
                    insert_kv(&mut m, "listen", Value::String(entry.listen_addr.clone()));
                    insert_kv(&mut m, "port", Value::Number(entry.listen_port.into()));
                    let mut user = Mapping::new();
                    insert_kv(
                        &mut user,
                        "username",
                        Value::String(entry.socks_user.clone()),
                    );
                    insert_kv(
                        &mut user,
                        "password",
                        Value::String(entry.socks_pass.clone()),
                    );
                    insert_kv(&mut m, "users", Value::Sequence(vec![Value::Mapping(user)]));
                    Value::Mapping(m)
                })
                .collect();
            insert_kv(&mut root, "listeners", Value::Sequence(listeners));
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

        // Proxy groups (`select`, `url-test`, `fallback`, `load-balance`, `smart`, + nested `sub_groups`)
        let default_outbound_tag = match rt.default_outbound {
            OutboundTarget::Node(nid) if !compiled_node_ids.contains(&nid) => "DIRECT".to_string(),
            _ => outbound_index.resolve_tag(
                &rt.default_outbound,
                &rt.default_outbound,
                "DIRECT",
                "REJECT",
            ),
        };
        let final_target = match rt.routing_mode {
            RoutingMode::Direct => "DIRECT".to_string(),
            RoutingMode::Global => default_outbound_tag.clone(),
            RoutingMode::Rule => {
                if rt.app_whitelist_only {
                    "DIRECT".to_string()
                } else {
                    default_outbound_tag.clone()
                }
            }
        };

        let mut groups_seq: Vec<Value> =
            Vec::with_capacity(bundle.proxy_groups.len() + chain_extra_groups.len() + 1);
        groups_seq.extend(chain_extra_groups);
        for group in &bundle.proxy_groups {
            let mut gm = Mapping::new();
            insert_kv(&mut gm, "name", Value::String(group_tag(group.id)));
            let g_type = match group.kind {
                ProxyGroupKind::Select => "select",
                ProxyGroupKind::UrlTest => "url-test",
                ProxyGroupKind::Fallback => "fallback",
                ProxyGroupKind::LoadBalance => "load-balance",
                ProxyGroupKind::Smart if opts.mihomo_smart_supported => "smart",
                ProxyGroupKind::Smart => "url-test",
            };
            insert_kv(&mut gm, "type", Value::String(g_type.to_string()));

            let mut members: Vec<Value> = Vec::new();
            let mut seen_mtags: HashSet<String> = HashSet::new();
            let ordered =
                resolved_group_ordered_entries(group, resolved_group_nodes.get(&group.id));
            for entry in ordered {
                let tag_opt = match entry {
                    OutboundTarget::Direct => Some("DIRECT".to_string()),
                    OutboundTarget::Block => Some("REJECT".to_string()),
                    OutboundTarget::Group(child_gid)
                        if group_ids.contains(&child_gid) && child_gid != group.id =>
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
                    members.push(Value::String(mtag));
                }
            }
            if members.is_empty() {
                members.push(Value::String("DIRECT".to_string()));
            }
            if group.kind == ProxyGroupKind::Select
                && let Some(pref) = &group.selected
            {
                let pref_tag =
                    outbound_index.resolve_tag(pref, &rt.default_outbound, "DIRECT", "REJECT");
                if let Some(pos) = members
                    .iter()
                    .position(|v| v.as_str() == Some(pref_tag.as_str()))
                    && pos > 0
                {
                    let item = members.remove(pos);
                    members.insert(0, item);
                }
            }
            insert_kv(&mut gm, "proxies", Value::Sequence(members));

            if matches!(
                group.kind,
                ProxyGroupKind::UrlTest
                    | ProxyGroupKind::Fallback
                    | ProxyGroupKind::LoadBalance
                    | ProxyGroupKind::Smart
            ) {
                let test_url = if group.test_url.trim().is_empty() {
                    "https://www.gstatic.com/generate_204"
                } else {
                    group.test_url.trim()
                };
                insert_kv(&mut gm, "url", Value::String(test_url.to_string()));
                insert_kv(
                    &mut gm,
                    "interval",
                    Value::Number(group.interval_secs.max(10).into()),
                );
                let smart_native =
                    group.kind == ProxyGroupKind::Smart && opts.mihomo_smart_supported;
                if group.kind == ProxyGroupKind::UrlTest
                    || (group.kind == ProxyGroupKind::Smart && !smart_native)
                {
                    insert_kv(
                        &mut gm,
                        "tolerance",
                        Value::Number(group.tolerance_ms.into()),
                    );
                }
                if group.kind == ProxyGroupKind::LoadBalance {
                    let strategy = group
                        .load_balance_strategy
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("consistent-hashing");
                    insert_kv(&mut gm, "strategy", Value::String(strategy.to_string()));
                }
                if smart_native {
                    insert_kv(&mut gm, "uselightgbm", Value::Bool(group.smart_lightgbm));
                    insert_kv(
                        &mut gm,
                        "collectdata",
                        Value::Bool(group.smart_collect_data),
                    );
                    if let Some(pp) = &group.smart_policy_priority
                        && !pp.trim().is_empty()
                    {
                        insert_kv(
                            &mut gm,
                            "policy-priority",
                            Value::String(pp.trim().to_string()),
                        );
                    }
                }
            }
            groups_seq.push(Value::Mapping(gm));
        }

        // Always emit explicit `GLOBAL` selector group (with O(1) HashSet deduplication and chains included)
        // so both initial `mode: global` and zero-restart Clash API `PATCH /configs {"mode":"global"}`
        // hot-switches honor `rt.default_outbound`!
        {
            let global_default = outbound_index.resolve_tag(
                &rt.default_outbound,
                &rt.default_outbound,
                "DIRECT",
                "REJECT",
            );
            let first_member = match rt.default_outbound {
                OutboundTarget::Node(nid) if !compiled_node_ids.contains(&nid) => {
                    "DIRECT".to_string()
                }
                _ => global_default,
            };
            let mut global_members: Vec<String> = Vec::new();
            let mut seen_global: HashSet<String> = HashSet::new();
            let mut push_global = |tag: String| {
                if !tag.is_empty() && seen_global.insert(tag.clone()) {
                    global_members.push(tag);
                }
            };
            if rt.routing_mode == RoutingMode::Global {
                push_global(final_target.clone());
            } else {
                push_global(first_member);
            }
            for g in &bundle.proxy_groups {
                push_global(group_tag(g.id));
            }
            for c in &bundle.chains {
                if compiled_chain_ids.contains(&c.id) && c.hop_len() > 0 {
                    push_global(chain_hop_tag(c.id, c.hop_len() - 1));
                }
            }
            for n in &bundle.nodes {
                if compiled_node_ids.contains(&n.id) {
                    push_global(node_tag(n.id));
                }
            }
            push_global("DIRECT".to_string());

            let mut global_gm = Mapping::new();
            insert_kv(&mut global_gm, "name", Value::String("GLOBAL".to_string()));
            insert_kv(&mut global_gm, "type", Value::String("select".to_string()));
            insert_kv(
                &mut global_gm,
                "proxies",
                Value::Sequence(global_members.into_iter().map(Value::String).collect()),
            );
            groups_seq.push(Value::Mapping(global_gm));
        }

        insert_kv(&mut root, "proxy-groups", Value::Sequence(groups_seq));

        // Rule providers (`http`, `file`, and `inline` lossless support + sanitized `./rulesets/{stem}.{fmt}`)
        let enabled_providers: Vec<_> = bundle
            .rule_providers
            .iter()
            .filter(|p| {
                p.enabled
                    && !p.name.trim().is_empty()
                    && (!p.inline_payload.is_empty()
                        || p.file_path.as_deref().is_some_and(|s| !s.trim().is_empty())
                        || !p.url.trim().is_empty())
            })
            .collect();
        if !enabled_providers.is_empty() {
            let mut providers_map = Mapping::new();
            for p in enabled_providers {
                let mut pm = Mapping::new();
                let behavior = normalize_ruleset_behavior(&p.behavior);
                if p.format.eq_ignore_ascii_case("inline") || !p.inline_payload.is_empty() {
                    insert_kv(&mut pm, "type", Value::String("inline".to_string()));
                    insert_kv(&mut pm, "behavior", Value::String(behavior.to_string()));
                    insert_kv(
                        &mut pm,
                        "payload",
                        Value::Sequence(
                            p.inline_payload
                                .iter()
                                .cloned()
                                .map(Value::String)
                                .collect(),
                        ),
                    );
                } else if let Some(fp) = p
                    .file_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let format = normalize_ruleset_format(&p.format, fp).unwrap_or("yaml");
                    insert_kv(&mut pm, "type", Value::String("file".to_string()));
                    insert_kv(&mut pm, "behavior", Value::String(behavior.to_string()));
                    insert_kv(&mut pm, "format", Value::String(format.to_string()));
                    insert_kv(&mut pm, "path", Value::String(fp.to_string()));
                } else {
                    let format = normalize_ruleset_format(&p.format, &p.url).unwrap_or("yaml");
                    let safe_name = sanitize_ruleset_stem(&p.name);
                    let mirrored_url = apply_github_mirror_url(&rt.github_mirror, p.url.trim());
                    insert_kv(&mut pm, "type", Value::String("http".to_string()));
                    insert_kv(&mut pm, "behavior", Value::String(behavior.to_string()));
                    insert_kv(&mut pm, "format", Value::String(format.to_string()));
                    insert_kv(&mut pm, "url", Value::String(mirrored_url));
                    insert_kv(
                        &mut pm,
                        "path",
                        Value::String(format!("./rulesets/{safe_name}.{format}")),
                    );
                    insert_kv(&mut pm, "interval", Value::Number(86400.into()));
                }
                insert_kv(&mut providers_map, p.name.trim(), Value::Mapping(pm));
            }
            insert_kv(&mut root, "rule-providers", Value::Mapping(providers_map));
        }

        // Rules (LAN -> dynamic IN-NAME -> native PROCESS rules -> traffic & compound rules -> MATCH)
        let mut rules: Vec<Value> = Vec::new();
        if rt.routing_mode != RoutingMode::Direct && rt.geo_routing.bypass_lan {
            rules.push(Value::String(
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string(),
            ));
            rules.push(Value::String(
                "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string(),
            ));
            rules.push(Value::String(
                "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string(),
            ));
            rules.push(Value::String(
                "IP-CIDR6,fe80::/10,DIRECT,no-resolve".to_string(),
            ));
            // Use fd00::/8 instead of fc00::/7 so Mihomo's fc00::/18 Fake-IPv6 range is never bypassed!
            rules.push(Value::String(
                "IP-CIDR6,fd00::/8,DIRECT,no-resolve".to_string(),
            ));
        }

        if rt.routing_mode != RoutingMode::Direct {
            for dyn_in in &dynamic_inbounds {
                if rt.routing_mode == RoutingMode::Rule
                    && !rt.app_whitelist_only
                    && dyn_in.target == OutboundTarget::DefaultOutbound
                {
                    continue;
                }
                rules.push(Value::String(format!(
                    "IN-NAME,{},{}",
                    dyn_in.inbound_tag, dyn_in.target_outbound_tag
                )));
            }
        }

        if rt.routing_mode == RoutingMode::Rule {
            if !use_dynamic {
                let mut sorted_rules: Vec<_> =
                    bundle.app_rules.iter().filter(|r| r.enabled).collect();
                sorted_rules.sort_by_key(|r| r.priority);
                for rule in sorted_rules {
                    let target = outbound_index.resolve_tag(
                        &rule.target,
                        &rt.default_outbound,
                        "DIRECT",
                        "REJECT",
                    );
                    match &rule.matcher {
                        AppMatcher::ProcessName(name) => {
                            rules.push(Value::String(format_mihomo_process_name_rule(
                                name, &target,
                            )));
                        }
                        AppMatcher::ExecutablePath(path) => {
                            rules.push(Value::String(format_mihomo_process_path_rule(
                                path, &target,
                            )));
                        }
                        AppMatcher::BundleId(bundle_id) => {
                            let key = bundle_id.to_ascii_lowercase();
                            if let Some(paths) = opts.resolved_bundle_paths.get(&key) {
                                for path in paths {
                                    rules.push(Value::String(format_mihomo_process_path_rule(
                                        path, &target,
                                    )));
                                }
                            } else {
                                let hint = bundle_id.rsplit('.').next().unwrap_or(bundle_id);
                                rules.push(Value::String(format!(
                                    "PROCESS-PATH-REGEX,(?i)/{}\\.app/Contents/MacOS/.*,{target}",
                                    regex_escape_no_comma(hint)
                                )));
                            }
                        }
                    }
                }
            }

            if !rt.app_whitelist_only {
                let emit_mihomo_geo_rules = |rules_out: &mut Vec<Value>, done: &mut bool| {
                    if *done {
                        return;
                    }
                    *done = true;
                    if rt.geo_routing.block_ads {
                        let has_ads = rules_out
                            .iter()
                            .any(|r| r.as_str().is_some_and(|s| s.contains("category-ads-all")));
                        if !has_ads {
                            rules_out
                                .push(Value::String("GEOSITE,category-ads-all,REJECT".to_string()));
                        }
                    }
                    if rt.geo_routing.bypass_cn {
                        for dom in ESSENTIAL_DOMESTIC_FAKE_IP_FILTER {
                            let clean = dom.trim_start_matches("+.").trim_start_matches('.');
                            if !clean.is_empty() {
                                let rule_line = format!("DOMAIN-SUFFIX,{clean},DIRECT");
                                let already = rules_out.iter().any(|r| {
                                    r.as_str()
                                        .is_some_and(|s| s.eq_ignore_ascii_case(&rule_line))
                                });
                                if !already {
                                    rules_out.push(Value::String(rule_line));
                                }
                            }
                        }
                        let has_geosite_cn = rules_out.iter().any(|r| {
                            r.as_str()
                                .is_some_and(|s| s.to_ascii_uppercase().starts_with("GEOSITE,CN,"))
                        });
                        if !has_geosite_cn {
                            rules_out.push(Value::String("GEOSITE,cn,DIRECT".to_string()));
                        }
                        let has_geoip_cn = rules_out.iter().any(|r| {
                            r.as_str()
                                .is_some_and(|s| s.to_ascii_uppercase().starts_with("GEOIP,CN,"))
                        });
                        if !has_geoip_cn {
                            rules_out.push(Value::String("GEOIP,cn,DIRECT,no-resolve".to_string()));
                        }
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
                    let raw_payload = tr.payload.trim();
                    if raw_payload.is_empty() {
                        continue;
                    }
                    if !geo_emitted
                        && (rt.geo_routing.bypass_cn || rt.geo_routing.block_ads)
                        && is_catch_all_traffic_rule(tr)
                    {
                        emit_mihomo_geo_rules(&mut rules, &mut geo_emitted);
                    }
                    let target = if should_redirect_sub_group_rule(
                        &rt.default_outbound,
                        tr,
                        &groups_by_id,
                        &group_dispositions,
                    ) {
                        default_outbound_tag.clone()
                    } else {
                        outbound_index.resolve_tag(
                            &tr.target,
                            &rt.default_outbound,
                            "DIRECT",
                            "REJECT",
                        )
                    };
                    if tr.kind == TrafficRuleKind::ProcessName {
                        rules.push(Value::String(format_mihomo_process_name_rule(
                            raw_payload,
                            &target,
                        )));
                        continue;
                    }
                    if tr.kind == TrafficRuleKind::ProcessPath {
                        rules.push(Value::String(format_mihomo_process_path_rule(
                            raw_payload,
                            &target,
                        )));
                        continue;
                    }

                    let is_wildcard_suffix = tr.kind == TrafficRuleKind::DomainSuffix
                        && matches!(raw_payload, "." | "*" | "*." | "+.");
                    let payload = if is_wildcard_suffix {
                        "*".to_string()
                    } else {
                        match tr.kind {
                            TrafficRuleKind::GeoSite => raw_payload
                                .strip_prefix("geosite-")
                                .or_else(|| raw_payload.strip_prefix("GEOSITE-"))
                                .unwrap_or(raw_payload)
                                .to_string(),
                            TrafficRuleKind::GeoIp => raw_payload
                                .strip_prefix("geoip-")
                                .or_else(|| raw_payload.strip_prefix("GEOIP-"))
                                .unwrap_or(raw_payload)
                                .to_string(),
                            TrafficRuleKind::DstPort | TrafficRuleKind::SrcPort => {
                                raw_payload.replace(':', "-")
                            }
                            _ => raw_payload.to_string(),
                        }
                    };
                    let effective_kind = if is_wildcard_suffix {
                        TrafficRuleKind::DomainWildcard
                    } else if tr.kind == TrafficRuleKind::IpCidr && tr.source_match {
                        TrafficRuleKind::SrcIpCidr
                    } else {
                        tr.kind
                    };
                    let type_name = effective_kind.clash_type_name();
                    let mut opts_suffix = String::new();
                    if tr.source_match
                        && matches!(
                            effective_kind,
                            TrafficRuleKind::IpSuffix
                                | TrafficRuleKind::GeoIp
                                | TrafficRuleKind::IpAsn
                        )
                    {
                        opts_suffix.push_str(",src");
                    }
                    if tr.no_resolve
                        && matches!(
                            effective_kind,
                            TrafficRuleKind::IpCidr
                                | TrafficRuleKind::SrcIpCidr
                                | TrafficRuleKind::IpSuffix
                                | TrafficRuleKind::GeoIp
                                | TrafficRuleKind::IpAsn
                        )
                    {
                        opts_suffix.push_str(",no-resolve");
                    }
                    rules.push(Value::String(format!(
                        "{type_name},{payload},{target}{opts_suffix}"
                    )));
                }

                emit_mihomo_geo_rules(&mut rules, &mut geo_emitted);
            }
        }

        rules.push(Value::String(format!("MATCH,{final_target}")));
        insert_kv(&mut root, "rules", Value::Sequence(rules));

        // Bidirectional human-readable name remapping around YAML & JS overrides so real-world
        // Clash Verge / Sub-Store scripts (`js-auto-region-groups`, regex filters on `p.name` / `g.name`)
        // match actual node/group names while preserving internal `node-<uuid>` / `group-<uuid>` REST tags!
        let has_any_override = (rt.config_override.enabled
            && (!rt.config_override.yaml_append.trim().is_empty()
                || bundle
                    .subscriptions
                    .iter()
                    .any(|s| s.enabled && !s.profile_override_yaml.trim().is_empty())))
            || (rt.config_override.js_enabled
                && (!rt.config_override.js_script.trim().is_empty()
                    || (opts.allow_remote_sub_js
                        && bundle
                            .subscriptions
                            .iter()
                            .any(|s| s.enabled && !s.profile_override_script.trim().is_empty()))));

        if has_any_override {
            let (tag_to_human, human_to_tag) = build_mihomo_human_alias_maps(
                bundle,
                &compiled_node_ids,
                &compiled_chain_ids,
                &extra_human_aliases,
            );
            remap_mihomo_identifiers(&mut root, &tag_to_human);
            let human_final_target = tag_to_human
                .get(&final_target)
                .cloned()
                .unwrap_or_else(|| final_target.clone());
            let proxy_alias = (human_final_target != "DIRECT" && human_final_target != "REJECT")
                .then_some(human_final_target.as_str());

            // 1. Per-subscription YAML & JS overrides (remote JS strictly opt-in via `allow_remote_sub_js`)
            for sub in bundle.subscriptions.iter().filter(|s| s.enabled) {
                if rt.config_override.enabled && !sub.profile_override_yaml.trim().is_empty() {
                    apply_yaml_deep_merge(&mut root, &sub.profile_override_yaml, proxy_alias)?;
                }
                if rt.config_override.js_enabled
                    && opts.allow_remote_sub_js
                    && !sub.profile_override_script.trim().is_empty()
                {
                    apply_js_override_to_yaml(&mut root, &sub.profile_override_script, &sub.name)?;
                }
            }

            // 2. Global Structured YAML Deep Merge & JavaScript `main(config)` Override
            if rt.config_override.enabled && !rt.config_override.yaml_append.trim().is_empty() {
                apply_yaml_deep_merge(&mut root, &rt.config_override.yaml_append, proxy_alias)?;
            }
            if rt.config_override.js_enabled && !rt.config_override.js_script.trim().is_empty() {
                apply_js_override_to_yaml(&mut root, &rt.config_override.js_script, "CoreFlow")?;
            }

            remap_mihomo_identifiers(&mut root, &human_to_tag);
        }

        // Security invariant: overrides must NEVER hijack `external-controller` port/address,
        // replace `secret` with an attacker token, enable `external-controller-unix`/`pipe`/`tls`
        // or `external-ui-url` remote zip download, or expose `listeners` / `allow-lan` beyond loopback.
        for forbidden_key in [
            "external-controller-tls",
            "external-controller-unix",
            "external-controller-pipe",
            "external-controller-cors",
            "external-ui",
            "external-ui-url",
            "external-ui-name",
        ] {
            root.remove(Value::String(forbidden_key.to_string()));
        }
        insert_kv(
            &mut root,
            "external-controller",
            Value::String(control_api_addr.clone()),
        );
        insert_kv(
            &mut root,
            "secret",
            Value::String(opts.control_api_secret.clone()),
        );
        insert_kv(&mut root, "allow-lan", Value::Bool(false));
        insert_kv(
            &mut root,
            "bind-address",
            Value::String("127.0.0.1".to_string()),
        );
        if let Some(listeners) = root
            .get_mut(Value::String("listeners".to_string()))
            .and_then(|v| v.as_sequence_mut())
        {
            for item in listeners {
                if let Some(lm) = item.as_mapping_mut() {
                    let listen_ok = lm
                        .get(Value::String("listen".to_string()))
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| s == "127.0.0.1" || s == "::1");
                    if !listen_ok {
                        insert_kv(lm, "listen", Value::String("127.0.0.1".to_string()));
                    }
                }
            }
        }

        if let Some(dns_port) = opts.local_dns_listen_port.filter(|&p| p > 0)
            && let Some(dns_map) = root
                .get_mut(Value::String("dns".to_string()))
                .and_then(|v| v.as_mapping_mut())
        {
            insert_kv(
                dns_map,
                "listen",
                Value::String(format!("127.0.0.1:{dns_port}")),
            );
        } else if let Some(dns_map) = root
            .get_mut(Value::String("dns".to_string()))
            .and_then(|v| v.as_mapping_mut())
            && let Some(listen_val) = dns_map
                .get(Value::String("listen".to_string()))
                .and_then(|v| v.as_str())
        {
            let host = listen_val
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or(listen_val);
            let port = listen_val.rsplit_once(':').map(|(_, p)| p).unwrap_or("53");
            if host != "127.0.0.1" && host != "[::1]" {
                insert_kv(
                    dns_map,
                    "listen",
                    Value::String(format!("127.0.0.1:{port}")),
                );
            }
        }

        let config_content = serde_yaml::to_string(&Value::Mapping(root))
            .map_err(|e| AdapterError::Compile(e.to_string()))?;

        Ok(CompiledArtifact {
            core_kind: CoreKind::Mihomo,
            config_filename: "mihomo.yaml".to_string(),
            config_content,
            control_api_addr,
            control_api_secret: opts.control_api_secret.clone(),
            dynamic_inbounds,
            diagnostics: Vec::new(),
        })
    }
}

fn build_mihomo_human_alias_maps(
    bundle: &UnifiedIrBundle,
    compiled_node_ids: &HashSet<NodeId>,
    compiled_chain_ids: &HashSet<ChainId>,
    extra_aliases: &[(String, String)],
) -> (HashMap<String, String>, HashMap<String, String>) {
    let mut tag_to_human = HashMap::new();
    let mut human_to_tag = HashMap::new();
    let mut used_names: HashSet<String> = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "COMPATIBLE",
        "GLOBAL",
        "PROXY",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    let mut register = |internal_tag: String, raw_human: &str| {
        let base = raw_human.trim();
        let candidate_base = if base.is_empty() || base.contains(',') {
            internal_tag.clone()
        } else {
            base.to_string()
        };
        let mut chosen = candidate_base.clone();
        let mut suffix = 2usize;
        while !used_names.insert(chosen.clone()) {
            chosen = format!("{candidate_base} ({suffix})");
            suffix += 1;
        }
        tag_to_human.insert(internal_tag.clone(), chosen.clone());
        human_to_tag.insert(chosen, internal_tag);
    };

    for g in &bundle.proxy_groups {
        register(group_tag(g.id), &g.name);
    }
    for n in &bundle.nodes {
        if compiled_node_ids.contains(&n.id) {
            register(node_tag(n.id), &n.name);
        }
    }
    for c in &bundle.chains {
        if !compiled_chain_ids.contains(&c.id) {
            continue;
        }
        let len = c.hop_len();
        for idx in 0..len {
            let human = if idx + 1 == len {
                c.name.clone()
            } else {
                format!("{} [hop {}]", c.name, idx + 1)
            };
            register(chain_hop_tag(c.id, idx), &human);
        }
    }
    for (tag, human) in extra_aliases {
        register(tag.clone(), human);
    }

    (tag_to_human, human_to_tag)
}

fn remap_mihomo_identifiers(root: &mut Mapping, map: &HashMap<String, String>) {
    if map.is_empty() {
        return;
    }

    if let Some(proxies) = root
        .get_mut(Value::String("proxies".to_string()))
        .and_then(|v| v.as_sequence_mut())
    {
        for proxy in proxies {
            if let Some(pm) = proxy.as_mapping_mut() {
                for field in ["name", "dialer-proxy"] {
                    let key = Value::String(field.to_string());
                    if let Some(cur) = pm.get(&key).and_then(|v| v.as_str())
                        && let Some(mapped) = map.get(cur)
                    {
                        pm.insert(key, Value::String(mapped.clone()));
                    }
                }
            }
        }
    }

    if let Some(groups) = root
        .get_mut(Value::String("proxy-groups".to_string()))
        .and_then(|v| v.as_sequence_mut())
    {
        for grp in groups {
            if let Some(gm) = grp.as_mapping_mut() {
                let name_key = Value::String("name".to_string());
                if let Some(cur) = gm.get(&name_key).and_then(|v| v.as_str())
                    && cur != "GLOBAL"
                    && let Some(mapped) = map.get(cur)
                {
                    gm.insert(name_key, Value::String(mapped.clone()));
                }
                if let Some(members) = gm
                    .get_mut(Value::String("proxies".to_string()))
                    .and_then(|v| v.as_sequence_mut())
                {
                    for member in members {
                        if let Some(cur) = member.as_str()
                            && let Some(mapped) = map.get(cur)
                        {
                            *member = Value::String(mapped.clone());
                        }
                    }
                }
            }
        }
    }

    if let Some(rules) = root
        .get_mut(Value::String("rules".to_string()))
        .and_then(|v| v.as_sequence_mut())
    {
        for rule in rules {
            if let Some(line) = rule.as_str()
                && let Some(remapped) = remap_mihomo_rule_target(line, map)
            {
                *rule = Value::String(remapped);
            }
        }
    }
}

fn remap_mihomo_rule_target(line: &str, map: &HashMap<String, String>) -> Option<String> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("MATCH,") {
        let target = rest.trim();
        return map.get(target).map(|m| format!("MATCH,{m}"));
    }

    // Handle compound rules with balanced parentheses: `AND,((...),(...)),TARGET[,OPTS]`
    let (head_key, after_key) = trimmed.split_once(',')?;
    if matches!(
        head_key.trim().to_ascii_uppercase().as_str(),
        "AND" | "OR" | "NOT"
    ) {
        let mut depth = 0i32;
        let mut split_idx = None;
        for (idx, ch) in after_key.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    split_idx = Some(idx);
                    break;
                }
                _ => {}
            }
        }
        let comma_pos = split_idx?;
        let expr_part = &after_key[..comma_pos];
        let tail = &after_key[comma_pos + 1..];
        let (target, suffix) = match tail.split_once(',') {
            Some((t, rest)) => (t.trim(), Some(rest)),
            None => (tail.trim(), None),
        };
        let mapped = map.get(target)?;
        return Some(match suffix {
            Some(rest) => format!("{head_key},{expr_part},{mapped},{rest}"),
            None => format!("{head_key},{expr_part},{mapped}"),
        });
    }

    // Handle `DOMAIN-REGEX` whose regex payload may contain `{m,n}` quantifier commas:
    // `DOMAIN-REGEX,^foo{1,3}\.bar$,TARGET[,no-resolve]`
    if head_key.trim().eq_ignore_ascii_case("DOMAIN-REGEX") {
        let mut suffix_flags: Vec<&str> = Vec::new();
        let mut body = after_key.trim();
        while let Some((left, right)) = body.rsplit_once(',') {
            let r = right.trim();
            if r.eq_ignore_ascii_case("no-resolve") || r.eq_ignore_ascii_case("src") {
                suffix_flags.push(r);
                body = left.trim();
            } else {
                break;
            }
        }
        let (regex_expr, target_part) = body.rsplit_once(',')?;
        let mapped = map.get(target_part.trim())?;
        suffix_flags.reverse();
        let mut rebuilt = format!("{head_key},{},{mapped}", regex_expr.trim());
        for flag in suffix_flags {
            rebuilt.push(',');
            rebuilt.push_str(flag);
        }
        return Some(rebuilt);
    }

    // Standard rule: `TYPE,PAYLOAD,TARGET[,OPTS...]`
    let (payload, tail) = after_key.split_once(',')?;
    let (target, suffix) = match tail.split_once(',') {
        Some((t, rest)) => (t.trim(), Some(rest)),
        None => (tail.trim(), None),
    };
    let mapped = map.get(target)?;
    Some(match suffix {
        Some(rest) => format!("{head_key},{payload},{mapped},{rest}"),
        None => format!("{head_key},{payload},{mapped}"),
    })
}

fn compile_mihomo_proxy(
    node: &StandaloneNode,
    name: String,
    dialer_proxy: Option<String>,
) -> Result<Value> {
    let mut m = Mapping::new();
    insert_kv(&mut m, "name", Value::String(name));
    insert_kv(&mut m, "server", Value::String(node.server.clone()));
    let omit_port = matches!(
        &node.protocol,
        ProtocolConfig::Mieru(cfg) if cfg.port_range.as_deref().is_some_and(|p| !p.trim().is_empty())
    );
    if !omit_port {
        insert_kv(&mut m, "port", Value::Number(node.port.into()));
    }
    insert_kv(&mut m, "udp", Value::Bool(node.dial_opts.udp));

    if node.dial_opts.tfo {
        insert_kv(&mut m, "tfo", Value::Bool(true));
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
        let mut smux = Mapping::new();
        insert_kv(&mut smux, "enabled", Value::Bool(true));
        insert_kv(
            &mut smux,
            "protocol",
            Value::String(
                node.dial_opts
                    .mux_protocol
                    .clone()
                    .unwrap_or_else(|| "h2mux".to_string()),
            ),
        );
        if let Some(ms) = node.dial_opts.mux_max_streams {
            insert_kv(&mut smux, "max-streams", Value::Number(ms.into()));
        }
        insert_kv(&mut m, "smux", Value::Mapping(smux));
    }

    match &node.protocol {
        ProtocolConfig::Vless(cfg) => {
            insert_kv(&mut m, "type", Value::String("vless".to_string()));
            insert_kv(&mut m, "uuid", Value::String(cfg.uuid.clone()));
            if let Some(flow) = &cfg.flow
                && !flow.is_empty()
            {
                insert_kv(&mut m, "flow", Value::String(flow.clone()));
            }
            let tls_on = cfg.tls.enabled || cfg.tls.reality.is_some();
            insert_kv(&mut m, "tls", Value::Bool(tls_on));
            insert_kv(&mut m, "skip-cert-verify", Value::Bool(cfg.tls.insecure));
            if let Some(sni) = &cfg.tls.server_name
                && !sni.is_empty()
            {
                insert_kv(&mut m, "servername", Value::String(sni.clone()));
            }
            if !cfg.tls.alpn.is_empty() {
                insert_kv(
                    &mut m,
                    "alpn",
                    Value::Sequence(cfg.tls.alpn.iter().cloned().map(Value::String).collect()),
                );
            }
            if let Some(fp) = &cfg.tls.fingerprint
                && !fp.is_empty()
            {
                insert_kv(&mut m, "client-fingerprint", Value::String(fp.clone()));
            } else if cfg.tls.reality.is_some() {
                insert_kv(
                    &mut m,
                    "client-fingerprint",
                    Value::String("chrome".to_string()),
                );
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin
                && !pin.is_empty()
            {
                insert_kv(&mut m, "fingerprint", Value::String(pin.clone()));
            }
            if let Some(reality) = &cfg.tls.reality {
                let mut ro = Mapping::new();
                insert_kv(
                    &mut ro,
                    "public-key",
                    Value::String(reality.public_key.clone()),
                );
                insert_kv(&mut ro, "short-id", Value::String(reality.short_id.clone()));
                insert_kv(&mut m, "reality-opts", Value::Mapping(ro));
            }
            if tls_on {
                apply_mihomo_tls_dial_opts(&mut m, &cfg.tls, &node.dial_opts);
            }
            apply_mihomo_transport(&mut m, &cfg.transport, &node.name)?;
        }
        ProtocolConfig::Hysteria2(cfg) => {
            insert_kv(&mut m, "type", Value::String("hysteria2".to_string()));
            insert_kv(&mut m, "password", Value::String(cfg.password.clone()));
            if let Some(up) = cfg.up_mbps {
                insert_kv(&mut m, "up", Value::String(format!("{up} Mbps")));
            }
            if let Some(down) = cfg.down_mbps {
                insert_kv(&mut m, "down", Value::String(format!("{down} Mbps")));
            }
            if let Some(sni) = &cfg.tls.server_name
                && !sni.is_empty()
            {
                insert_kv(&mut m, "sni", Value::String(sni.clone()));
            }
            if !cfg.tls.alpn.is_empty() {
                insert_kv(
                    &mut m,
                    "alpn",
                    Value::Sequence(cfg.tls.alpn.iter().cloned().map(Value::String).collect()),
                );
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin
                && !pin.is_empty()
            {
                insert_kv(&mut m, "fingerprint", Value::String(pin.clone()));
            }
            insert_kv(&mut m, "skip-cert-verify", Value::Bool(cfg.tls.insecure));
            apply_mihomo_tls_dial_opts(&mut m, &cfg.tls, &node.dial_opts);
            if let Some(obfs) = &cfg.obfs {
                insert_kv(&mut m, "obfs", Value::String(obfs.obfs_type.clone()));
                insert_kv(
                    &mut m,
                    "obfs-password",
                    Value::String(obfs.password.clone()),
                );
            }
            if let Some(hop) = &cfg.port_hopping {
                insert_kv(
                    &mut m,
                    "ports",
                    Value::String(format!("{}-{}", hop.start_port, hop.end_port)),
                );
                insert_kv(
                    &mut m,
                    "hop-interval",
                    Value::Number(hop.hop_interval_secs.max(5).into()),
                );
            }
        }
        ProtocolConfig::TuicV5(cfg) => {
            insert_kv(&mut m, "type", Value::String("tuic".to_string()));
            insert_kv(&mut m, "uuid", Value::String(cfg.uuid.clone()));
            insert_kv(&mut m, "password", Value::String(cfg.password.clone()));
            insert_kv(
                &mut m,
                "congestion-controller",
                Value::String(cfg.congestion_control.clone()),
            );
            insert_kv(
                &mut m,
                "udp-relay-mode",
                Value::String(cfg.udp_relay_mode.clone()),
            );
            if cfg.zero_rtt {
                insert_kv(&mut m, "reduce-rtt", Value::Bool(true));
            }
            if cfg.disable_sni {
                insert_kv(&mut m, "disable-sni", Value::Bool(true));
            } else if let Some(sni) = &cfg.tls.server_name
                && !sni.is_empty()
            {
                insert_kv(&mut m, "sni", Value::String(sni.clone()));
            }
            if !cfg.tls.alpn.is_empty() {
                insert_kv(
                    &mut m,
                    "alpn",
                    Value::Sequence(cfg.tls.alpn.iter().cloned().map(Value::String).collect()),
                );
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin
                && !pin.is_empty()
            {
                insert_kv(&mut m, "fingerprint", Value::String(pin.clone()));
            }
            insert_kv(&mut m, "skip-cert-verify", Value::Bool(cfg.tls.insecure));
            apply_mihomo_tls_dial_opts(&mut m, &cfg.tls, &node.dial_opts);
        }
        ProtocolConfig::AnyTls(cfg) => {
            insert_kv(&mut m, "type", Value::String("anytls".to_string()));
            insert_kv(&mut m, "password", Value::String(cfg.password.clone()));
            if let Some(sni) = &cfg.tls.server_name
                && !sni.is_empty()
            {
                insert_kv(&mut m, "sni", Value::String(sni.clone()));
            }
            insert_kv(&mut m, "skip-cert-verify", Value::Bool(cfg.tls.insecure));
            if let Some(fp) = &cfg.tls.fingerprint
                && !fp.is_empty()
            {
                insert_kv(&mut m, "client-fingerprint", Value::String(fp.clone()));
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin
                && !pin.is_empty()
            {
                insert_kv(&mut m, "fingerprint", Value::String(pin.clone()));
            }
            if !cfg.tls.alpn.is_empty() {
                insert_kv(
                    &mut m,
                    "alpn",
                    Value::Sequence(cfg.tls.alpn.iter().cloned().map(Value::String).collect()),
                );
            }
            apply_mihomo_tls_dial_opts(&mut m, &cfg.tls, &node.dial_opts);
            if let Some(check) = cfg.idle_session_check_interval_secs {
                insert_kv(
                    &mut m,
                    "idle-session-check-interval",
                    Value::Number(check.into()),
                );
            }
            if let Some(timeout) = cfg.idle_session_timeout_secs {
                insert_kv(
                    &mut m,
                    "idle-session-timeout",
                    Value::Number(timeout.into()),
                );
            }
            if let Some(min_idle) = cfg.min_idle_session {
                insert_kv(&mut m, "min-idle-session", Value::Number(min_idle.into()));
            }
        }
        ProtocolConfig::Shadowsocks(cfg) => {
            insert_kv(&mut m, "type", Value::String("ss".to_string()));
            insert_kv(&mut m, "cipher", Value::String(cfg.method.clone()));
            insert_kv(&mut m, "password", Value::String(cfg.password.clone()));
            if node.dial_opts.udp && node.dial_opts.udp_over_tcp {
                insert_kv(&mut m, "udp-over-tcp", Value::Bool(true));
            }
            if let Some(plugin) = &cfg.plugin
                && !plugin.trim().is_empty()
            {
                insert_kv(&mut m, "plugin", Value::String(plugin.trim().to_string()));
                if let Some(opts) = &cfg.plugin_opts
                    && !opts.trim().is_empty()
                {
                    let mut po = Mapping::new();
                    for pair in opts.split(';') {
                        if let Some((k, v)) = pair.split_once('=') {
                            let ks = k.trim();
                            let vs = v.trim();
                            if !ks.is_empty() {
                                let val = if vs.eq_ignore_ascii_case("true") {
                                    Value::Bool(true)
                                } else if vs.eq_ignore_ascii_case("false") {
                                    Value::Bool(false)
                                } else {
                                    Value::String(vs.to_string())
                                };
                                insert_kv(&mut po, ks, val);
                            }
                        }
                    }
                    if !po.is_empty() {
                        insert_kv(&mut m, "plugin-opts", Value::Mapping(po));
                    }
                }
            }
        }
        ProtocolConfig::WireGuard(cfg) => {
            insert_kv(&mut m, "type", Value::String("wireguard".to_string()));
            insert_kv(
                &mut m,
                "private-key",
                Value::String(cfg.private_key.clone()),
            );
            insert_kv(
                &mut m,
                "public-key",
                Value::String(cfg.peer_public_key.clone()),
            );
            if let Some(psk) = &cfg.preshared_key
                && !psk.trim().is_empty()
            {
                insert_kv(&mut m, "pre-shared-key", Value::String(psk.clone()));
            }
            let mut v4_set = false;
            let mut v6_set = false;
            for addr in &cfg.local_addresses {
                let raw_ip = addr.split('/').next().unwrap_or(addr).trim();
                if let Ok(ip) = raw_ip.parse::<IpAddr>() {
                    match ip {
                        IpAddr::V4(_) if !v4_set => {
                            insert_kv(&mut m, "ip", Value::String(raw_ip.to_string()));
                            v4_set = true;
                        }
                        IpAddr::V6(_) if !v6_set => {
                            insert_kv(&mut m, "ipv6", Value::String(raw_ip.to_string()));
                            v6_set = true;
                        }
                        _ => {}
                    }
                }
            }
            if !v4_set
                && !v6_set
                && let Some(first) = cfg.local_addresses.first()
            {
                insert_kv(
                    &mut m,
                    "ip",
                    Value::String(first.split('/').next().unwrap_or(first).to_string()),
                );
            }
            insert_kv(&mut m, "mtu", Value::Number(cfg.mtu.into()));
            if let Some(res) = cfg.reserved {
                insert_kv(
                    &mut m,
                    "reserved",
                    Value::Sequence(res.into_iter().map(|b| Value::Number(b.into())).collect()),
                );
            }
        }
        ProtocolConfig::Trojan(cfg) => {
            insert_kv(&mut m, "type", Value::String("trojan".to_string()));
            insert_kv(&mut m, "password", Value::String(cfg.password.clone()));
            if let Some(sni) = &cfg.tls.server_name
                && !sni.is_empty()
            {
                insert_kv(&mut m, "sni", Value::String(sni.clone()));
            }
            if !cfg.tls.alpn.is_empty() {
                insert_kv(
                    &mut m,
                    "alpn",
                    Value::Sequence(cfg.tls.alpn.iter().cloned().map(Value::String).collect()),
                );
            }
            if let Some(fp) = &cfg.tls.fingerprint
                && !fp.is_empty()
            {
                insert_kv(&mut m, "client-fingerprint", Value::String(fp.clone()));
            } else if cfg.tls.reality.is_some() {
                insert_kv(
                    &mut m,
                    "client-fingerprint",
                    Value::String("chrome".to_string()),
                );
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin
                && !pin.is_empty()
            {
                insert_kv(&mut m, "fingerprint", Value::String(pin.clone()));
            }
            if let Some(reality) = &cfg.tls.reality {
                let mut ro = Mapping::new();
                insert_kv(
                    &mut ro,
                    "public-key",
                    Value::String(reality.public_key.clone()),
                );
                insert_kv(&mut ro, "short-id", Value::String(reality.short_id.clone()));
                insert_kv(&mut m, "reality-opts", Value::Mapping(ro));
            }
            insert_kv(&mut m, "skip-cert-verify", Value::Bool(cfg.tls.insecure));
            apply_mihomo_tls_dial_opts(&mut m, &cfg.tls, &node.dial_opts);
            apply_mihomo_transport(&mut m, &cfg.transport, &node.name)?;
        }
        ProtocolConfig::Socks5(cfg) => {
            insert_kv(&mut m, "type", Value::String("socks5".to_string()));
            if node.dial_opts.udp && node.dial_opts.udp_over_tcp {
                insert_kv(&mut m, "udp-over-tcp", Value::Bool(true));
            }
            if let Some(u) = &cfg.username
                && !u.is_empty()
            {
                insert_kv(&mut m, "username", Value::String(u.clone()));
            }
            if let Some(p) = &cfg.password
                && !p.is_empty()
            {
                insert_kv(&mut m, "password", Value::String(p.clone()));
            }
            if let Some(tls) = &cfg.tls
                && tls.enabled
            {
                insert_kv(&mut m, "tls", Value::Bool(true));
                insert_kv(&mut m, "skip-cert-verify", Value::Bool(tls.insecure));
                if let Some(sni) = &tls.server_name
                    && !sni.is_empty()
                {
                    insert_kv(&mut m, "sni", Value::String(sni.clone()));
                }
                if let Some(pin) = &tls.cert_sha256_pin
                    && !pin.is_empty()
                {
                    insert_kv(&mut m, "fingerprint", Value::String(pin.clone()));
                }
                apply_mihomo_tls_dial_opts(&mut m, tls, &node.dial_opts);
            }
        }
        ProtocolConfig::Vmess(cfg) => {
            let cipher = if cfg.security.trim().is_empty() {
                "auto"
            } else {
                cfg.security.trim()
            };
            let tls_on = cfg.tls.enabled || cfg.tls.reality.is_some();
            insert_kv(&mut m, "type", Value::String("vmess".to_string()));
            insert_kv(&mut m, "uuid", Value::String(cfg.uuid.clone()));
            insert_kv(&mut m, "alterId", Value::Number(cfg.alter_id.into()));
            insert_kv(&mut m, "cipher", Value::String(cipher.to_string()));
            insert_kv(&mut m, "tls", Value::Bool(tls_on));
            insert_kv(&mut m, "skip-cert-verify", Value::Bool(cfg.tls.insecure));
            if let Some(sni) = &cfg.tls.server_name
                && !sni.is_empty()
            {
                insert_kv(&mut m, "servername", Value::String(sni.clone()));
            }
            if let Some(fp) = &cfg.tls.fingerprint
                && !fp.is_empty()
            {
                insert_kv(&mut m, "client-fingerprint", Value::String(fp.clone()));
            } else if cfg.tls.reality.is_some() {
                insert_kv(
                    &mut m,
                    "client-fingerprint",
                    Value::String("chrome".to_string()),
                );
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin
                && !pin.is_empty()
            {
                insert_kv(&mut m, "fingerprint", Value::String(pin.clone()));
            }
            if let Some(reality) = &cfg.tls.reality {
                let mut ro = Mapping::new();
                insert_kv(
                    &mut ro,
                    "public-key",
                    Value::String(reality.public_key.clone()),
                );
                insert_kv(&mut ro, "short-id", Value::String(reality.short_id.clone()));
                insert_kv(&mut m, "reality-opts", Value::Mapping(ro));
            }
            if !cfg.tls.alpn.is_empty() {
                insert_kv(
                    &mut m,
                    "alpn",
                    Value::Sequence(cfg.tls.alpn.iter().cloned().map(Value::String).collect()),
                );
            }
            if tls_on {
                apply_mihomo_tls_dial_opts(&mut m, &cfg.tls, &node.dial_opts);
            }
            apply_mihomo_transport(&mut m, &cfg.transport, &node.name)?;
        }
        ProtocolConfig::HttpProxy(cfg) => {
            insert_kv(&mut m, "type", Value::String("http".to_string()));
            if let Some(u) = &cfg.username
                && !u.is_empty()
            {
                insert_kv(&mut m, "username", Value::String(u.clone()));
            }
            if let Some(p) = &cfg.password
                && !p.is_empty()
            {
                insert_kv(&mut m, "password", Value::String(p.clone()));
            }
            if cfg.tls.enabled {
                insert_kv(&mut m, "tls", Value::Bool(true));
                insert_kv(&mut m, "skip-cert-verify", Value::Bool(cfg.tls.insecure));
                if let Some(sni) = &cfg.tls.server_name
                    && !sni.is_empty()
                {
                    insert_kv(&mut m, "sni", Value::String(sni.clone()));
                }
                if let Some(pin) = &cfg.tls.cert_sha256_pin
                    && !pin.is_empty()
                {
                    insert_kv(&mut m, "fingerprint", Value::String(pin.clone()));
                }
                apply_mihomo_tls_dial_opts(&mut m, &cfg.tls, &node.dial_opts);
            }
        }
        ProtocolConfig::Ssh(cfg) => {
            let username = if cfg.user.trim().is_empty() {
                "root".to_string()
            } else {
                cfg.user.trim().to_string()
            };
            insert_kv(&mut m, "type", Value::String("ssh".to_string()));
            insert_kv(&mut m, "username", Value::String(username));
            if let Some(p) = &cfg.password
                && !p.is_empty()
            {
                insert_kv(&mut m, "password", Value::String(p.clone()));
            }
            if let Some(pk) = &cfg.private_key
                && !pk.trim().is_empty()
            {
                insert_kv(&mut m, "private-key", Value::String(pk.clone()));
            }
            if let Some(pp) = &cfg.private_key_passphrase
                && !pp.is_empty()
            {
                insert_kv(&mut m, "private-key-passphrase", Value::String(pp.clone()));
            }
            if let Some(hk) = &cfg.host_key
                && !hk.trim().is_empty()
            {
                insert_kv(
                    &mut m,
                    "host-key",
                    Value::Sequence(vec![Value::String(hk.trim().to_string())]),
                );
            }
        }
        ProtocolConfig::Ssr(cfg) => {
            insert_kv(&mut m, "type", Value::String("ssr".to_string()));
            insert_kv(&mut m, "cipher", Value::String(cfg.method.clone()));
            insert_kv(&mut m, "password", Value::String(cfg.password.clone()));
            insert_kv(&mut m, "protocol", Value::String(cfg.protocol.clone()));
            if let Some(pp) = &cfg.protocol_param
                && !pp.is_empty()
            {
                insert_kv(&mut m, "protocol-param", Value::String(pp.clone()));
            }
            insert_kv(&mut m, "obfs", Value::String(cfg.obfs.clone()));
            if let Some(op) = &cfg.obfs_param
                && !op.is_empty()
            {
                insert_kv(&mut m, "obfs-param", Value::String(op.clone()));
            }
        }
        ProtocolConfig::Snell(cfg) => {
            insert_kv(&mut m, "type", Value::String("snell".to_string()));
            insert_kv(&mut m, "psk", Value::String(cfg.psk.clone()));
            insert_kv(&mut m, "version", Value::Number(cfg.version.into()));
            if let Some(mode) = &cfg.obfs_mode
                && !mode.is_empty()
            {
                let mut oo = Mapping::new();
                insert_kv(&mut oo, "mode", Value::String(mode.clone()));
                if let Some(h) = &cfg.obfs_host
                    && !h.is_empty()
                {
                    insert_kv(&mut oo, "host", Value::String(h.clone()));
                }
                insert_kv(&mut m, "obfs-opts", Value::Mapping(oo));
            }
        }
        ProtocolConfig::Hysteria(cfg) => {
            insert_kv(&mut m, "type", Value::String("hysteria".to_string()));
            insert_kv(&mut m, "auth-str", Value::String(cfg.auth_str.clone()));
            insert_kv(&mut m, "protocol", Value::String(cfg.protocol.clone()));
            if let Some(up) = cfg.up_mbps {
                insert_kv(&mut m, "up", Value::String(format!("{up} Mbps")));
            }
            if let Some(down) = cfg.down_mbps {
                insert_kv(&mut m, "down", Value::String(format!("{down} Mbps")));
            }
            if let Some(obfs) = &cfg.obfs
                && !obfs.is_empty()
            {
                insert_kv(&mut m, "obfs", Value::String(obfs.clone()));
            }
            if let Some(sni) = &cfg.tls.server_name
                && !sni.is_empty()
            {
                insert_kv(&mut m, "sni", Value::String(sni.clone()));
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin
                && !pin.is_empty()
            {
                insert_kv(&mut m, "fingerprint", Value::String(pin.clone()));
            }
            insert_kv(&mut m, "skip-cert-verify", Value::Bool(cfg.tls.insecure));
            apply_mihomo_tls_dial_opts(&mut m, &cfg.tls, &node.dial_opts);
        }
        ProtocolConfig::Mieru(cfg) => {
            insert_kv(&mut m, "type", Value::String("mieru".to_string()));
            insert_kv(&mut m, "username", Value::String(cfg.username.clone()));
            insert_kv(&mut m, "password", Value::String(cfg.password.clone()));
            insert_kv(&mut m, "transport", Value::String(cfg.transport.clone()));
            if let Some(mux) = &cfg.multiplexing
                && !mux.is_empty()
            {
                insert_kv(&mut m, "multiplexing", Value::String(mux.clone()));
            }
            if let Some(pr) = &cfg.port_range
                && !pr.is_empty()
            {
                insert_kv(&mut m, "port-range", Value::String(pr.clone()));
            }
        }
    }

    if let Some(dp) = dialer_proxy {
        insert_kv(&mut m, "dialer-proxy", Value::String(dp));
    }

    Ok(Value::Mapping(m))
}

fn apply_mihomo_tls_dial_opts(m: &mut Mapping, tls: &TlsSettings, dial_opts: &NodeDialOptions) {
    // Prevent unverified TLS if user configured a pin alongside `insecure: true`:
    // Mihomo enforces `fingerprint` even when `skip-cert-verify: true` ONLY if `fingerprint` is valid;
    // force `skip-cert-verify: false` if a pin was requested with invalid length.
    if let Some(pin) = tls.cert_sha256_pin.as_deref()
        && !pin.trim().is_empty()
    {
        let hex_clean: String = pin.chars().filter(|c| *c != ':').collect();
        let valid_hex = hex_clean.len() == 64 && hex_clean.chars().all(|c| c.is_ascii_hexdigit());
        let valid_b64 = pin.trim().len() >= 43 && pin.trim().len() <= 45;
        if !valid_hex && !valid_b64 {
            insert_kv(m, "skip-cert-verify", Value::Bool(false));
        }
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
        insert_kv(m, "certificate", Value::String(cert_pem.to_string()));
        insert_kv(m, "private-key", Value::String(key_pem.to_string()));
    }

    if dial_opts.ech_enabled {
        let mut ech = Mapping::new();
        insert_kv(&mut ech, "enable", Value::Bool(true));
        if let Some(cfg) = dial_opts
            .ech_config
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            insert_kv(&mut ech, "config", Value::String(cfg.to_string()));
        }
        insert_kv(m, "ech-opts", Value::Mapping(ech));
    }
}

fn apply_mihomo_transport(
    m: &mut Mapping,
    transport: &TransportSettings,
    node_name: &str,
) -> Result<()> {
    match transport {
        TransportSettings::Tcp => {}
        TransportSettings::Ws { path, host } => {
            insert_kv(m, "network", Value::String("ws".to_string()));
            let mut ws = Mapping::new();
            insert_kv(&mut ws, "path", Value::String(path.clone()));
            if let Some(h) = host {
                let mut headers = Mapping::new();
                insert_kv(&mut headers, "Host", Value::String(h.clone()));
                insert_kv(&mut ws, "headers", Value::Mapping(headers));
            }
            insert_kv(m, "ws-opts", Value::Mapping(ws));
        }
        TransportSettings::Grpc { service_name } => {
            insert_kv(m, "network", Value::String("grpc".to_string()));
            let mut grpc = Mapping::new();
            insert_kv(
                &mut grpc,
                "grpc-service-name",
                Value::String(service_name.clone()),
            );
            insert_kv(m, "grpc-opts", Value::Mapping(grpc));
        }
        TransportSettings::HttpUpgrade { path, host } => {
            insert_kv(m, "network", Value::String("ws".to_string()));
            let mut ws = Mapping::new();
            insert_kv(&mut ws, "path", Value::String(path.clone()));
            insert_kv(&mut ws, "v2ray-http-upgrade", Value::Bool(true));
            if let Some(h) = host {
                let mut headers = Mapping::new();
                insert_kv(&mut headers, "Host", Value::String(h.clone()));
                insert_kv(&mut ws, "headers", Value::Mapping(headers));
            }
            insert_kv(m, "ws-opts", Value::Mapping(ws));
        }
        TransportSettings::Xhttp { .. } => {
            return Err(AdapterError::Incompatible(coreflow_ir::trf!(
                "Mihomo 不支持节点「{node_name}」使用的 XHTTP (SplitHTTP) 传输层，请切换至 Xray-core",
                "Mihomo does not support the XHTTP (SplitHTTP) transport of node \"{node_name}\"; switch to Xray-core"
            )));
        }
    }
    Ok(())
}

fn insert_kv(map: &mut Mapping, key: &str, val: Value) {
    map.insert(Value::String(key.to_string()), val);
}

fn format_mihomo_process_name_rule(name: &str, target: &str) -> String {
    if name.contains(',') {
        format!(
            "PROCESS-NAME-REGEX,^{}$,{target}",
            regex_escape_no_comma(name)
        )
    } else {
        format!("PROCESS-NAME,{name},{target}")
    }
}

fn format_mihomo_process_path_rule(path: &str, target: &str) -> String {
    if path.contains('*') || path.contains(',') {
        let pattern = wildcard_path_to_regex(path);
        format!("PROCESS-PATH-REGEX,{pattern},{target}")
    } else {
        format!("PROCESS-PATH,{path},{target}")
    }
}

fn regex_escape_no_comma(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        if ch == ',' {
            out.push_str("\\x2c");
        } else if matches!(
            ch,
            '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
        ) {
            out.push('\\');
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out
}

fn wildcard_path_to_regex(path: &str) -> String {
    let mut out = String::from("^");
    for ch in path.chars() {
        if ch == '*' {
            out.push_str(".*");
        } else if ch == ',' {
            out.push_str("\\x2c");
        } else if matches!(
            ch,
            '.' | '+' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
        ) {
            out.push('\\');
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out.push('$');
    out
}
