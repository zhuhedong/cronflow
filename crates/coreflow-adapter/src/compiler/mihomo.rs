use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use coreflow_ir::{
    AppMatcher, CoreKind, EngineMode, GroupId, NodeId, OutboundTarget, ProtocolConfig,
    ProxyGroupKind, RoutingMode, StandaloneNode, TrafficRuleKind, TransportSettings,
    UnifiedIrBundle, normalize_ruleset_behavior, normalize_ruleset_format, sanitize_ruleset_stem,
};
use serde_yaml::{Mapping, Value};

use crate::compiler::{
    CompileOptions, CompiledArtifact, CoreCompiler, build_dynamic_inbound_map, chain_hop_tag,
    group_tag, node_tag, resolve_outbound_tag,
};
use crate::override_engine::{apply_js_override_to_yaml, apply_yaml_deep_merge};
use crate::sub_sync::apply_github_mirror_url;
use crate::{AdapterError, Result};

pub struct MihomoCompiler;

impl CoreCompiler for MihomoCompiler {
    fn kind(&self) -> CoreKind {
        CoreKind::Mihomo
    }

    fn compile(&self, bundle: &UnifiedIrBundle, opts: &CompileOptions) -> Result<CompiledArtifact> {
        let rt = &bundle.runtime;
        let nodes_by_id: HashMap<NodeId, &StandaloneNode> =
            bundle.nodes.iter().map(|n| (n.id, n)).collect();
        let group_ids: HashSet<GroupId> = bundle.proxy_groups.iter().map(|g| g.id).collect();

        let use_dynamic = opts.use_dynamic_inbound_mapping
            || matches!(rt.engine_mode, EngineMode::NeAppProxy | EngineMode::WinDivert);
        let dynamic_inbounds = if use_dynamic {
            build_dynamic_inbound_map(bundle, opts.dynamic_port_base, "DIRECT", "REJECT")?
        } else {
            Vec::new()
        };

        let mode_str = match rt.routing_mode {
            RoutingMode::Rule => "rule",
            RoutingMode::Global => "global",
            RoutingMode::Direct => "direct",
        };
        let mut root = Mapping::new();
        insert_kv(&mut root, "mixed-port", Value::Number(rt.mixed_port.into()));
        insert_kv(&mut root, "allow-lan", Value::Bool(false));
        insert_kv(&mut root, "mode", Value::String(mode_str.to_string()));
        insert_kv(&mut root, "log-level", Value::String("info".to_string()));
        insert_kv(&mut root, "unified-delay", Value::Bool(true));
        insert_kv(&mut root, "tcp-concurrent", Value::Bool(true));
        insert_kv(&mut root, "keep-alive-interval", Value::Number(30.into()));

        let mut profile = Mapping::new();
        insert_kv(&mut profile, "store-selected", Value::Bool(true));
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
        if use_dynamic
            && let Some(iface) = &opts.outbound_interface
        {
            insert_kv(&mut root, "interface-name", Value::String(iface.clone()));
        }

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
                    insert_kv(&mut user, "username", Value::String(entry.socks_user.clone()));
                    insert_kv(&mut user, "password", Value::String(entry.socks_pass.clone()));
                    insert_kv(&mut m, "users", Value::Sequence(vec![Value::Mapping(user)]));
                    Value::Mapping(m)
                })
                .collect();
            insert_kv(&mut root, "listeners", Value::Sequence(listeners));
        }

        // Native Mihomo TUN config (`system` / `gvisor` / `mixed` selectable)
        if tun_active {
            let mut tun = Mapping::new();
            insert_kv(&mut tun, "enable", Value::Bool(true));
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
            if !rt.sniffer.skip_domains.is_empty() {
                insert_kv(
                    &mut sniffer,
                    "skip-domain",
                    Value::Sequence(
                        rt.sniffer
                            .skip_domains
                            .iter()
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    ),
                );
            }
            insert_kv(&mut root, "sniffer", Value::Mapping(sniffer));
        }

        // DNS + `nameserver-policy`
        let fakeip_active =
            tun_active && rt.dns.enable_fake_ip && rt.routing_mode != RoutingMode::Direct;
        let mut dns = Mapping::new();
        insert_kv(&mut dns, "enable", Value::Bool(true));
        insert_kv(&mut dns, "ipv6", Value::Bool(true));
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
        insert_kv(
            &mut dns,
            "fake-ip-range6",
            Value::String(rt.dns.fake_ip_v6_range.clone()),
        );
        insert_kv(
            &mut dns,
            "fake-ip-filter",
            Value::Sequence(
                rt.dns
                    .fake_ip_filter
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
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
            "nameserver",
            Value::Sequence(vec![Value::String(rt.dns.domestic_dns.clone())]),
        );
        insert_kv(
            &mut dns,
            "fallback",
            Value::Sequence(vec![Value::String(rt.dns.remote_dns.clone())]),
        );
        if !rt.dns.nameserver_policy.is_empty() {
            let mut ns_policy = Mapping::new();
            for (expr, srv) in &rt.dns.nameserver_policy {
                if !expr.trim().is_empty() && !srv.trim().is_empty() {
                    insert_kv(
                        &mut ns_policy,
                        expr.trim(),
                        Value::String(srv.trim().to_string()),
                    );
                }
            }
            if !ns_policy.is_empty() {
                insert_kv(&mut dns, "nameserver-policy", Value::Mapping(ns_policy));
            }
        }
        insert_kv(&mut root, "dns", Value::Mapping(dns));

        // Proxies (standalone + subscription nodes + dialer-proxy chained hops)
        let mut proxies: Vec<Value> = Vec::new();
        for node in &bundle.nodes {
            proxies.push(compile_mihomo_proxy(node, node_tag(node.id), None));
        }
        for chain in &bundle.chains {
            for (idx, hop_id) in chain.hops.iter().enumerate() {
                let node = nodes_by_id.get(hop_id).ok_or_else(|| {
                    AdapterError::Compile(format!("链路节点 {hop_id} 不存在"))
                })?;
                let name = chain_hop_tag(chain.id, idx);
                let dialer_proxy = if idx > 0 {
                    Some(chain_hop_tag(chain.id, idx - 1))
                } else {
                    None
                };
                proxies.push(compile_mihomo_proxy(node, name, dialer_proxy));
            }
        }
        insert_kv(&mut root, "proxies", Value::Sequence(proxies));

        // Proxy groups (`select`, `url-test`, `fallback`, `load-balance`, `smart`, + nested `sub_groups`)
        let final_target = match rt.routing_mode {
            RoutingMode::Direct => "DIRECT".to_string(),
            RoutingMode::Global => {
                resolve_outbound_tag(&rt.default_outbound, bundle, "DIRECT", "REJECT")
            }
            RoutingMode::Rule => {
                if rt.app_whitelist_only {
                    "DIRECT".to_string()
                } else {
                    resolve_outbound_tag(&rt.default_outbound, bundle, "DIRECT", "REJECT")
                }
            }
        };

        let mut groups_seq: Vec<Value> = Vec::with_capacity(bundle.proxy_groups.len() + 1);
        for group in &bundle.proxy_groups {
            let mut gm = Mapping::new();
            insert_kv(&mut gm, "name", Value::String(group_tag(group.id)));
            let g_type = match group.kind {
                ProxyGroupKind::Select => "select",
                ProxyGroupKind::UrlTest => "url-test",
                ProxyGroupKind::Fallback => "fallback",
                ProxyGroupKind::LoadBalance => "load-balance",
                ProxyGroupKind::Smart => "smart",
            };
            insert_kv(&mut gm, "type", Value::String(g_type.to_string()));

            let mut members: Vec<Value> = Vec::new();
            for child_gid in &group.sub_groups {
                if group_ids.contains(child_gid) && *child_gid != group.id {
                    members.push(Value::String(group_tag(*child_gid)));
                }
            }
            for mid in group.resolve_matching_nodes(&bundle.nodes) {
                members.push(Value::String(node_tag(mid)));
            }
            if group.include_direct {
                members.push(Value::String("DIRECT".to_string()));
            }
            if group.include_reject {
                members.push(Value::String("REJECT".to_string()));
            }
            if members.is_empty() {
                members.push(Value::String("DIRECT".to_string()));
            }
            if group.kind == ProxyGroupKind::Select
                && let Some(pref) = &group.selected
            {
                let pref_tag = resolve_outbound_tag(pref, bundle, "DIRECT", "REJECT");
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
                if group.kind == ProxyGroupKind::UrlTest {
                    insert_kv(
                        &mut gm,
                        "tolerance",
                        Value::Number(group.tolerance_ms.into()),
                    );
                }
                if group.kind == ProxyGroupKind::LoadBalance {
                    insert_kv(
                        &mut gm,
                        "strategy",
                        Value::String("consistent-hashing".to_string()),
                    );
                }
                if group.kind == ProxyGroupKind::Smart {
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

        // In Mihomo `mode: global`, traffic flows through the built-in `GLOBAL` selector group.
        // Define `GLOBAL` explicitly with `final_target` first so `rt.default_outbound` is honored!
        if rt.routing_mode == RoutingMode::Global {
            let mut global_members: Vec<String> = vec![final_target.clone()];
            for g in &bundle.proxy_groups {
                let gt = group_tag(g.id);
                if !global_members.contains(&gt) {
                    global_members.push(gt);
                }
            }
            for n in &bundle.nodes {
                let nt = node_tag(n.id);
                if !global_members.contains(&nt) {
                    global_members.push(nt);
                }
            }
            if !global_members.iter().any(|m| m == "DIRECT") {
                global_members.push("DIRECT".to_string());
            }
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

        if !groups_seq.is_empty() {
            insert_kv(&mut root, "proxy-groups", Value::Sequence(groups_seq));
        }

        // Rule providers (with sanitized paths aligned to `./rulesets/{stem}.{fmt}` + mirror rewrite)
        let enabled_providers: Vec<_> = bundle
            .rule_providers
            .iter()
            .filter(|p| p.enabled && !p.name.trim().is_empty() && !p.url.trim().is_empty())
            .collect();
        if !enabled_providers.is_empty() {
            let mut providers_map = Mapping::new();
            for p in enabled_providers {
                let mut pm = Mapping::new();
                let behavior = normalize_ruleset_behavior(&p.behavior);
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
                insert_kv(&mut providers_map, p.name.trim(), Value::Mapping(pm));
            }
            insert_kv(&mut root, "rule-providers", Value::Mapping(providers_map));
        }

        // Rules (LAN -> dynamic IN-NAME -> native PROCESS rules -> traffic & compound rules -> MATCH)
        let mut rules: Vec<Value> = Vec::new();
        if rt.routing_mode != RoutingMode::Direct && rt.geo_routing.bypass_lan {
            rules.push(Value::String("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string()));
            rules.push(Value::String("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string()));
            rules.push(Value::String("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string()));
            rules.push(Value::String("IP-CIDR6,fe80::/10,DIRECT,no-resolve".to_string()));
            rules.push(Value::String("IP-CIDR6,fc00::/7,DIRECT,no-resolve".to_string()));
        }

        if rt.routing_mode != RoutingMode::Direct {
            for dyn_in in &dynamic_inbounds {
                if rt.routing_mode == RoutingMode::Rule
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
                    let target = resolve_outbound_tag(&rule.target, bundle, "DIRECT", "REJECT");
                    match &rule.matcher {
                        AppMatcher::ProcessName(name) => {
                            rules.push(Value::String(format!("PROCESS-NAME,{name},{target}")));
                        }
                        AppMatcher::ExecutablePath(path) => {
                            if path.contains('*') {
                                let pattern = wildcard_path_to_regex(path);
                                rules.push(Value::String(format!(
                                    "PROCESS-PATH-REGEX,{pattern},{target}"
                                )));
                            } else {
                                rules.push(Value::String(format!("PROCESS-PATH,{path},{target}")));
                            }
                        }
                        AppMatcher::BundleId(bundle_id) => {
                            let key = bundle_id.to_ascii_lowercase();
                            if let Some(paths) = opts.resolved_bundle_paths.get(&key) {
                                for path in paths {
                                    rules.push(Value::String(format!(
                                        "PROCESS-PATH,{path},{target}"
                                    )));
                                }
                            } else {
                                let hint = bundle_id.rsplit('.').next().unwrap_or(bundle_id);
                                rules.push(Value::String(format!(
                                    "PROCESS-PATH-REGEX,(?i)/{}\\.app/Contents/MacOS/.*,{target}",
                                    regex_escape(hint)
                                )));
                            }
                        }
                    }
                }
            }

            if !rt.app_whitelist_only {
                let mut sorted_traffic: Vec<_> =
                    bundle.traffic_rules.iter().filter(|r| r.enabled).collect();
                sorted_traffic.sort_by_key(|r| r.priority);
                for tr in sorted_traffic {
                    let raw_payload = tr.payload.trim();
                    if raw_payload.is_empty() {
                        continue;
                    }
                    let target = resolve_outbound_tag(&tr.target, bundle, "DIRECT", "REJECT");
                    let payload = match tr.kind {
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
                    };
                    let type_name = tr.kind.clash_type_name();
                    let line = if tr.no_resolve
                        && matches!(
                            tr.kind,
                            TrafficRuleKind::IpCidr
                                | TrafficRuleKind::SrcIpCidr
                                | TrafficRuleKind::GeoIp
                                | TrafficRuleKind::IpAsn
                        )
                    {
                        format!("{type_name},{payload},{target},no-resolve")
                    } else {
                        format!("{type_name},{payload},{target}")
                    };
                    rules.push(Value::String(line));
                }

                if rt.geo_routing.block_ads {
                    let has_ads = rules
                        .iter()
                        .any(|r| r.as_str().is_some_and(|s| s.contains("category-ads-all")));
                    if !has_ads {
                        rules.push(Value::String(
                            "GEOSITE,category-ads-all,REJECT".to_string(),
                        ));
                    }
                }

                if rt.geo_routing.bypass_cn {
                    let has_geosite_cn = rules
                        .iter()
                        .any(|r| r.as_str().is_some_and(|s| s.starts_with("GEOSITE,cn,")));
                    if !has_geosite_cn {
                        rules.push(Value::String("GEOSITE,cn,DIRECT".to_string()));
                    }
                    let has_geoip_cn = rules
                        .iter()
                        .any(|r| r.as_str().is_some_and(|s| s.starts_with("GEOIP,cn,")));
                    if !has_geoip_cn {
                        rules.push(Value::String("GEOIP,cn,DIRECT,no-resolve".to_string()));
                    }
                }
            }
        }

        rules.push(Value::String(format!("MATCH,{final_target}")));
        insert_kv(&mut root, "rules", Value::Sequence(rules));

        let proxy_alias = (final_target != "DIRECT" && final_target != "REJECT")
            .then_some(final_target.as_str());

        // 1. Per-subscription YAML & JS overrides (strictly gated by global override switches!)
        for sub in bundle.subscriptions.iter().filter(|s| s.enabled) {
            if rt.config_override.enabled && !sub.profile_override_yaml.trim().is_empty() {
                apply_yaml_deep_merge(&mut root, &sub.profile_override_yaml, proxy_alias)?;
            }
            if rt.config_override.js_enabled && !sub.profile_override_script.trim().is_empty() {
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

        // Security invariant: overrides must never expose external-controller beyond loopback,
        // strip the auth secret, or enable allow-lan without explicit intent.
        let ctrl_ok = root
            .get(Value::String("external-controller".to_string()))
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.starts_with("127.0.0.1:") || s.starts_with("[::1]:"));
        if !ctrl_ok {
            insert_kv(
                &mut root,
                "external-controller",
                Value::String(control_api_addr.clone()),
            );
        }
        let secret_ok = root
            .get(Value::String("secret".to_string()))
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
        if !secret_ok {
            insert_kv(
                &mut root,
                "secret",
                Value::String(opts.control_api_secret.clone()),
            );
        }
        insert_kv(&mut root, "allow-lan", Value::Bool(false));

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

fn compile_mihomo_proxy(
    node: &StandaloneNode,
    name: String,
    dialer_proxy: Option<String>,
) -> Value {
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
    insert_kv(&mut m, "udp", Value::Bool(true));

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
            insert_kv(
                &mut m,
                "tls",
                Value::Bool(cfg.tls.enabled || cfg.tls.reality.is_some()),
            );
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
                insert_kv(&mut ro, "public-key", Value::String(reality.public_key.clone()));
                insert_kv(&mut ro, "short-id", Value::String(reality.short_id.clone()));
                insert_kv(&mut m, "reality-opts", Value::Mapping(ro));
            }
            apply_mihomo_transport(&mut m, &cfg.transport);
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
            insert_kv(&mut m, "private-key", Value::String(cfg.private_key.clone()));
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
            if !v4_set && !v6_set && let Some(first) = cfg.local_addresses.first() {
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
            }
            if let Some(pin) = &cfg.tls.cert_sha256_pin
                && !pin.is_empty()
            {
                insert_kv(&mut m, "fingerprint", Value::String(pin.clone()));
            }
            if let Some(reality) = &cfg.tls.reality {
                let mut ro = Mapping::new();
                insert_kv(&mut ro, "public-key", Value::String(reality.public_key.clone()));
                insert_kv(&mut ro, "short-id", Value::String(reality.short_id.clone()));
                insert_kv(&mut m, "reality-opts", Value::Mapping(ro));
            }
            insert_kv(&mut m, "skip-cert-verify", Value::Bool(cfg.tls.insecure));
            apply_mihomo_transport(&mut m, &cfg.transport);
        }
        ProtocolConfig::Socks5(cfg) => {
            insert_kv(&mut m, "type", Value::String("socks5".to_string()));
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
            }
        }
        ProtocolConfig::Vmess(cfg) => {
            let cipher = if cfg.security.trim().is_empty() {
                "auto"
            } else {
                cfg.security.trim()
            };
            insert_kv(&mut m, "type", Value::String("vmess".to_string()));
            insert_kv(&mut m, "uuid", Value::String(cfg.uuid.clone()));
            insert_kv(&mut m, "alterId", Value::Number(cfg.alter_id.into()));
            insert_kv(&mut m, "cipher", Value::String(cipher.to_string()));
            insert_kv(
                &mut m,
                "tls",
                Value::Bool(cfg.tls.enabled || cfg.tls.reality.is_some()),
            );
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
            }
            if !cfg.tls.alpn.is_empty() {
                insert_kv(
                    &mut m,
                    "alpn",
                    Value::Sequence(cfg.tls.alpn.iter().cloned().map(Value::String).collect()),
                );
            }
            apply_mihomo_transport(&mut m, &cfg.transport);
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
            insert_kv(&mut m, "skip-cert-verify", Value::Bool(cfg.tls.insecure));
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

    Value::Mapping(m)
}

fn apply_mihomo_transport(m: &mut Mapping, transport: &TransportSettings) {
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
        TransportSettings::Xhttp { path, host, .. } => {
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
    }
}

fn insert_kv(map: &mut Mapping, key: &str, val: Value) {
    map.insert(Value::String(key.to_string()), val);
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

fn wildcard_path_to_regex(path: &str) -> String {
    let mut out = String::from("^");
    for ch in path.chars() {
        if ch == '*' {
            out.push_str(".*");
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
