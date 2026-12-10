use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use coreflow_ir::{
    AppMatcher, CoreKind, EngineMode, GroupId, NodeId, OutboundTarget, ProtocolConfig,
    ProxyGroupKind, RoutingMode, StandaloneNode, TlsSettings, TrafficRuleKind, TransportSettings,
    UnifiedIrBundle,
};
use serde_json::{Value, json};

use crate::compiler::{
    CompileOptions, CompiledArtifact, CoreCompiler, build_dynamic_inbound_map, chain_hop_tag,
    group_tag, node_tag, resolve_outbound_tag,
};
use crate::override_engine::{deep_merge_json, run_js_override};
use crate::sub_sync::apply_github_mirror_url;
use crate::{AdapterError, Result};

pub struct SingBoxCompiler;

impl CoreCompiler for SingBoxCompiler {
    fn kind(&self) -> CoreKind {
        CoreKind::SingBox
    }

    fn compile(&self, bundle: &UnifiedIrBundle, opts: &CompileOptions) -> Result<CompiledArtifact> {
        let rt = &bundle.runtime;
        let nodes_by_id: HashMap<NodeId, &StandaloneNode> =
            bundle.nodes.iter().map(|n| (n.id, n)).collect();

        let use_dynamic = opts.use_dynamic_inbound_mapping
            || matches!(rt.engine_mode, EngineMode::NeAppProxy | EngineMode::WinDivert);
        let dynamic_inbounds = if use_dynamic {
            build_dynamic_inbound_map(bundle, opts.dynamic_port_base, "direct", "block")?
        } else {
            Vec::new()
        };

        // 1. Inbounds (sing-box 1.13+/1.14+: sniffing moved to route rule action `sniff`)
        let mut inbounds: Vec<Value> = vec![json!({
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": rt.mixed_port
        })];

        // Native sing-box utun fast path (Plan A on macOS)
        let tun_active = rt.engine_mode == EngineMode::UtunSplit && rt.tun_enabled && !use_dynamic;
        if tun_active {
            // Do NOT exclude `172.19.0.0/16` (contains TUN IPv4 `172.19.0.1/30`) or `fc00::/7`
            // (contains IPv6 Fake-IP `fc00::/18` and TUN IPv6 `fdfe:dcba:9876::1/126`).
            let mut tun = json!({
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "mtu": 1500,
                "auto_route": true,
                "strict_route": true,
                "stack": rt.tun_stack.as_str(),
                "route_exclude_address": [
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
                ]
            });
            if opts.outbound_interface.is_some() {
                tun["interface_name"] = json!("utun88");
            }
            inbounds.push(tun);
        }

        // Dynamic loopback SOCKS5 inbounds for multi-app independent outbounds
        for dyn_in in &dynamic_inbounds {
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

        // 2. Outbounds & Endpoints (WireGuard moved from `outbounds` to `endpoints` in sing-box 1.11+/1.13+;
        //    `block` and `dns` special outbounds removed in 1.13+ in favor of route rule actions)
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

        let mut endpoints: Vec<Value> = Vec::new();
        let mut outbounds: Vec<Value> = Vec::new();
        let mut compiled_node_ids: HashSet<NodeId> = HashSet::new();
        for node in &bundle.nodes {
            match compile_singbox_target(node, node_tag(node.id), None) {
                Ok(SingBoxTarget::Outbound(v)) => {
                    compiled_node_ids.insert(node.id);
                    outbounds.push(v);
                }
                Ok(SingBoxTarget::Endpoint(v)) => {
                    compiled_node_ids.insert(node.id);
                    endpoints.push(v);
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
                let detour = if idx > 0 {
                    Some(chain_hop_tag(chain.id, idx - 1))
                } else {
                    None
                };
                match compile_singbox_target(node, tag, detour)? {
                    SingBoxTarget::Outbound(v) => outbounds.push(v),
                    SingBoxTarget::Endpoint(v) => endpoints.push(v),
                }
            }
        }

        let group_ids: HashSet<GroupId> = bundle.proxy_groups.iter().map(|g| g.id).collect();
        let mut reject_only_groups: HashSet<GroupId> = HashSet::new();
        for group in &bundle.proxy_groups {
            let has_sub = group
                .sub_groups
                .iter()
                .any(|cid| group_ids.contains(cid) && *cid != group.id);
            let has_node = group
                .resolve_matching_nodes(&bundle.nodes)
                .into_iter()
                .any(|mid| compiled_node_ids.contains(&mid));
            if group.include_reject && !group.include_direct && !has_sub && !has_node {
                reject_only_groups.insert(group.id);
            }
        }

        let resolve_sb_target = |target: &OutboundTarget| -> String {
            match target {
                OutboundTarget::Group(gid) if reject_only_groups.contains(gid) => {
                    "block".to_string()
                }
                OutboundTarget::DefaultOutbound => match &rt.default_outbound {
                    OutboundTarget::Group(gid) if reject_only_groups.contains(gid) => {
                        "block".to_string()
                    }
                    other => resolve_outbound_tag(other, bundle, "direct", "block"),
                },
                other => resolve_outbound_tag(other, bundle, "direct", "block"),
            }
        };

        for group in &bundle.proxy_groups {
            if reject_only_groups.contains(&group.id) {
                continue;
            }
            let mut member_tags: Vec<String> = Vec::new();
            for child_gid in &group.sub_groups {
                if group_ids.contains(child_gid)
                    && *child_gid != group.id
                    && !reject_only_groups.contains(child_gid)
                {
                    member_tags.push(group_tag(*child_gid));
                }
            }
            for mid in group.resolve_matching_nodes(&bundle.nodes) {
                if compiled_node_ids.contains(&mid) {
                    member_tags.push(node_tag(mid));
                }
            }
            if group.include_direct {
                member_tags.push("direct".to_string());
            }
            if member_tags.is_empty() {
                member_tags.push("direct".to_string());
            }
            let g_tag = group_tag(group.id);
            match group.kind {
                ProxyGroupKind::Select => {
                    let mut sel = json!({
                        "type": "selector",
                        "tag": g_tag,
                        "outbounds": member_tags,
                        "interrupt_exist_connections": false
                    });
                    if let Some(pref) = &group.selected {
                        let pref_tag = resolve_sb_target(pref);
                        if member_tags.iter().any(|m| m == &pref_tag) {
                            sel["default"] = json!(pref_tag);
                        }
                    }
                    outbounds.push(sel);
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
                        "interrupt_exist_connections": false
                    }));
                }
            }
        }

        outbounds.push(json!({ "type": "direct", "tag": "direct" }));

        // 3. DNS (sing-box 1.12+/1.14+ typed DNS servers + typed fakeip server;
        //    no deprecated `fakeip` block, no legacy `outbound: any`, no deprecated `independent_cache`)
        let default_tag = if rt.routing_mode == RoutingMode::Direct {
            "direct".to_string()
        } else {
            resolve_sb_target(&rt.default_outbound)
        };
        let remote_detour = if default_tag != "direct" && default_tag != "block" {
            Some(default_tag.as_str())
        } else {
            None
        };

        let mut dns_servers: Vec<Value> = vec![
            json!({ "type": "local", "tag": "local-dns" }),
            build_singbox_dns_server("domestic-dns", &rt.dns.domestic_dns, None),
            build_singbox_dns_server("remote-dns", &rt.dns.remote_dns, remote_detour),
        ];

        let fakeip_enabled =
            tun_active && rt.dns.enable_fake_ip && rt.routing_mode != RoutingMode::Direct;
        if fakeip_enabled {
            dns_servers.push(json!({
                "type": "fakeip",
                "tag": "fakeip",
                "inet4_range": rt.dns.fake_ip_v4_range,
                "inet6_range": rt.dns.fake_ip_v6_range
            }));
        }

        let mut seen_suffixes = HashSet::new();
        let mut local_suffixes: Vec<String> = Vec::new();
        let mut domestic_filter_suffixes: Vec<String> = Vec::new();
        for s in &rt.dns.fake_ip_filter {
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

        let mut dns_rules: Vec<Value> = Vec::new();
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
        if rt.routing_mode == RoutingMode::Rule && !rt.app_whitelist_only {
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
                        if !clean.is_empty() && !extra_domestic_suffixes.iter().any(|s| s == clean) {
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
                "query_type": ["A", "AAAA"],
                "server": "fakeip"
            }));
        }

        let dns_final = if remote_detour.is_some() {
            "remote-dns"
        } else {
            "domestic-dns"
        };

        let dns = json!({
            "servers": dns_servers,
            "rules": dns_rules,
            "final": dns_final
        });

        // 4. Route rules & remote .srs rule_set synthesis (sing-box 1.14+ schema)
        let mut rules: Vec<Value> = Vec::new();
        if rt.sniffer.enabled {
            rules.push(json!({
                "action": "sniff",
                "timeout": "300ms"
            }));
        }
        rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));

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
            let mut rs = json!({
                "type": "remote",
                "tag": tag,
                "format": "binary",
                "url": apply_github_mirror_url(effective_mirror, raw_url)
            });
            if let Some(detour) = remote_detour {
                rs["download_detour"] = json!(detour);
            }
            rs
        };

        if rt.routing_mode != RoutingMode::Direct {
            for dyn_in in &dynamic_inbounds {
                // In Rule mode, unmatched apps on the `DefaultOutbound` dynamic inbound must fall
                // through `traffic_rules` / `block_ads` / `bypass_cn` instead of short-circuiting.
                if rt.routing_mode == RoutingMode::Rule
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

        if rt.routing_mode == RoutingMode::Rule {
            if !use_dynamic {
                let mut sorted_rules: Vec<_> = bundle.app_rules.iter().filter(|r| r.enabled).collect();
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
                    let url = provider.url.trim();
                    let is_srs = provider.format.eq_ignore_ascii_case("srs")
                        || url.to_ascii_lowercase().ends_with(".srs");
                    if is_srs
                        && !name.is_empty()
                        && !url.is_empty()
                        && seen_rule_sets.insert(name.to_string())
                    {
                        rule_sets.push(make_remote_rule_set(name, url));
                    }
                }

                let mut sorted_traffic: Vec<_> =
                    bundle.traffic_rules.iter().filter(|r| r.enabled).collect();
                sorted_traffic.sort_by_key(|r| r.priority);
                for tr in sorted_traffic {
                    let payload = tr.payload.trim();
                    if payload.is_empty() {
                        continue;
                    }
                    let outbound = resolve_sb_target(&tr.target);
                    let rule_val = match tr.kind {
                        TrafficRuleKind::Domain => Some(json!({ "domain": [payload] })),
                        TrafficRuleKind::DomainSuffix => Some(json!({ "domain_suffix": [payload] })),
                        TrafficRuleKind::DomainKeyword => Some(json!({ "domain_keyword": [payload] })),
                        TrafficRuleKind::DomainRegex => Some(json!({ "domain_regex": [payload] })),
                        TrafficRuleKind::IpCidr => Some(json!({ "ip_cidr": [normalize_cidr(payload)] })),
                        TrafficRuleKind::SrcIpCidr => {
                            Some(json!({ "source_ip_cidr": [normalize_cidr(payload)] }))
                        }
                        TrafficRuleKind::DstPort => build_singbox_port_rule(payload),
                        TrafficRuleKind::SrcPort => build_singbox_src_port_rule(payload),
                        TrafficRuleKind::Network => {
                            Some(json!({ "network": [payload.to_ascii_lowercase()] }))
                        }
                        TrafficRuleKind::IpAsn => None,
                        TrafficRuleKind::LogicalAnd
                        | TrafficRuleKind::LogicalOr
                        | TrafficRuleKind::LogicalNot => {
                            build_singbox_logical_rule(tr.kind, payload)
                        }
                        TrafficRuleKind::GeoSite => {
                            let lower = payload.to_ascii_lowercase();
                            let slug = lower.strip_prefix("geosite-").unwrap_or(&lower);
                            if slug.is_empty() {
                                None
                            } else {
                                let tag = format!("geosite-{slug}");
                                if seen_rule_sets.insert(tag.clone()) {
                                    let raw_url = format!(
                                        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-{slug}.srs"
                                    );
                                    rule_sets.push(make_remote_rule_set(&tag, &raw_url));
                                }
                                Some(json!({ "rule_set": [tag] }))
                            }
                        }
                        TrafficRuleKind::GeoIp => {
                            let lower = payload.to_ascii_lowercase();
                            let slug = lower.strip_prefix("geoip-").unwrap_or(&lower);
                            if slug.is_empty() {
                                None
                            } else {
                                let tag = format!("geoip-{slug}");
                                if seen_rule_sets.insert(tag.clone()) {
                                    let raw_url = format!(
                                        "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-{slug}.srs"
                                    );
                                    rule_sets.push(make_remote_rule_set(&tag, &raw_url));
                                }
                                Some(json!({ "rule_set": [tag] }))
                            }
                        }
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
                            // Only emit `rule_set` rule if the tag actually exists in `route.rule_set`
                            // (prevents FATAL `rule-set not found` crash on non-.srs Clash YAML providers!).
                            if seen_rule_sets.contains(&tag) {
                                Some(json!({ "rule_set": [tag] }))
                            } else {
                                None
                            }
                        }
                    };
                    if let Some(rv) = rule_val {
                        rules.push(apply_route_target(rv, &outbound));
                    }
                }

                if rt.geo_routing.block_ads {
                    let ads_tag = "geosite-category-ads-all";
                    if seen_rule_sets.insert(ads_tag.to_string()) {
                        rule_sets.push(make_remote_rule_set(
                            ads_tag,
                            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
                        ));
                    }
                    rules.push(json!({
                        "rule_set": [ads_tag],
                        "action": "reject"
                    }));
                }

                if rt.geo_routing.bypass_cn {
                    if seen_rule_sets.insert("geosite-cn".to_string()) {
                        rule_sets.push(make_remote_rule_set(
                            "geosite-cn",
                            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
                        ));
                    }
                    if seen_rule_sets.insert("geoip-cn".to_string()) {
                        rule_sets.push(make_remote_rule_set(
                            "geoip-cn",
                            "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
                        ));
                    }
                    rules.push(json!({
                        "rule_set": ["geosite-cn", "geoip-cn"],
                        "outbound": "direct"
                    }));
                }
            }
        }

        let desired_final = match rt.routing_mode {
            RoutingMode::Direct => "direct".to_string(),
            RoutingMode::Global => default_tag,
            RoutingMode::Rule => {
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
            "auto_detect_interface": true,
            "default_domain_resolver": "domestic-dns",
            "rules": rules,
            "final": final_outbound
        });
        if !rule_sets.is_empty() {
            route["rule_set"] = json!(rule_sets);
        }
        if let Some(iface) = &opts.outbound_interface {
            route["default_interface"] = json!(iface);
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

        // Security invariant: overrides must never expose clash_api beyond loopback or strip auth secret.
        if !root["experimental"].is_object() {
            root["experimental"] = json!({});
        }
        if !root["experimental"]["clash_api"].is_object() {
            root["experimental"]["clash_api"] = json!({});
        }
        let ctrl_ok = root["experimental"]["clash_api"]["external_controller"]
            .as_str()
            .is_some_and(|s| s.starts_with("127.0.0.1:") || s.starts_with("[::1]:"));
        if !ctrl_ok {
            root["experimental"]["clash_api"]["external_controller"] = json!(control_api_addr);
        }
        let secret_ok = root["experimental"]["clash_api"]["secret"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty());
        if !secret_ok {
            root["experimental"]["clash_api"]["secret"] = json!(opts.control_api_secret);
        }

        let config_content = serde_json::to_string_pretty(&root)
            .map_err(|e| AdapterError::Compile(e.to_string()))?;

        Ok(CompiledArtifact {
            core_kind: CoreKind::SingBox,
            config_filename: "sing-box.json".to_string(),
            config_content,
            control_api_addr,
            control_api_secret: opts.control_api_secret.clone(),
            dynamic_inbounds,
            diagnostics: Vec::new(),
        })
    }
}

enum SingBoxTarget {
    Outbound(Value),
    Endpoint(Value),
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

fn build_singbox_logical_rule(kind: TrafficRuleKind, expr: &str) -> Option<Value> {
    // Parse simple Clash logical sub-clauses such as `((NETWORK,udp),(DST-PORT,443))`.
    // For AND / NOT, fail closed if any sub-clause is unsupported so the rule is never weakened.
    let mut sub_rules = Vec::new();
    let cleaned = expr.trim();
    for chunk in cleaned.split("),(") {
        let item = chunk.trim_matches(|c| c == '(' || c == ')' || c == ' ');
        if item.is_empty() {
            continue;
        }
        let Some((k, v)) = item.split_once(',') else {
            if matches!(kind, TrafficRuleKind::LogicalAnd | TrafficRuleKind::LogicalNot) {
                return None;
            }
            continue;
        };
        let k_up = k.trim().to_ascii_uppercase();
        let val = v.trim();
        let sub = match k_up.as_str() {
            "NETWORK" => Some(json!({ "network": [val.to_ascii_lowercase()] })),
            "DST-PORT" => build_singbox_port_rule(val),
            "SRC-PORT" => build_singbox_src_port_rule(val),
            "DOMAIN" => Some(json!({ "domain": [val] })),
            "DOMAIN-SUFFIX" => Some(json!({ "domain_suffix": [val] })),
            "DOMAIN-KEYWORD" => Some(json!({ "domain_keyword": [val] })),
            "IP-CIDR" | "IP-CIDR6" => Some(json!({ "ip_cidr": [normalize_cidr(val)] })),
            _ => None,
        };
        if let Some(s) = sub {
            sub_rules.push(s);
        } else if matches!(kind, TrafficRuleKind::LogicalAnd | TrafficRuleKind::LogicalNot) {
            return None;
        }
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

fn apply_route_target(mut rule: Value, target_tag: &str) -> Value {
    if target_tag == "block" {
        rule["action"] = json!("reject");
    } else {
        rule["outbound"] = json!(target_tag);
    }
    rule
}

fn build_singbox_dns_server(tag: &str, raw_addr: &str, detour: Option<&str>) -> Value {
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
        obj["domain_resolver"] = json!("local-dns");
    }

    if let Some(d) = detour
        && !d.is_empty() && d != "direct" && d != "block" {
            obj["detour"] = json!(d);
        }

    obj
}

fn split_host_port(authority: &str) -> (&str, Option<u16>) {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (host, port);
        }
    if authority.parse::<IpAddr>().is_ok() {
        return (authority, None);
    }
    if let Some((host, port_str)) = authority.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>() {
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

fn compile_singbox_target(
    node: &StandaloneNode,
    tag: String,
    detour: Option<String>,
) -> Result<SingBoxTarget> {
    if let ProtocolConfig::WireGuard(cfg) = &node.protocol {
        let addresses: Vec<String> = if cfg.local_addresses.is_empty() {
            vec!["10.0.0.2/32".to_string()]
        } else {
            cfg.local_addresses.iter().map(|a| normalize_cidr(a)).collect()
        };
        let mut peer = json!({
            "address": node.server,
            "port": node.port,
            "public_key": cfg.peer_public_key,
            "allowed_ips": ["0.0.0.0/0", "::/0"]
        });
        if let Some(psk) = &cfg.preshared_key
            && !psk.is_empty() {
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
                && !flow.is_empty() {
                    o["flow"] = json!(flow);
                }
            if cfg.tls.enabled || cfg.tls.reality.is_some() {
                o["tls"] = build_singbox_tls(&cfg.tls, false);
            }
            if let Some(t) = build_singbox_transport(&cfg.transport) {
                o["transport"] = t;
            }
            o
        }
        ProtocolConfig::Hysteria2(cfg) => {
            let mut o = json!({
                "type": "hysteria2",
                "tag": tag,
                "server": node.server,
                "password": cfg.password,
                "tls": build_singbox_tls(&cfg.tls, true)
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
            "tls": build_singbox_tls(&cfg.tls, true)
        }),
        ProtocolConfig::AnyTls(cfg) => {
            let mut o = json!({
                "type": "anytls",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "password": cfg.password,
                "tls": build_singbox_tls(&cfg.tls, false)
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
            if let Some(plugin) = &cfg.plugin {
                o["plugin"] = json!(plugin);
                if let Some(opts) = &cfg.plugin_opts {
                    o["plugin_opts"] = json!(opts);
                }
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
                "tls": build_singbox_tls(&cfg.tls, false)
            });
            if let Some(t) = build_singbox_transport(&cfg.transport) {
                o["transport"] = t;
            }
            o
        }
        ProtocolConfig::Socks5(cfg) => {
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
                o["tls"] = build_singbox_tls(&cfg.tls, false);
            }
            if let Some(t) = build_singbox_transport(&cfg.transport) {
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
            if cfg.tls.enabled {
                o["tls"] = build_singbox_tls(&cfg.tls, false);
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
            if let Some(hk) = &cfg.host_key
                && !hk.trim().is_empty()
            {
                o["host_key"] = json!([hk.trim()]);
            }
            o
        }
        ProtocolConfig::Hysteria(cfg) => {
            let mut o = json!({
                "type": "hysteria",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "auth_str": cfg.auth_str,
                "up_mbps": cfg.up_mbps.unwrap_or(50),
                "down_mbps": cfg.down_mbps.unwrap_or(200),
                "tls": build_singbox_tls(&cfg.tls, true)
            });
            if let Some(obfs) = &cfg.obfs
                && !obfs.is_empty()
            {
                o["obfs"] = json!(obfs);
            }
            o
        }
        ProtocolConfig::Ssr(_) | ProtocolConfig::Snell(_) | ProtocolConfig::Mieru(_) => {
            return Err(AdapterError::Incompatible(format!(
                "sing-box 不支持节点「{}」使用的 {} 协议，请切换至 Mihomo 内核",
                node.name,
                node.protocol_kind().display_name()
            )));
        }
    };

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
    Ok(SingBoxTarget::Outbound(obj))
}

fn build_singbox_tls(tls: &TlsSettings, is_quic: bool) -> Value {
    let mut obj = json!({
        "enabled": true,
        "insecure": tls.insecure
    });
    if let Some(sni) = &tls.server_name
        && !sni.is_empty()
    {
        obj["server_name"] = json!(sni);
    }
    if !tls.alpn.is_empty() {
        obj["alpn"] = json!(tls.alpn);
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

fn build_singbox_transport(transport: &TransportSettings) -> Option<Value> {
    match transport {
        TransportSettings::Tcp => None,
        TransportSettings::Ws { path, host } => {
            let mut o = json!({ "type": "ws", "path": path });
            if let Some(h) = host {
                o["headers"] = json!({ "Host": h });
            }
            Some(o)
        }
        TransportSettings::Grpc { service_name } => {
            Some(json!({ "type": "grpc", "service_name": service_name }))
        }
        TransportSettings::HttpUpgrade { path, host } => {
            let mut o = json!({ "type": "httpupgrade", "path": path });
            if let Some(h) = host {
                o["host"] = json!(h);
            }
            Some(o)
        }
        TransportSettings::Xhttp { path, host, .. } => {
            let mut o = json!({ "type": "http", "path": path });
            if let Some(h) = host {
                o["host"] = json!([h]);
            }
            Some(o)
        }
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
