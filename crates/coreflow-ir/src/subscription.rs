use std::collections::{HashMap, HashSet};

use regex::RegexBuilder;
use url::Url;

use crate::uri::decode_base64_flex;
use crate::{
    AnyTlsConfig, ChainId, GroupId, HttpProxyConfig, Hysteria1Config, Hysteria2Config,
    Hysteria2Obfs, IrError, MieruConfig, NodeId, OutboundTarget, PortHopping, ProtocolConfig,
    ProtocolKind, ProxyChain, ProxyGroup, ProxyGroupKind, RealityConfig, Result, RuleProvider,
    ShadowsocksConfig, SnellConfig, Socks5Config, SshConfig, SsrConfig, StandaloneNode, SubId,
    SubStorePipeline, TlsSettings, TrafficRule, TrafficRuleKind, TransportSettings, TrojanConfig,
    TuicV5Config, VlessConfig, VmessConfig, WireGuardConfig, parse_share_link,
};

const MAX_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;
const REGEX_SIZE_LIMIT: usize = 256 * 1024;
const MAX_YAML_ANCHORS: usize = 512;
const MAX_YAML_ALIASES: usize = 4096;
const MAX_YAML_NESTED_ANCHOR_ALIASES: usize = 0;
const MAX_YAML_FLOW_DEPTH: usize = 64;
const MAX_YAML_EXPANDED_NODES: usize = 250_000;
const MAX_YAML_EXPANDED_BYTES: usize = 32 * 1024 * 1024;

/// Full lossless topology parsed from a remote subscription (Clash/Mihomo YAML, sing-box JSON, or share links).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedSubscriptionBundle {
    pub nodes: Vec<StandaloneNode>,
    pub proxy_groups: Vec<ProxyGroup>,
    pub traffic_rules: Vec<TrafficRule>,
    pub rule_providers: Vec<RuleProvider>,
    pub default_target: Option<OutboundTarget>,
    /// Clash `relay` groups converted into multi-hop chains.
    pub chains: Vec<ProxyChain>,
    /// Clash `proxy-providers` (`name`, HTTP(S) URL) still to be fetched; see
    /// [`attach_proxy_provider_nodes`].
    pub proxy_providers: Vec<(String, String)>,
    /// `use:` provider names per group id.
    pub group_provider_uses: Vec<(GroupId, Vec<String>)>,
}

/// Parses a `Subscription-Userinfo` HTTP header value such as:
/// `upload=1234; download=5678; total=10737418240; expire=1798761600`
/// returning `(upload_bytes, download_bytes, total_bytes, expire_unix)`.
pub fn parse_subscription_userinfo(header: &str) -> (u64, u64, Option<u64>, Option<i64>) {
    let mut upload: u64 = 0;
    let mut download: u64 = 0;
    let mut total: Option<u64> = None;
    let mut expire: Option<i64> = None;

    for part in header.split([';', ',']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((raw_k, raw_v)) = trimmed.split_once('=') {
            let key = raw_k.trim().to_ascii_lowercase();
            let val = raw_v.trim();
            if val.is_empty() {
                continue;
            }
            match key.as_str() {
                "upload" => {
                    if let Some(n) = parse_u64_lenient(val) {
                        upload = n;
                    }
                }
                "download" => {
                    if let Some(n) = parse_u64_lenient(val) {
                        download = n;
                    }
                }
                "total" => {
                    total = parse_u64_lenient(val);
                }
                "expire" => {
                    expire = parse_i64_lenient(val);
                }
                _ => {}
            }
        }
    }

    (upload, download, total, expire)
}

fn parse_u64_lenient(val: &str) -> Option<u64> {
    val.parse::<u64>().ok().or_else(|| {
        val.parse::<f64>()
            .ok()
            .filter(|&f| f.is_finite() && f >= 0.0 && f <= u64::MAX as f64)
            .map(|f| f as u64)
    })
}

fn parse_i64_lenient(val: &str) -> Option<i64> {
    val.parse::<i64>().ok().or_else(|| {
        val.parse::<f64>()
            .ok()
            .filter(|&f| f.is_finite() && f >= i64::MIN as f64 && f <= i64::MAX as f64)
            .map(|f| f as i64)
    })
}

/// Auto-detects and parses a subscription payload from:
/// (a) Base64-encoded share links (or Base64-encoded YAML/JSON),
/// (b) plain multi-line share links / WireGuard `.conf`,
/// (c) Clash/Mihomo YAML (`proxies:` array),
/// (d) sing-box JSON (`outbounds` / `endpoints` arrays).
pub fn parse_subscription_payload(raw: &str, group_name: &str) -> Result<Vec<StandaloneNode>> {
    if raw.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(IrError::InvalidShareLink(
            "订阅内容超过 16 MiB 大小限制".to_string(),
        ));
    }
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(IrError::InvalidShareLink("订阅内容为空".to_string()));
    }

    let mut nodes = parse_subscription_inner(trimmed)?;
    let grp = group_name.trim();
    if !grp.is_empty() {
        for node in &mut nodes {
            node.group = grp.to_string();
        }
    }
    Ok(nodes)
}

/// Losslessly parses a subscription payload, preserving Clash/Mihomo `proxy-groups` (including nested
/// groups, `Smart` groups, and regex filters), `rule-providers`, `rules`, and `MATCH` default target,
/// while optionally running the built-in `SubStorePipeline` without breaking `NodeId` group references.
pub fn parse_subscription_full(
    raw: &str,
    group_name: &str,
    pipeline: Option<&SubStorePipeline>,
) -> Result<ParsedSubscriptionBundle> {
    let topology = parse_subscription_topology(raw)?;
    finalize_subscription(topology, &[], group_name, pipeline)
}

/// First step of [`parse_subscription_full`]: parses the topology without applying the group
/// name or Sub-Store pipeline, so the caller can fetch `proxy_providers` before finalizing.
pub fn parse_subscription_topology(raw: &str) -> Result<ParsedSubscriptionBundle> {
    if raw.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr(
                "订阅内容超过 16 MiB 大小限制",
                "The subscription exceeds the 16 MiB size limit",
            )
            .to_string(),
        ));
    }
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(IrError::InvalidShareLink(
            crate::i18n::tr("订阅内容为空", "The subscription is empty").to_string(),
        ));
    }
    parse_subscription_full_inner(trimmed)
}

/// Maximum number of Clash `proxy-providers` fetched for one subscription.
pub const MAX_PROXY_PROVIDERS: usize = 16;

/// Second step of [`parse_subscription_full`]: merges fetched `proxy-providers` payloads
/// (`(provider name, payload)`) into the groups that `use:` them, then applies the group name and
/// Sub-Store pipeline.
pub fn finalize_subscription(
    mut parsed: ParsedSubscriptionBundle,
    provider_payloads: &[(String, String)],
    group_name: &str,
    pipeline: Option<&SubStorePipeline>,
) -> Result<ParsedSubscriptionBundle> {
    let active_pipe = pipeline.filter(|p| p.enabled);
    if let Some(pipe) = active_pipe {
        pipe.validate_regexes()?;
    }

    attach_proxy_provider_nodes(&mut parsed, provider_payloads);
    let grp = group_name.trim();
    if !grp.is_empty() {
        for node in &mut parsed.nodes {
            node.group = grp.to_string();
        }
    }

    if let Some(pipe) = active_pipe {
        let mutates_titles = pipe.auto_region_flag
            || !pipe.rename_pattern.trim().is_empty()
            || !pipe.name_prefix.is_empty()
            || !pipe.name_suffix.is_empty();

        // Pre-materialize any group regex filters against original node titles before Sub-Store mutates titles.
        if !parsed.proxy_groups.is_empty() {
            let orig_index: HashMap<NodeId, &str> = parsed
                .nodes
                .iter()
                .map(|n| (n.id, n.name.as_str()))
                .collect();
            for pg in &mut parsed.proxy_groups {
                if pg.include_all_nodes || pg.filter_regex.is_some() || pg.exclude_regex.is_some() {
                    let matched = pg.resolve_matching_nodes_with_index(&parsed.nodes, &orig_index);
                    let matched_set: HashSet<NodeId> = matched.iter().copied().collect();
                    if !pg.ordered_entries.is_empty()
                        || pg.include_direct
                        || pg.include_reject
                        || !pg.sub_groups.is_empty()
                        || !pg.chains.is_empty()
                    {
                        pg.ordered_entries.retain(|entry| match entry {
                            OutboundTarget::Node(nid) => matched_set.contains(nid),
                            _ => true,
                        });
                        let mut existing_ordered: HashSet<NodeId> = pg
                            .ordered_entries
                            .iter()
                            .filter_map(|e| match e {
                                OutboundTarget::Node(nid) => Some(*nid),
                                _ => None,
                            })
                            .collect();
                        for &nid in &matched {
                            if existing_ordered.insert(nid) {
                                pg.ordered_entries.push(OutboundTarget::Node(nid));
                            }
                        }
                    }
                    pg.members = matched;
                    if !pg.include_all_nodes && mutates_titles {
                        pg.filter_regex = None;
                    }
                }
            }
        }

        let (filtered_nodes, dedup_remap) = apply_substore_pipeline_with_remap(parsed.nodes, pipe);
        parsed.nodes = filtered_nodes;
        let kept_ids: HashSet<NodeId> = parsed.nodes.iter().map(|n| n.id).collect();
        for pg in &mut parsed.proxy_groups {
            let mut seen = HashSet::with_capacity(pg.members.len());
            let mut remapped = Vec::with_capacity(pg.members.len());
            for id in pg.members.drain(..) {
                let target_id = dedup_remap.get(&id).copied().unwrap_or(id);
                if kept_ids.contains(&target_id) && seen.insert(target_id) {
                    remapped.push(target_id);
                }
            }
            pg.members = remapped;

            if !pg.ordered_entries.is_empty() {
                let mut seen_ord = HashSet::with_capacity(pg.ordered_entries.len());
                let mut remapped_ord = Vec::with_capacity(pg.ordered_entries.len());
                for entry in pg.ordered_entries.drain(..) {
                    match entry {
                        OutboundTarget::Node(id) => {
                            let target_id = dedup_remap.get(&id).copied().unwrap_or(id);
                            let next = OutboundTarget::Node(target_id);
                            if kept_ids.contains(&target_id) && seen_ord.insert(next.clone()) {
                                remapped_ord.push(next);
                            }
                        }
                        other => {
                            if seen_ord.insert(other.clone()) {
                                remapped_ord.push(other);
                            }
                        }
                    }
                }
                pg.ordered_entries = remapped_ord;
            }
        }

        // Iteratively prune broken chains and completely empty proxy groups together so
        // Group <-> Chain references converge cleanly.
        let mut pruned_group_ids: HashSet<GroupId> = HashSet::new();
        let mut dropped_chains: HashSet<ChainId> = HashSet::new();
        {
            let post_index: HashMap<NodeId, &str> = parsed
                .nodes
                .iter()
                .map(|n| (n.id, n.name.as_str()))
                .collect();
            let node_ref_map: HashMap<NodeId, &StandaloneNode> =
                parsed.nodes.iter().map(|n| (n.id, n)).collect();
            loop {
                let live_groups: HashSet<GroupId> =
                    parsed.proxy_groups.iter().map(|pg| pg.id).collect();
                let mut newly_dropped_chains = Vec::new();
                parsed.chains.retain_mut(|chain| {
                    for hop in &mut chain.hops {
                        *hop = dedup_remap.get(hop).copied().unwrap_or(*hop);
                    }
                    for target in &mut chain.hop_targets {
                        if let OutboundTarget::Node(nid) = target {
                            *nid = dedup_remap.get(nid).copied().unwrap_or(*nid);
                        }
                    }
                    let targets_alive = chain.effective_hop_targets().iter().all(|t| match t {
                        OutboundTarget::Node(nid) => kept_ids.contains(nid),
                        OutboundTarget::Group(gid) => live_groups.contains(gid),
                        _ => false,
                    });
                    let ok = targets_alive && chain.validate_ref(&node_ref_map).is_ok();
                    if !ok {
                        newly_dropped_chains.push(chain.id);
                    }
                    ok
                });
                if !newly_dropped_chains.is_empty() {
                    for cid in &newly_dropped_chains {
                        dropped_chains.insert(*cid);
                    }
                    for pg in &mut parsed.proxy_groups {
                        pg.chains.retain(|cid| !dropped_chains.contains(cid));
                        pg.ordered_entries.retain(
                            |e| !matches!(e, OutboundTarget::Chain(cid) if dropped_chains.contains(cid)),
                        );
                    }
                }

                let mut newly_pruned = Vec::new();
                for pg in &parsed.proxy_groups {
                    if !pg.sub_groups.is_empty()
                        || !pg.chains.is_empty()
                        || pg.include_direct
                        || pg.include_reject
                    {
                        continue;
                    }
                    if pg
                        .resolve_matching_nodes_with_index(&parsed.nodes, &post_index)
                        .is_empty()
                    {
                        newly_pruned.push(pg.id);
                    }
                }
                if !newly_pruned.is_empty() {
                    for gid in &newly_pruned {
                        pruned_group_ids.insert(*gid);
                    }
                    parsed
                        .proxy_groups
                        .retain(|pg| !pruned_group_ids.contains(&pg.id));
                    for pg in &mut parsed.proxy_groups {
                        pg.sub_groups.retain(|cid| !pruned_group_ids.contains(cid));
                        pg.ordered_entries.retain(
                            |e| !matches!(e, OutboundTarget::Group(gid) if pruned_group_ids.contains(gid)),
                        );
                    }
                }

                if newly_dropped_chains.is_empty() && newly_pruned.is_empty() {
                    break;
                }
            }
        }

        parsed.traffic_rules.retain_mut(|tr| match tr.target {
            OutboundTarget::Node(nid) => {
                let target_id = dedup_remap.get(&nid).copied().unwrap_or(nid);
                if kept_ids.contains(&target_id) {
                    tr.target = OutboundTarget::Node(target_id);
                    true
                } else {
                    false
                }
            }
            OutboundTarget::Group(gid) if pruned_group_ids.contains(&gid) => {
                tr.target = OutboundTarget::DefaultOutbound;
                true
            }
            OutboundTarget::Chain(cid) if dropped_chains.contains(&cid) => {
                tr.target = OutboundTarget::DefaultOutbound;
                true
            }
            _ => true,
        });

        prune_dialers(&mut parsed, &kept_ids, &dedup_remap, &dropped_chains);

        match parsed.default_target {
            Some(OutboundTarget::Node(nid)) => {
                let target_id = dedup_remap.get(&nid).copied().unwrap_or(nid);
                if kept_ids.contains(&target_id) {
                    parsed.default_target = Some(OutboundTarget::Node(target_id));
                } else {
                    parsed.default_target = parsed
                        .proxy_groups
                        .first()
                        .map(|g| OutboundTarget::Group(g.id))
                        .or_else(|| select_first_usable_node(&parsed.nodes));
                }
            }
            Some(OutboundTarget::Group(gid)) if pruned_group_ids.contains(&gid) => {
                parsed.default_target = parsed
                    .proxy_groups
                    .first()
                    .map(|g| OutboundTarget::Group(g.id))
                    .or_else(|| select_first_usable_node(&parsed.nodes));
            }
            _ => {}
        }
    }

    Ok(parsed)
}

/// Parses each fetched provider payload into nodes and adds them to the groups that `use:` the
/// provider. Unknown providers and unparsable payloads are skipped.
pub fn attach_proxy_provider_nodes(
    parsed: &mut ParsedSubscriptionBundle,
    provider_payloads: &[(String, String)],
) {
    for (provider, payload) in provider_payloads.iter().take(MAX_PROXY_PROVIDERS) {
        let Ok(nodes) = parse_subscription_payload(payload, "") else {
            continue;
        };
        let ids: Vec<NodeId> = nodes.iter().map(|n| n.id).collect();
        parsed.nodes.extend(nodes);
        for (gid, uses) in &parsed.group_provider_uses {
            if !uses.iter().any(|u| u == provider) {
                continue;
            }
            if let Some(group) = parsed.proxy_groups.iter_mut().find(|g| g.id == *gid) {
                for id in &ids {
                    if !group.members.contains(id) {
                        group.members.push(*id);
                    }
                    let target = OutboundTarget::Node(*id);
                    if !group.ordered_entries.contains(&target) {
                        group.ordered_entries.push(target);
                    }
                }
            }
        }
    }
}

/// Scrubs node dialers pointing at removed nodes, groups, or chains, and updates `default_target`
/// if it pointed at a dropped chain.
fn prune_dialers(
    parsed: &mut ParsedSubscriptionBundle,
    kept_ids: &HashSet<NodeId>,
    dedup_remap: &HashMap<NodeId, NodeId>,
    dropped_chains: &HashSet<ChainId>,
) {
    let group_ids: HashSet<GroupId> = parsed.proxy_groups.iter().map(|g| g.id).collect();
    let chain_ids: HashSet<ChainId> = parsed.chains.iter().map(|c| c.id).collect();
    for node in &mut parsed.nodes {
        let keep = match node.dial_opts.dialer {
            Some(OutboundTarget::Node(nid)) => {
                let target = dedup_remap.get(&nid).copied().unwrap_or(nid);
                node.dial_opts.dialer = Some(OutboundTarget::Node(target));
                kept_ids.contains(&target) && target != node.id
            }
            Some(OutboundTarget::Chain(cid)) => {
                !dropped_chains.contains(&cid) && chain_ids.contains(&cid)
            }
            Some(OutboundTarget::Group(gid)) => group_ids.contains(&gid),
            _ => true,
        };
        if !keep {
            node.dial_opts.dialer = None;
        }
    }
    break_node_dialer_cycles(&mut parsed.nodes);
    if matches!(
        parsed.default_target,
        Some(OutboundTarget::Chain(cid)) if dropped_chains.contains(&cid) || !chain_ids.contains(&cid)
    ) {
        parsed.default_target = parsed
            .proxy_groups
            .first()
            .map(|g| OutboundTarget::Group(g.id))
            .or_else(|| select_first_usable_node(&parsed.nodes));
    }
}

pub fn is_informational_placeholder_node(node: &StandaloneNode) -> bool {
    let srv = node
        .server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let bogus_ip = srv
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
    let bogus_host = srv.is_empty()
        || bogus_ip
        || matches!(
            srv.as_str(),
            "0.0.0.0"
                | "127.0.0.1"
                | "::"
                | "::1"
                | "localhost"
                | "example.com"
                | "www.example.com"
                | "example.org"
                | "www.example.org"
                | "invalid"
        )
        || srv.ends_with(".localhost")
        || srv.ends_with(".invalid");
    let info_title = [
        "剩余流量",
        "流量剩余",
        "套餐到期",
        "到期时间",
        "距离下次重置",
        "重置",
        "有效期",
        "过期时间",
        "官网",
        "网址",
        "群组",
        "公告",
    ]
    .iter()
    .any(|kw| node.name.contains(kw));
    info_title || bogus_host
}

pub fn select_first_usable_node(nodes: &[StandaloneNode]) -> Option<OutboundTarget> {
    nodes
        .iter()
        .find(|n| !is_informational_placeholder_node(n))
        .or_else(|| nodes.first())
        .map(|n| OutboundTarget::Node(n.id))
}

/// Old-to-new UUID remap table produced by [`reconcile_refreshed_subscription`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionReconcileReport {
    /// Maps old subscription `NodeId` -> reconciled `NodeId` in `parsed.nodes`
    /// (identity `id -> id` for preserved nodes, or `merged_old_id -> kept_id` for deduplicated/merged nodes).
    pub node_id_map: HashMap<NodeId, NodeId>,
    /// Maps old subscription `GroupId` -> reconciled `GroupId` in `parsed.proxy_groups`.
    pub group_id_map: HashMap<GroupId, GroupId>,
    /// Maps old subscription `ChainId` -> reconciled `ChainId` in `parsed.chains`.
    pub chain_id_map: HashMap<ChainId, ChainId>,
}

impl SubscriptionReconcileReport {
    /// Remaps an `OutboundTarget` through the old-to-new ID tables if present, leaving
    /// unmapped targets (such as manual entities or other subscriptions) unchanged.
    pub fn remap_target(&self, target: &OutboundTarget) -> OutboundTarget {
        match target {
            OutboundTarget::Node(nid) => {
                OutboundTarget::Node(self.node_id_map.get(nid).copied().unwrap_or(*nid))
            }
            OutboundTarget::Group(gid) => {
                OutboundTarget::Group(self.group_id_map.get(gid).copied().unwrap_or(*gid))
            }
            OutboundTarget::Chain(cid) => {
                OutboundTarget::Chain(self.chain_id_map.get(cid).copied().unwrap_or(*cid))
            }
            other => other.clone(),
        }
    }
}

/// Reconciles newly parsed subscription entities (`nodes`, `proxy_groups`, `chains`) against the
/// existing entities of that subscription:
/// - Matches `ProxyGroup`s and `ProxyChain`s by trimmed `name`.
/// - Matches `StandaloneNode`s by `(name, protocol, server, port)` -> fallback unique `name`
///   -> fallback unique `(protocol, server, port)`.
/// - Reuses existing `NodeId` / `GroupId` / `ChainId` UUIDs in-place across `parsed` (rewriting
///   internal group, chain, rule, dialer, and `default_target` references).
/// - Preserves `old_group.selected` on refreshed groups when the selected target still exists in
///   the refreshed group.
/// - Returns [`SubscriptionReconcileReport`] containing the old->new remap maps (including
///   merged/deduplicated items).
pub fn reconcile_refreshed_subscription(
    parsed: &mut ParsedSubscriptionBundle,
    existing_nodes: &[StandaloneNode],
    existing_groups: &[ProxyGroup],
    existing_chains: &[ProxyChain],
) -> SubscriptionReconcileReport {
    let mut report = SubscriptionReconcileReport::default();

    let exact_key = |n: &StandaloneNode| -> (String, ProtocolKind, String, u16) {
        (
            n.name.trim().to_string(),
            n.protocol_kind(),
            n.server.trim().to_ascii_lowercase(),
            n.port,
        )
    };
    let name_key = |n: &StandaloneNode| -> String { n.name.trim().to_string() };
    let endpoint_key = |n: &StandaloneNode| -> (ProtocolKind, String, u16) {
        (
            n.protocol_kind(),
            n.server.trim().to_ascii_lowercase(),
            n.port,
        )
    };

    let mut used_old_node = vec![false; existing_nodes.len()];
    let mut matched_old_for_new_node: Vec<Option<usize>> = vec![None; parsed.nodes.len()];

    // Tier 1: exact `(name, protocol, server, port)`
    for (new_i, new_n) in parsed.nodes.iter().enumerate() {
        let k = exact_key(new_n);
        if let Some(old_i) = existing_nodes
            .iter()
            .enumerate()
            .find_map(|(i, old_n)| (!used_old_node[i] && exact_key(old_n) == k).then_some(i))
        {
            used_old_node[old_i] = true;
            matched_old_for_new_node[new_i] = Some(old_i);
        }
    }

    // Tier 2: fallback unique `name` among unmatched nodes
    {
        let mut old_name_counts: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, old_n) in existing_nodes.iter().enumerate() {
            if !used_old_node[i] {
                old_name_counts.entry(name_key(old_n)).or_default().push(i);
            }
        }
        let mut new_name_counts: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, new_n) in parsed.nodes.iter().enumerate() {
            if matched_old_for_new_node[i].is_none() {
                new_name_counts.entry(name_key(new_n)).or_default().push(i);
            }
        }
        for (nm, new_indices) in &new_name_counts {
            if new_indices.len() == 1
                && let Some(old_indices) = old_name_counts.get(nm)
                && old_indices.len() == 1
            {
                let new_i = new_indices[0];
                let old_i = old_indices[0];
                used_old_node[old_i] = true;
                matched_old_for_new_node[new_i] = Some(old_i);
            }
        }
    }

    // Tier 3: fallback unique `(protocol, server, port)` among unmatched nodes
    {
        let mut old_ep_counts: HashMap<(ProtocolKind, String, u16), Vec<usize>> = HashMap::new();
        for (i, old_n) in existing_nodes.iter().enumerate() {
            if !used_old_node[i] {
                old_ep_counts
                    .entry(endpoint_key(old_n))
                    .or_default()
                    .push(i);
            }
        }
        let mut new_ep_counts: HashMap<(ProtocolKind, String, u16), Vec<usize>> = HashMap::new();
        for (i, new_n) in parsed.nodes.iter().enumerate() {
            if matched_old_for_new_node[i].is_none() {
                new_ep_counts
                    .entry(endpoint_key(new_n))
                    .or_default()
                    .push(i);
            }
        }
        for (ep, new_indices) in &new_ep_counts {
            if new_indices.len() == 1
                && let Some(old_indices) = old_ep_counts.get(ep)
                && old_indices.len() == 1
            {
                let new_i = new_indices[0];
                let old_i = old_indices[0];
                used_old_node[old_i] = true;
                matched_old_for_new_node[new_i] = Some(old_i);
            }
        }
    }

    let mut temp_to_final_node: HashMap<NodeId, NodeId> = HashMap::new();
    for (new_i, old_opt) in matched_old_for_new_node.iter().enumerate() {
        if let Some(old_i) = *old_opt {
            let old_n = &existing_nodes[old_i];
            let new_n = &mut parsed.nodes[new_i];
            temp_to_final_node.insert(new_n.id, old_n.id);
            new_n.id = old_n.id;
            new_n.created_at = old_n.created_at;
            if new_n.probe_cache.checked_at.is_none() && endpoint_key(new_n) == endpoint_key(old_n)
            {
                new_n.probe_cache = old_n.probe_cache.clone();
            }
            report.node_id_map.insert(old_n.id, old_n.id);
        }
    }

    // Record merged/deduplicated old nodes into `report.node_id_map` when unambiguous.
    for (old_i, old_n) in existing_nodes.iter().enumerate() {
        if used_old_node[old_i] {
            continue;
        }
        let ek = exact_key(old_n);
        let exact_matches: Vec<NodeId> = parsed
            .nodes
            .iter()
            .filter(|n| exact_key(n) == ek)
            .map(|n| n.id)
            .collect();
        if exact_matches.len() == 1 {
            report.node_id_map.insert(old_n.id, exact_matches[0]);
            continue;
        }
        let epk = endpoint_key(old_n);
        let ep_matches: Vec<NodeId> = parsed
            .nodes
            .iter()
            .filter(|n| endpoint_key(n) == epk)
            .map(|n| n.id)
            .collect();
        if ep_matches.len() == 1 {
            report.node_id_map.insert(old_n.id, ep_matches[0]);
            continue;
        }
        let nk = name_key(old_n);
        let nm_matches: Vec<NodeId> = parsed
            .nodes
            .iter()
            .filter(|n| name_key(n) == nk)
            .map(|n| n.id)
            .collect();
        if nm_matches.len() == 1 {
            report.node_id_map.insert(old_n.id, nm_matches[0]);
        }
    }

    // Match ProxyGroups by trimmed name
    let mut used_old_group = vec![false; existing_groups.len()];
    let mut temp_to_final_group: HashMap<GroupId, GroupId> = HashMap::new();
    let mut old_group_by_final_id: HashMap<GroupId, &ProxyGroup> = HashMap::new();
    for new_g in &mut parsed.proxy_groups {
        let nm = new_g.name.trim();
        if let Some((old_i, old_g)) = existing_groups
            .iter()
            .enumerate()
            .find(|(i, g)| !used_old_group[*i] && g.name.trim() == nm)
        {
            used_old_group[old_i] = true;
            temp_to_final_group.insert(new_g.id, old_g.id);
            new_g.id = old_g.id;
            report.group_id_map.insert(old_g.id, old_g.id);
            old_group_by_final_id.insert(old_g.id, old_g);
        }
    }
    for (old_i, old_g) in existing_groups.iter().enumerate() {
        if !used_old_group[old_i] {
            let nm = old_g.name.trim();
            let matches: Vec<GroupId> = parsed
                .proxy_groups
                .iter()
                .filter(|g| g.name.trim() == nm)
                .map(|g| g.id)
                .collect();
            if matches.len() == 1 {
                report.group_id_map.insert(old_g.id, matches[0]);
            }
        }
    }

    // Match ProxyChains by trimmed name
    let mut used_old_chain = vec![false; existing_chains.len()];
    let mut temp_to_final_chain: HashMap<ChainId, ChainId> = HashMap::new();
    for new_c in &mut parsed.chains {
        let nm = new_c.name.trim();
        if let Some((old_i, old_c)) = existing_chains
            .iter()
            .enumerate()
            .find(|(i, c)| !used_old_chain[*i] && c.name.trim() == nm)
        {
            used_old_chain[old_i] = true;
            temp_to_final_chain.insert(new_c.id, old_c.id);
            new_c.id = old_c.id;
            new_c.created_at = old_c.created_at;
            report.chain_id_map.insert(old_c.id, old_c.id);
        }
    }
    for (old_i, old_c) in existing_chains.iter().enumerate() {
        if !used_old_chain[old_i] {
            let nm = old_c.name.trim();
            let matches: Vec<ChainId> = parsed
                .chains
                .iter()
                .filter(|c| c.name.trim() == nm)
                .map(|c| c.id)
                .collect();
            if matches.len() == 1 {
                report.chain_id_map.insert(old_c.id, matches[0]);
            }
        }
    }

    let remap_internal = |target: &OutboundTarget| -> OutboundTarget {
        match target {
            OutboundTarget::Node(nid) => {
                OutboundTarget::Node(temp_to_final_node.get(nid).copied().unwrap_or(*nid))
            }
            OutboundTarget::Group(gid) => {
                OutboundTarget::Group(temp_to_final_group.get(gid).copied().unwrap_or(*gid))
            }
            OutboundTarget::Chain(cid) => {
                OutboundTarget::Chain(temp_to_final_chain.get(cid).copied().unwrap_or(*cid))
            }
            other => other.clone(),
        }
    };

    for node in &mut parsed.nodes {
        if let Some(dialer) = &node.dial_opts.dialer {
            node.dial_opts.dialer = Some(remap_internal(dialer));
        }
    }

    for pg in &mut parsed.proxy_groups {
        for nid in &mut pg.members {
            *nid = temp_to_final_node.get(nid).copied().unwrap_or(*nid);
        }
        for gid in &mut pg.sub_groups {
            *gid = temp_to_final_group.get(gid).copied().unwrap_or(*gid);
        }
        for cid in &mut pg.chains {
            *cid = temp_to_final_chain.get(cid).copied().unwrap_or(*cid);
        }
        for entry in &mut pg.ordered_entries {
            *entry = remap_internal(entry);
        }
        if let Some(sel) = &pg.selected {
            pg.selected = Some(remap_internal(sel));
        }
    }

    for chain in &mut parsed.chains {
        for nid in &mut chain.hops {
            *nid = temp_to_final_node.get(nid).copied().unwrap_or(*nid);
        }
        for target in &mut chain.hop_targets {
            *target = remap_internal(target);
        }
    }

    for tr in &mut parsed.traffic_rules {
        tr.target = remap_internal(&tr.target);
    }

    if let Some(dt) = &parsed.default_target {
        parsed.default_target = Some(remap_internal(dt));
    }

    for (gid, _) in &mut parsed.group_provider_uses {
        *gid = temp_to_final_group.get(gid).copied().unwrap_or(*gid);
    }

    // Preserve `old_group.selected` when the selected target still exists in the refreshed group.
    let name_index: HashMap<NodeId, &str> = parsed
        .nodes
        .iter()
        .map(|n| (n.id, n.name.as_str()))
        .collect();
    for pg in &mut parsed.proxy_groups {
        if pg.selected.is_some() {
            continue;
        }
        let Some(old_g) = old_group_by_final_id.get(&pg.id) else {
            continue;
        };
        let Some(old_sel) = &old_g.selected else {
            continue;
        };
        let candidate = report.remap_target(old_sel);
        let valid_in_group = match &candidate {
            OutboundTarget::Direct => pg.include_direct,
            OutboundTarget::Block => pg.include_reject,
            OutboundTarget::Group(gid) => pg.sub_groups.contains(gid),
            OutboundTarget::Chain(cid) => pg.chains.contains(cid),
            OutboundTarget::Node(nid) => {
                pg.members.contains(nid)
                    || pg
                        .resolve_matching_nodes_with_index(&parsed.nodes, &name_index)
                        .contains(nid)
            }
            OutboundTarget::DefaultOutbound => false,
        };
        if valid_in_group {
            pg.selected = Some(candidate);
        }
    }

    report
}

/// Computes a deterministic subscription-scoped rule provider name (`<raw>@<sub8>`) to resolve
/// cross-subscription `rule-providers` name collisions without clobbering another subscription's ruleset.
pub fn scoped_rule_provider_name(raw_name: &str, sub_id: SubId) -> String {
    let trimmed = raw_name.trim();
    let simple = sub_id.simple().to_string();
    let short = &simple[..8];
    let suffix = format!("@{short}");
    if trimmed.ends_with(&suffix) {
        trimmed.to_string()
    } else {
        format!("{trimmed}{suffix}")
    }
}

/// Rewrites `RULE-SET` references inside a `TrafficRule` (both `TrafficRuleKind::RuleSet` and
/// nested `RULE-SET,<name>` sub-clauses inside compound `AND`/`OR`/`NOT` rules) according to `remap`.
pub fn rewrite_traffic_rule_provider_refs(
    rule: &mut TrafficRule,
    remap: &HashMap<String, String>,
) -> bool {
    if remap.is_empty() {
        return false;
    }
    match rule.kind {
        TrafficRuleKind::RuleSet => {
            if let Some(new_name) = remap.get(rule.payload.trim())
                && rule.payload != *new_name
            {
                rule.payload = new_name.clone();
                return true;
            }
            false
        }
        TrafficRuleKind::LogicalAnd | TrafficRuleKind::LogicalOr | TrafficRuleKind::LogicalNot => {
            let expr = rule.payload.as_str();
            let upper = expr.to_ascii_uppercase();
            let mut out = String::with_capacity(expr.len());
            let mut cursor = 0usize;
            let mut changed = false;
            while let Some(rel) = upper[cursor..].find("RULE-SET,") {
                let prefix_start = cursor + rel;
                let name_start = prefix_start + "RULE-SET,".len();
                out.push_str(&expr[cursor..name_start]);
                let rest = &expr[name_start..];
                let name_end_rel = rest.find([',', ')']).unwrap_or(rest.len());
                let raw_tok = &rest[..name_end_rel];
                let trimmed_tok = raw_tok.trim();
                if let Some(new_name) = remap.get(trimmed_tok) {
                    out.push_str(new_name);
                    if new_name != raw_tok {
                        changed = true;
                    }
                } else {
                    out.push_str(raw_tok);
                }
                cursor = name_start + name_end_rel;
            }
            if changed {
                out.push_str(&expr[cursor..]);
                rule.payload = out;
            }
            changed
        }
        _ => false,
    }
}

/// Disambiguates `providers` belonging to `sub_id` against `existing_providers` from other
/// subscriptions/manual rulesets, rewriting matching `RuleSet` references in `rules` in-place.
pub fn disambiguate_subscription_rule_providers(
    sub_id: SubId,
    providers: &mut [RuleProvider],
    rules: &mut [TrafficRule],
    existing_providers: &[RuleProvider],
) -> HashMap<String, String> {
    let mut occupied: HashMap<String, Option<SubId>> = HashMap::new();
    for ep in existing_providers {
        if ep.source_sub_id != Some(sub_id) {
            occupied.insert(ep.name.clone(), ep.source_sub_id);
        }
    }

    let mut remap: HashMap<String, String> = HashMap::new();
    for prov in providers.iter_mut() {
        prov.source_sub_id = Some(sub_id);
        let raw_name = prov.name.trim().to_string();
        if occupied.contains_key(&raw_name) {
            let mut candidate = scoped_rule_provider_name(&raw_name, sub_id);
            if occupied.contains_key(&candidate) {
                candidate = format!("{raw_name}@{}", sub_id.simple());
            }
            occupied.insert(candidate.clone(), Some(sub_id));
            if candidate != raw_name {
                remap.insert(raw_name, candidate.clone());
                prov.name = candidate;
            }
        } else {
            occupied.insert(raw_name, Some(sub_id));
        }
    }

    if !remap.is_empty() {
        for rule in rules.iter_mut() {
            rewrite_traffic_rule_provider_refs(rule, &remap);
        }
    }
    remap
}

fn parse_subscription_full_inner(trimmed: &str) -> Result<ParsedSubscriptionBundle> {
    if looks_like_clash_yaml(trimmed) {
        return parse_clash_yaml_full(trimmed);
    }

    let has_uri_scheme = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .any(|l| l.contains("://"));

    // Decode Base64 once and dispatch directly without re-decoding in `parse_subscription_inner`.
    if !has_uri_scheme
        && let Ok(bytes) = decode_base64_flex(trimmed)
        && let Ok(decoded_str) = String::from_utf8(bytes)
    {
        let inner = decoded_str.trim_start_matches('\u{feff}').trim();
        if !inner.is_empty() && inner != trimmed {
            if looks_like_clash_yaml(inner) {
                return parse_clash_yaml_full(inner);
            }
            let nodes = parse_decoded_non_yaml_payload(inner)?;
            let default_target = select_first_usable_node(&nodes);
            return Ok(ParsedSubscriptionBundle {
                nodes,
                default_target,
                ..Default::default()
            });
        }
    }

    let nodes = parse_decoded_non_yaml_payload(trimmed)?;
    let default_target = select_first_usable_node(&nodes);
    Ok(ParsedSubscriptionBundle {
        nodes,
        default_target,
        ..Default::default()
    })
}

fn parse_decoded_non_yaml_payload(text: &str) -> Result<Vec<StandaloneNode>> {
    if text.starts_with('{')
        && let Ok(json_val) = serde_json::from_str::<serde_json::Value>(text)
        && (json_val.get("outbounds").is_some() || json_val.get("endpoints").is_some())
    {
        return parse_singbox_outbounds(&json_val);
    }
    if text.contains("[Interface]") && text.contains("[Peer]") {
        return Ok(vec![parse_share_link(text)?]);
    }
    parse_multiline_share_links(text)
}

fn parse_subscription_inner(trimmed: &str) -> Result<Vec<StandaloneNode>> {
    // 1. sing-box JSON (`{ ... "outbounds": [...] ... }`)
    if trimmed.starts_with('{')
        && let Ok(json_val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && (json_val.get("outbounds").is_some() || json_val.get("endpoints").is_some())
    {
        return parse_singbox_outbounds(&json_val);
    }

    // 2. WireGuard `.conf` block
    if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        return Ok(vec![parse_share_link(trimmed)?]);
    }

    // 3. Clash / Mihomo YAML (`proxies:`)
    if looks_like_clash_yaml(trimmed) {
        return parse_clash_yaml(trimmed);
    }

    // 4. Base64-encoded payload (if no `://` on non-comment lines)
    let has_uri_scheme = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .any(|l| l.contains("://"));

    if !has_uri_scheme
        && let Ok(bytes) = decode_base64_flex(trimmed)
        && let Ok(decoded_str) = String::from_utf8(bytes)
    {
        let inner = decoded_str.trim_start_matches('\u{feff}').trim();
        if !inner.is_empty() && inner != trimmed {
            if looks_like_clash_yaml(inner) {
                return parse_clash_yaml(inner);
            }
            return parse_decoded_non_yaml_payload(inner);
        }
    }

    // 5. Plain multi-line share links
    parse_multiline_share_links(trimmed)
}

fn looks_like_clash_yaml(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim_start();
        t.starts_with("proxies:") || t.starts_with("\"proxies\":") || t.starts_with("'proxies':")
    })
}

fn parse_multiline_share_links(text: &str) -> Result<Vec<StandaloneNode>> {
    let mut nodes = Vec::new();
    let mut last_err: Option<IrError> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        match parse_share_link(trimmed) {
            Ok(node) => nodes.push(node),
            Err(e) => last_err = Some(e),
        }
    }

    if nodes.is_empty() {
        Err(last_err.unwrap_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr(
                    "订阅内容中未解析到任何有效节点",
                    "No valid node was found in the subscription",
                )
                .to_string(),
            )
        }))
    } else {
        Ok(nodes)
    }
}

// ---- Clash / Mihomo YAML Parser ----

/// Pre-validates untrusted YAML text to guard against Billion Laughs / alias-bomb DoS (including
/// YAML 1.2 indentless block sequences and extended `ns-anchor-char` names) before `serde_yaml::from_str`
/// expands anchors, and enforces an iterative node/byte budget after expansion.
fn parse_safe_yaml(text: &str) -> Result<serde_yaml::Value> {
    if text.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(IrError::Serialization(
            crate::i18n::tr(
                "Clash YAML 体积超过 16 MiB 限制",
                "The Clash YAML exceeds the 16 MiB limit",
            )
            .to_string(),
        ));
    }

    let mut anchor_count: usize = 0;
    let mut alias_count: usize = 0;
    let mut nested_anchor_aliases: usize = 0;
    let mut in_anchor_indent: Option<(usize, usize)> = None; // (indent, flow_depth_at_anchor)
    let mut flow_depth: usize = 0;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - trimmed.len();
        let is_block_seq_entry =
            trimmed == "-" || trimmed.starts_with("- ") || trimmed.starts_with("-\t");

        if let Some((anc_indent, anc_flow)) = in_anchor_indent
            && flow_depth <= anc_flow
            && (indent < anc_indent || (indent == anc_indent && !is_block_seq_entry))
        {
            in_anchor_indent = None;
        }

        // Tokenize outside quotes to find YAML 1.2 anchors (`&name`), aliases (`*name`), and flow nesting.
        let mut line_anchors = 0usize;
        let mut line_aliases = 0usize;
        let mut first_anchor_flow_depth: Option<usize> = None;
        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        let mut in_single = false;
        let mut in_double = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\'' && !in_double {
                in_single = !in_single;
                i += 1;
                continue;
            }
            if b == b'"' && !in_single {
                in_double = !in_double;
                i += 1;
                continue;
            }
            if in_double && b == b'\\' {
                i += 2;
                continue;
            }
            if !in_single && !in_double {
                if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                    break;
                }
                match b {
                    b'[' | b'{' => {
                        flow_depth += 1;
                        if flow_depth > MAX_YAML_FLOW_DEPTH {
                            return Err(IrError::Serialization(
                                crate::i18n::tr(
                                    "Clash YAML 嵌套层级过深（超过安全限制）",
                                    "The Clash YAML is nested too deeply (safety limit exceeded)",
                                )
                                .to_string(),
                            ));
                        }
                    }
                    b']' | b'}' => {
                        flow_depth = flow_depth.saturating_sub(1);
                        if let Some((_, anc_flow)) = in_anchor_indent
                            && anc_flow > flow_depth
                        {
                            in_anchor_indent = None;
                        }
                    }
                    b'&' | b'*' => {
                        let prev_delim = i == 0
                            || matches!(
                                bytes[i - 1],
                                b' ' | b'\t' | b':' | b'[' | b',' | b'{' | b'-' | b'?'
                            );
                        if prev_delim && i + 1 < bytes.len() && is_yaml_anchor_char(bytes[i + 1]) {
                            if b == b'&' {
                                line_anchors += 1;
                                if first_anchor_flow_depth.is_none() {
                                    first_anchor_flow_depth = Some(flow_depth);
                                }
                            } else {
                                line_aliases += 1;
                            }
                        }
                    }
                    _ => {}
                }
            }
            i += 1;
        }

        anchor_count += line_anchors;
        alias_count += line_aliases;
        if let Some(anc_flow) = first_anchor_flow_depth
            && in_anchor_indent.is_none()
        {
            in_anchor_indent = Some((indent, anc_flow));
        }
        if line_aliases > 0 && (in_anchor_indent.is_some() || line_anchors > 0) {
            nested_anchor_aliases += line_aliases;
        }

        if anchor_count > MAX_YAML_ANCHORS
            || alias_count > MAX_YAML_ALIASES
            || nested_anchor_aliases > MAX_YAML_NESTED_ANCHOR_ALIASES
        {
            return Err(IrError::Serialization(
                crate::i18n::tr("Clash YAML 包含异常过多的锚点或嵌套别名引用（已拦截潜在 YAML 炸弹）", "The Clash YAML has too many anchors or nested aliases (blocked a potential YAML bomb)").to_string(),
            ));
        }
    }

    let mut doc: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| {
        IrError::Serialization(crate::trf!(
            "Clash YAML 解析失败: {e}",
            "Failed to parse the Clash YAML: {e}"
        ))
    })?;
    enforce_yaml_value_budget(&doc)?;
    doc.apply_merge().map_err(|e| {
        IrError::Serialization(crate::trf!(
            "Clash YAML 合并锚点失败: {e}",
            "Failed to merge Clash YAML anchors: {e}"
        ))
    })?;
    enforce_yaml_value_budget(&doc)?;
    Ok(doc)
}

/// YAML 1.2 `ns-anchor-char`: any non-whitespace character excluding flow indicators `,`, `[`, `]`, `{`, `}`.
fn is_yaml_anchor_char(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b',' | b'[' | b']' | b'{' | b'}')
}

fn enforce_yaml_value_budget(root: &serde_yaml::Value) -> Result<()> {
    let mut stack: Vec<(&serde_yaml::Value, usize)> = vec![(root, 0)];
    let mut visited_nodes: usize = 0;
    let mut scalar_bytes: usize = 0;

    while let Some((val, depth)) = stack.pop() {
        if depth > MAX_YAML_FLOW_DEPTH {
            return Err(IrError::Serialization(
                crate::i18n::tr(
                    "Clash YAML 结构深度超过安全上限",
                    "The Clash YAML structure exceeds the safety depth limit",
                )
                .to_string(),
            ));
        }
        visited_nodes += 1;
        if visited_nodes > MAX_YAML_EXPANDED_NODES {
            return Err(IrError::Serialization(
                crate::i18n::tr("Clash YAML 展开后节点总数超出安全上限（疑似锚点放大攻击）", "The expanded Clash YAML exceeds the node limit (suspected anchor amplification)").to_string(),
            ));
        }
        match val {
            serde_yaml::Value::String(s) => {
                scalar_bytes = scalar_bytes.saturating_add(s.len());
                if scalar_bytes > MAX_YAML_EXPANDED_BYTES {
                    return Err(IrError::Serialization(
                        crate::i18n::tr(
                            "Clash YAML 展开后文本总容量超出 32 MiB 安全上限",
                            "The expanded Clash YAML exceeds the 32 MiB safety limit",
                        )
                        .to_string(),
                    ));
                }
            }
            serde_yaml::Value::Sequence(seq) => {
                for child in seq {
                    stack.push((child, depth + 1));
                }
            }
            serde_yaml::Value::Mapping(map) => {
                for (k, v) in map {
                    stack.push((k, depth + 1));
                    stack.push((v, depth + 1));
                }
            }
            serde_yaml::Value::Tagged(tagged) => {
                stack.push((&tagged.value, depth + 1));
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_clash_yaml(text: &str) -> Result<Vec<StandaloneNode>> {
    let doc = parse_safe_yaml(text)?;

    let proxies = doc
        .get("proxies")
        .and_then(|v| v.as_sequence())
        .ok_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr(
                    "Clash YAML 缺少 proxies 列表",
                    "The Clash YAML has no proxies list",
                )
                .to_string(),
            )
        })?;

    let mut nodes = Vec::new();
    let mut last_err: Option<IrError> = None;

    for item in proxies {
        match parse_clash_proxy_item(item) {
            Ok(node) => nodes.push(node),
            Err(e) => last_err = Some(e),
        }
    }

    if nodes.is_empty() && !proxies.is_empty() {
        Err(last_err.unwrap_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr(
                    "Clash YAML proxies 中没有可识别的节点",
                    "The Clash YAML proxies list contains no recognizable node",
                )
                .to_string(),
            )
        }))
    } else {
        Ok(nodes)
    }
}

fn yaml_first_scalar_str(val: Option<&serde_yaml::Value>) -> Option<String> {
    let v = val?;
    match v {
        serde_yaml::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        serde_yaml::Value::Sequence(seq) => seq.first().and_then(|first| match first {
            serde_yaml::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            serde_yaml::Value::Number(n) => Some(n.to_string()),
            _ => None,
        }),
        _ => None,
    }
}

fn parse_clash_proxy_item(item: &serde_yaml::Value) -> Result<StandaloneNode> {
    let kind = yaml_str(item, "type")
        .ok_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr("Clash 节点缺少 type", "Clash node is missing type").to_string(),
            )
        })?
        .to_ascii_lowercase();

    // WireGuard in Mihomo may put server/port inside `peers[0]`
    let peer0 = item
        .get("peers")
        .and_then(|p| p.as_sequence())
        .and_then(|seq| seq.first());

    let server = yaml_str(item, "server")
        .or_else(|| peer0.and_then(|p| yaml_str(p, "server")))
        .ok_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr("Clash 节点缺少 server", "Clash node is missing server")
                    .to_string(),
            )
        })?;

    let mieru_port_spec = if kind == "mieru" {
        yaml_first_scalar_str(item.get("port-range"))
            .or_else(|| yaml_first_scalar_str(item.get("ports")))
    } else {
        None
    };

    let port = yaml_u16(item, "port")
        .or_else(|| peer0.and_then(|p| yaml_u16(p, "port")))
        .or_else(|| {
            mieru_port_spec.as_deref().and_then(|pr| {
                pr.parse::<u16>()
                    .ok()
                    .or_else(|| parse_port_hopping_str(pr, 30).map(|ph| ph.start_port))
            })
        })
        .filter(|&p| p > 0)
        .ok_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr(
                    "Clash 节点缺少有效 port",
                    "Clash node is missing a valid port",
                )
                .to_string(),
            )
        })?;

    let name =
        yaml_str(item, "name").unwrap_or_else(|| format!("{}-{server}", kind.to_uppercase()));

    let protocol = match kind.as_str() {
        "vless" => {
            let uuid = yaml_str(item, "uuid").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr("Clash VLESS 缺少 uuid", "Clash VLESS is missing uuid")
                        .to_string(),
                )
            })?;
            let flow = yaml_str(item, "flow");
            let tls = yaml_clash_tls(item, false);
            let transport = yaml_clash_transport(item);
            ProtocolConfig::Vless(VlessConfig {
                uuid,
                flow,
                tls,
                transport,
            })
        }
        "vmess" => {
            let uuid = yaml_str(item, "uuid").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr("Clash VMess 缺少 uuid", "Clash VMess is missing uuid")
                        .to_string(),
                )
            })?;
            let alter_id = yaml_u16(item, "alterId")
                .or_else(|| yaml_u16(item, "alter-id"))
                .or_else(|| yaml_u16(item, "aid"))
                .unwrap_or(0);
            let security = yaml_str(item, "cipher")
                .or_else(|| yaml_str(item, "security"))
                .unwrap_or_else(|| "auto".to_string());
            let tls = yaml_clash_tls(item, false);
            let transport = yaml_clash_transport(item);
            ProtocolConfig::Vmess(VmessConfig {
                uuid,
                alter_id,
                security,
                tls,
                transport,
            })
        }
        "trojan" => {
            let password = yaml_str(item, "password").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr(
                        "Clash Trojan 缺少 password",
                        "Clash Trojan is missing password",
                    )
                    .to_string(),
                )
            })?;
            let tls = yaml_clash_tls(item, true);
            let transport = yaml_clash_transport(item);
            ProtocolConfig::Trojan(TrojanConfig {
                password,
                tls,
                transport,
            })
        }
        "ss" | "shadowsocks" => {
            let method = yaml_str(item, "cipher")
                .or_else(|| yaml_str(item, "method"))
                .ok_or_else(|| {
                    IrError::InvalidShareLink(
                        crate::i18n::tr("Clash SS 缺少 cipher", "Clash SS is missing cipher")
                            .to_string(),
                    )
                })?;
            let password = yaml_str(item, "password").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr("Clash SS 缺少 password", "Clash SS is missing password")
                        .to_string(),
                )
            })?;
            let plugin = yaml_str(item, "plugin");
            let plugin_opts = yaml_plugin_opts(item.get("plugin-opts"));
            ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method,
                password,
                plugin,
                plugin_opts,
            })
        }
        "hysteria2" | "hy2" => {
            let password = yaml_str(item, "password")
                .or_else(|| yaml_str(item, "auth"))
                .ok_or_else(|| {
                    IrError::InvalidShareLink(
                        crate::i18n::tr(
                            "Clash Hysteria2 缺少 password",
                            "Clash Hysteria2 is missing password",
                        )
                        .to_string(),
                    )
                })?;
            let obfs = yaml_str(item, "obfs")
                .filter(|s| !s.eq_ignore_ascii_case("none"))
                .map(|obfs_type| Hysteria2Obfs {
                    obfs_type,
                    password: yaml_str(item, "obfs-password").unwrap_or_default(),
                });
            let up_mbps = yaml_bandwidth_mbps(item, "up");
            let down_mbps = yaml_bandwidth_mbps(item, "down");
            let hop_interval = yaml_u32(item, "hop-interval")
                .or_else(|| yaml_u32(item, "hop_interval"))
                .filter(|&v| v > 0)
                .unwrap_or(30);
            let port_hopping = yaml_str(item, "ports")
                .or_else(|| yaml_str(item, "mport"))
                .and_then(|s| parse_port_hopping_str(&s, hop_interval));
            let tls = yaml_clash_tls(item, true);
            ProtocolConfig::Hysteria2(Hysteria2Config {
                password,
                obfs,
                up_mbps,
                down_mbps,
                port_hopping,
                tls,
            })
        }
        "tuic" => {
            let uuid = yaml_str(item, "uuid").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr("Clash TUIC v5 缺少 uuid", "Clash TUIC v5 is missing uuid")
                        .to_string(),
                )
            })?;
            let password = yaml_str(item, "password").unwrap_or_default();
            let congestion_control = yaml_str(item, "congestion-controller")
                .or_else(|| yaml_str(item, "congestion_control"))
                .unwrap_or_else(|| "bbr".to_string());
            let udp_relay_mode = yaml_str(item, "udp-relay-mode")
                .or_else(|| yaml_str(item, "udp_relay_mode"))
                .unwrap_or_else(|| "native".to_string());
            let zero_rtt = yaml_bool(item, "reduce-rtt")
                .or_else(|| yaml_bool(item, "zero-rtt"))
                .unwrap_or(false);
            let disable_sni = yaml_bool(item, "disable-sni")
                .or_else(|| yaml_bool(item, "disable_sni"))
                .unwrap_or(false);
            let mut tls = yaml_clash_tls(item, true);
            if tls.alpn.is_empty() {
                tls.alpn.push("h3".to_string());
            }
            ProtocolConfig::TuicV5(TuicV5Config {
                uuid,
                password,
                congestion_control,
                udp_relay_mode,
                zero_rtt,
                disable_sni,
                tls,
            })
        }
        "anytls" => {
            let password = yaml_str(item, "password").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr(
                        "Clash AnyTLS 缺少 password",
                        "Clash AnyTLS is missing password",
                    )
                    .to_string(),
                )
            })?;
            let tls = yaml_clash_tls(item, true);
            let idle_session_check_interval_secs = yaml_u32(item, "idle-session-check-interval")
                .or_else(|| yaml_u32(item, "idle_session_check_interval"));
            let idle_session_timeout_secs = yaml_u32(item, "idle-session-timeout")
                .or_else(|| yaml_u32(item, "idle_session_timeout"));
            let min_idle_session =
                yaml_u32(item, "min-idle-session").or_else(|| yaml_u32(item, "min_idle_session"));
            ProtocolConfig::AnyTls(AnyTlsConfig {
                password,
                tls,
                idle_session_check_interval_secs,
                idle_session_timeout_secs,
                min_idle_session,
            })
        }
        "wireguard" => {
            let private_key = yaml_str(item, "private-key")
                .or_else(|| yaml_str(item, "private_key"))
                .ok_or_else(|| {
                    IrError::InvalidShareLink(
                        crate::i18n::tr(
                            "Clash WireGuard 缺少 private-key",
                            "Clash WireGuard is missing private-key",
                        )
                        .to_string(),
                    )
                })?;
            let peer_public_key = yaml_str(item, "public-key")
                .or_else(|| yaml_str(item, "public_key"))
                .or_else(|| peer0.and_then(|p| yaml_str(p, "public-key")))
                .ok_or_else(|| {
                    IrError::InvalidShareLink(
                        crate::i18n::tr(
                            "Clash WireGuard 缺少 public-key",
                            "Clash WireGuard is missing public-key",
                        )
                        .to_string(),
                    )
                })?;
            let preshared_key = yaml_str(item, "pre-shared-key")
                .or_else(|| yaml_str(item, "preshared-key"))
                .or_else(|| peer0.and_then(|p| yaml_str(p, "pre-shared-key")));
            let mut local_addresses = Vec::new();
            if let Some(ip4) = yaml_str(item, "ip") {
                if ip4.contains('/') {
                    local_addresses.push(ip4);
                } else {
                    local_addresses.push(format!("{ip4}/32"));
                }
            }
            if let Some(ip6) = yaml_str(item, "ipv6") {
                if ip6.contains('/') {
                    local_addresses.push(ip6);
                } else {
                    local_addresses.push(format!("{ip6}/128"));
                }
            }
            if local_addresses.is_empty() {
                local_addresses.push("10.0.0.2/32".to_string());
            }
            let mtu = yaml_u16(item, "mtu").unwrap_or(1280);
            let reserved = yaml_reserved(item.get("reserved"))
                .or_else(|| peer0.and_then(|p| yaml_reserved(p.get("reserved"))));
            ProtocolConfig::WireGuard(WireGuardConfig {
                private_key,
                peer_public_key,
                preshared_key,
                local_addresses,
                mtu,
                reserved,
            })
        }
        "socks5" => {
            let username = yaml_str(item, "username");
            let password = yaml_str(item, "password");
            let tls = if yaml_bool(item, "tls").unwrap_or(false) {
                Some(yaml_clash_tls(item, true))
            } else {
                None
            };
            ProtocolConfig::Socks5(Socks5Config {
                username,
                password,
                tls,
            })
        }
        "http" => {
            let username = yaml_str(item, "username");
            let password = yaml_str(item, "password");
            let tls = yaml_clash_tls(item, false);
            ProtocolConfig::HttpProxy(HttpProxyConfig {
                username,
                password,
                tls,
            })
        }
        "ssh" => {
            let user = yaml_str(item, "username")
                .or_else(|| yaml_str(item, "user"))
                .unwrap_or_else(|| "root".to_string());
            let password = yaml_str(item, "password");
            let private_key =
                yaml_str(item, "private-key").or_else(|| yaml_str(item, "private_key"));
            let private_key_passphrase = yaml_str(item, "private-key-passphrase")
                .or_else(|| yaml_str(item, "private_key_passphrase"));
            let host_key = yaml_str(item, "host-key")
                .or_else(|| yaml_str(item, "host_key"))
                .or_else(|| yaml_seq_strings(item.get("host-key")).into_iter().next());
            ProtocolConfig::Ssh(SshConfig {
                user,
                password,
                private_key,
                private_key_passphrase,
                host_key,
            })
        }
        "ssr" => {
            let method = yaml_str(item, "cipher")
                .or_else(|| yaml_str(item, "method"))
                .unwrap_or_else(|| "aes-256-cfb".to_string());
            let password = yaml_str(item, "password").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr("Clash SSR 缺少 password", "Clash SSR is missing password")
                        .to_string(),
                )
            })?;
            let protocol = yaml_str(item, "protocol").unwrap_or_else(|| "origin".to_string());
            let protocol_param =
                yaml_str(item, "protocol-param").or_else(|| yaml_str(item, "protoparam"));
            let obfs = yaml_str(item, "obfs").unwrap_or_else(|| "plain".to_string());
            let obfs_param = yaml_str(item, "obfs-param").or_else(|| yaml_str(item, "obfsparam"));
            ProtocolConfig::Ssr(SsrConfig {
                method,
                password,
                protocol,
                protocol_param,
                obfs,
                obfs_param,
            })
        }
        "snell" => {
            let psk = yaml_str(item, "psk")
                .or_else(|| yaml_str(item, "password"))
                .ok_or_else(|| {
                    IrError::InvalidShareLink(
                        crate::i18n::tr("Clash Snell 缺少 psk", "Clash Snell is missing psk")
                            .to_string(),
                    )
                })?;
            let version = match item.get("version") {
                Some(_) => {
                    let v = yaml_u16(item, "version")
                        .and_then(|x| u8::try_from(x).ok())
                        .ok_or_else(|| {
                            IrError::InvalidShareLink(
                                crate::i18n::tr(
                                    "Clash Snell version 无效",
                                    "Clash Snell version is invalid",
                                )
                                .to_string(),
                            )
                        })?;
                    if !(3..=5).contains(&v) {
                        return Err(IrError::InvalidShareLink(crate::trf!(
                            "Clash Snell 仅支持 v3–v5，不支持 v{v}",
                            "Clash Snell supports v3-v5 only, not v{v}"
                        )));
                    }
                    v
                }
                None => 4,
            };
            let obfs_opts = item.get("obfs-opts");
            let obfs_mode = obfs_opts.and_then(|o| yaml_str(o, "mode"));
            let obfs_host = obfs_opts.and_then(|o| yaml_str(o, "host"));
            ProtocolConfig::Snell(SnellConfig {
                psk,
                version,
                obfs_mode,
                obfs_host,
            })
        }
        "hysteria" => {
            let auth_str = yaml_str(item, "auth-str")
                .or_else(|| yaml_str(item, "auth_str"))
                .or_else(|| yaml_str(item, "auth"))
                .unwrap_or_default();
            let protocol = yaml_str(item, "protocol").unwrap_or_else(|| "udp".to_string());
            let obfs = yaml_str(item, "obfs");
            let up_mbps = yaml_bandwidth_mbps(item, "up");
            let down_mbps = yaml_bandwidth_mbps(item, "down");
            let tls = yaml_clash_tls(item, true);
            ProtocolConfig::Hysteria(Hysteria1Config {
                auth_str,
                protocol,
                obfs,
                up_mbps,
                down_mbps,
                tls,
            })
        }
        "mieru" => {
            let username = yaml_str(item, "username").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr(
                        "Clash Mieru 缺少 username",
                        "Clash Mieru is missing username",
                    )
                    .to_string(),
                )
            })?;
            let password = yaml_str(item, "password").unwrap_or_default();
            let transport = yaml_str(item, "transport").unwrap_or_else(|| "TCP".to_string());
            let multiplexing = yaml_str(item, "multiplexing");
            let port_range = mieru_port_spec;
            ProtocolConfig::Mieru(MieruConfig {
                username,
                password,
                transport,
                multiplexing,
                port_range,
            })
        }
        other => {
            return Err(IrError::Unsupported(crate::trf!(
                "不支持的 Clash 节点类型: {other}",
                "Unsupported Clash node type: {other}"
            )));
        }
    };

    let mut node = StandaloneNode::new(name, server, port, protocol);
    if let Some(udp) = yaml_bool(item, "udp") {
        node.dial_opts.udp = udp;
    }
    if let Some(smux) = item.get("smux")
        && yaml_bool(smux, "enabled").unwrap_or(false)
    {
        node.dial_opts.mux_enabled = true;
        node.dial_opts.mux_protocol = yaml_str(smux, "protocol");
        node.dial_opts.mux_max_streams =
            yaml_u16(smux, "max-streams").or_else(|| yaml_u16(smux, "max-connections"));
    }
    if yaml_bool(item, "tfo").unwrap_or(false) || yaml_bool(item, "fast-open").unwrap_or(false) {
        node.dial_opts.tfo = true;
    }
    if yaml_bool(item, "udp-over-tcp").unwrap_or(false) {
        node.dial_opts.udp_over_tcp = true;
    }
    if let Some(ech) = item.get("ech-opts") {
        if yaml_bool(ech, "enable")
            .or_else(|| yaml_bool(ech, "enabled"))
            .unwrap_or(false)
        {
            node.dial_opts.ech_enabled = true;
        }
        if let Some(cfg) = yaml_str(ech, "config") {
            node.dial_opts.ech_config = Some(cfg);
            node.dial_opts.ech_enabled = true;
        }
    }
    if kind != "wireguard" && kind != "ssh" {
        if let Some(cert) = yaml_str(item, "certificate").or_else(|| yaml_str(item, "client-cert"))
        {
            node.dial_opts.mtls_cert_pem = Some(cert);
        }
        if let Some(key) = yaml_str(item, "private-key").or_else(|| yaml_str(item, "client-key")) {
            node.dial_opts.mtls_key_pem = Some(key);
        }
    }

    Ok(node)
}

fn yaml_clash_tls(item: &serde_yaml::Value, default_enabled: bool) -> TlsSettings {
    let reality = item.get("reality-opts").and_then(|ro| {
        let pbk = yaml_str(ro, "public-key").or_else(|| yaml_str(ro, "public_key"))?;
        let sid = yaml_str(ro, "short-id")
            .or_else(|| yaml_str(ro, "short_id"))
            .unwrap_or_default();
        let spx = yaml_str(ro, "spider-x").or_else(|| yaml_str(ro, "spider_x"));
        Some(RealityConfig {
            public_key: pbk,
            short_id: sid,
            spider_x: spx,
        })
    });

    let enabled = reality.is_some() || yaml_bool(item, "tls").unwrap_or(default_enabled);
    let server_name = yaml_str(item, "servername").or_else(|| yaml_str(item, "sni"));
    let alpn = yaml_seq_strings(item.get("alpn"));
    let insecure = yaml_bool(item, "skip-cert-verify")
        .or_else(|| yaml_bool(item, "allow-insecure"))
        .unwrap_or(false);
    // In Clash/Mihomo YAML, `client-fingerprint` is uTLS fingerprint while `fingerprint` is cert SHA-256 pin.
    let fingerprint = yaml_str(item, "client-fingerprint");
    let cert_sha256_pin = yaml_str(item, "fingerprint");

    TlsSettings {
        enabled,
        server_name,
        alpn,
        insecure,
        fingerprint,
        cert_sha256_pin,
        reality,
    }
}

fn yaml_clash_transport(item: &serde_yaml::Value) -> TransportSettings {
    let net = yaml_str(item, "network")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".to_string());

    match net.as_str() {
        "ws" => {
            let ws_opts = item.get("ws-opts");
            let path = ws_opts
                .and_then(|o| yaml_str(o, "path"))
                .or_else(|| yaml_str(item, "ws-path"))
                .unwrap_or_else(|| "/".to_string());
            let host = ws_opts
                .and_then(|o| o.get("headers"))
                .and_then(|h| yaml_str(h, "Host").or_else(|| yaml_str(h, "host")))
                .or_else(|| {
                    item.get("ws-headers")
                        .and_then(|h| yaml_str(h, "Host").or_else(|| yaml_str(h, "host")))
                });
            if ws_opts
                .and_then(|o| yaml_bool(o, "v2ray-http-upgrade"))
                .unwrap_or(false)
            {
                TransportSettings::HttpUpgrade { path, host }
            } else {
                TransportSettings::Ws { path, host }
            }
        }
        "grpc" => {
            let service_name = item
                .get("grpc-opts")
                .and_then(|o| {
                    yaml_str(o, "grpc-service-name").or_else(|| yaml_str(o, "service-name"))
                })
                .unwrap_or_default();
            TransportSettings::Grpc { service_name }
        }
        "httpupgrade" => {
            let opts = item.get("httpupgrade-opts").or_else(|| item.get("ws-opts"));
            let path = opts
                .and_then(|o| yaml_str(o, "path"))
                .unwrap_or_else(|| "/".to_string());
            let host = opts.and_then(|o| {
                yaml_str(o, "host").or_else(|| {
                    o.get("headers")
                        .and_then(|h| yaml_str(h, "Host").or_else(|| yaml_str(h, "host")))
                })
            });
            TransportSettings::HttpUpgrade { path, host }
        }
        "xhttp" | "splithttp" => {
            let opts = item.get("xhttp-opts");
            let path = opts
                .and_then(|o| yaml_str(o, "path"))
                .unwrap_or_else(|| "/".to_string());
            let host = opts.and_then(|o| yaml_str(o, "host"));
            let mode = opts.and_then(|o| yaml_str(o, "mode"));
            TransportSettings::Xhttp { path, host, mode }
        }
        _ => TransportSettings::Tcp,
    }
}

fn yaml_plugin_opts(val: Option<&serde_yaml::Value>) -> Option<String> {
    let v = val?;
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(map) = v.as_mapping() {
        let mut pairs = Vec::new();
        for (k, mv) in map {
            if let Some(ks) = k.as_str() {
                let vs = match mv {
                    serde_yaml::Value::String(s) => s.clone(),
                    serde_yaml::Value::Bool(b) => b.to_string(),
                    serde_yaml::Value::Number(n) => n.to_string(),
                    _ => continue,
                };
                pairs.push(format!("{ks}={vs}"));
            }
        }
        if !pairs.is_empty() {
            return Some(pairs.join(";"));
        }
    }
    None
}

fn yaml_bandwidth_mbps(item: &serde_yaml::Value, key: &str) -> Option<u32> {
    if let Some(n) = yaml_u32(item, key) {
        return Some(n);
    }
    let s = yaml_str(item, key)?;
    let trimmed = s.trim();
    let num_end = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let value: f64 = trimmed[..num_end].parse().ok()?;
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    let unit = trimmed[num_end..].trim().to_ascii_lowercase();
    let mbps = if unit.starts_with("gb") || unit == "g" {
        value * 1000.0
    } else if unit.starts_with("kb") || unit == "k" {
        (value / 1000.0).max(1.0)
    } else if unit == "bps" || unit == "b" {
        (value / 1_000_000.0).max(1.0)
    } else {
        value
    };
    if mbps.is_finite() && mbps >= 0.0 && mbps <= u32::MAX as f64 {
        Some(mbps.round() as u32)
    } else {
        None
    }
}

fn yaml_reserved(val: Option<&serde_yaml::Value>) -> Option<[u8; 3]> {
    let v = val?;
    if let Some(seq) = v.as_sequence()
        && seq.len() == 3
    {
        let a = seq[0].as_u64().and_then(|n| u8::try_from(n).ok())?;
        let b = seq[1].as_u64().and_then(|n| u8::try_from(n).ok())?;
        let c = seq[2].as_u64().and_then(|n| u8::try_from(n).ok())?;
        return Some([a, b, c]);
    }
    if let Some(s) = v.as_str() {
        let nums: Vec<u8> = s
            .split(',')
            .filter_map(|p| p.trim().parse::<u8>().ok())
            .collect();
        if nums.len() == 3 {
            return Some([nums[0], nums[1], nums[2]]);
        }
    }
    None
}

fn yaml_str(v: &serde_yaml::Value, key: &str) -> Option<String> {
    match v.get(key)? {
        serde_yaml::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn yaml_u16(v: &serde_yaml::Value, key: &str) -> Option<u16> {
    match v.get(key)? {
        serde_yaml::Value::Number(n) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
        serde_yaml::Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn yaml_u32(v: &serde_yaml::Value, key: &str) -> Option<u32> {
    match v.get(key)? {
        serde_yaml::Value::Number(n) => n.as_u64().and_then(|x| u32::try_from(x).ok()),
        serde_yaml::Value::String(s) => s.trim().trim_end_matches('s').parse::<u32>().ok(),
        _ => None,
    }
}

fn yaml_bool(v: &serde_yaml::Value, key: &str) -> Option<bool> {
    match v.get(key)? {
        serde_yaml::Value::Bool(b) => Some(*b),
        serde_yaml::Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        serde_yaml::Value::Number(n) => n.as_u64().map(|x| x != 0),
        _ => None,
    }
}

fn yaml_seq_strings(val: Option<&serde_yaml::Value>) -> Vec<String> {
    match val {
        Some(serde_yaml::Value::Sequence(seq)) => seq
            .iter()
            .filter_map(|x| x.as_str().map(str::trim))
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        Some(serde_yaml::Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

// ---- sing-box JSON Outbounds Parser ----

fn parse_singbox_outbounds(doc: &serde_json::Value) -> Result<Vec<StandaloneNode>> {
    let mut nodes = Vec::new();
    let mut last_err: Option<IrError> = None;

    if let Some(outbounds) = doc.get("outbounds").and_then(|v| v.as_array()) {
        for item in outbounds {
            let Some(kind) = sb_str(item, "type") else {
                continue;
            };
            if matches!(
                kind.to_ascii_lowercase().as_str(),
                "direct" | "block" | "dns" | "selector" | "urltest"
            ) {
                continue;
            }
            match parse_singbox_item(item) {
                Ok(node) => nodes.push(node),
                Err(e) => last_err = Some(e),
            }
        }
    }

    if let Some(endpoints) = doc.get("endpoints").and_then(|v| v.as_array()) {
        for item in endpoints {
            let Some(kind) = sb_str(item, "type") else {
                continue;
            };
            if kind.eq_ignore_ascii_case("wireguard") {
                match parse_singbox_item(item) {
                    Ok(node) => nodes.push(node),
                    Err(e) => last_err = Some(e),
                }
            }
        }
    }

    if nodes.is_empty() {
        Err(last_err.unwrap_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr(
                    "sing-box JSON 中未解析到任何有效出站节点",
                    "No valid outbound was found in the sing-box JSON",
                )
                .to_string(),
            )
        }))
    } else {
        Ok(nodes)
    }
}

fn sb_str_or_joined(val: Option<&serde_json::Value>) -> Option<String> {
    match val? {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        serde_json::Value::Array(arr) => {
            let lines: Vec<&str> = arr
                .iter()
                .filter_map(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .collect();
            if lines.is_empty() {
                None
            } else {
                Some(lines.join("\n"))
            }
        }
        _ => None,
    }
}

fn parse_singbox_item(item: &serde_json::Value) -> Result<StandaloneNode> {
    let kind = sb_str(item, "type")
        .ok_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr(
                    "sing-box outbound 缺少 type",
                    "sing-box outbound is missing type",
                )
                .to_string(),
            )
        })?
        .to_ascii_lowercase();

    let peer0 = item
        .get("peers")
        .and_then(|p| p.as_array())
        .and_then(|arr| arr.first());

    let server = sb_str(item, "server")
        .or_else(|| peer0.and_then(|p| sb_str(p, "address").or_else(|| sb_str(p, "server"))))
        .ok_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr(
                    "sing-box outbound 缺少 server",
                    "sing-box outbound is missing server",
                )
                .to_string(),
            )
        })?;

    let port = sb_u16(item, "server_port")
        .or_else(|| peer0.and_then(|p| sb_u16(p, "port").or_else(|| sb_u16(p, "server_port"))))
        .filter(|&p| p > 0)
        .ok_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr(
                    "sing-box outbound 缺少有效 server_port",
                    "sing-box outbound is missing a valid server_port",
                )
                .to_string(),
            )
        })?;

    let name = sb_str(item, "tag").unwrap_or_else(|| format!("{}-{server}", kind.to_uppercase()));

    let protocol = match kind.as_str() {
        "vless" => {
            let uuid = sb_str(item, "uuid").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr("sing-box VLESS 缺少 uuid", "sing-box VLESS is missing uuid")
                        .to_string(),
                )
            })?;
            let flow = sb_str(item, "flow");
            let tls = sb_parse_tls(item.get("tls"), false);
            let transport = sb_parse_transport(item.get("transport"));
            ProtocolConfig::Vless(VlessConfig {
                uuid,
                flow,
                tls,
                transport,
            })
        }
        "vmess" => {
            let uuid = sb_str(item, "uuid").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr("sing-box VMess 缺少 uuid", "sing-box VMess is missing uuid")
                        .to_string(),
                )
            })?;
            let alter_id = sb_u16(item, "alter_id").unwrap_or(0);
            let security = sb_str(item, "security").unwrap_or_else(|| "auto".to_string());
            let tls = sb_parse_tls(item.get("tls"), false);
            let transport = sb_parse_transport(item.get("transport"));
            ProtocolConfig::Vmess(VmessConfig {
                uuid,
                alter_id,
                security,
                tls,
                transport,
            })
        }
        "trojan" => {
            let password = sb_str(item, "password").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr(
                        "sing-box Trojan 缺少 password",
                        "sing-box Trojan is missing password",
                    )
                    .to_string(),
                )
            })?;
            let tls = sb_parse_tls(item.get("tls"), true);
            let transport = sb_parse_transport(item.get("transport"));
            ProtocolConfig::Trojan(TrojanConfig {
                password,
                tls,
                transport,
            })
        }
        "shadowsocks" => {
            let method = sb_str(item, "method").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr(
                        "sing-box Shadowsocks 缺少 method",
                        "sing-box Shadowsocks is missing method",
                    )
                    .to_string(),
                )
            })?;
            let password = sb_str(item, "password").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr(
                        "sing-box Shadowsocks 缺少 password",
                        "sing-box Shadowsocks is missing password",
                    )
                    .to_string(),
                )
            })?;
            ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method,
                password,
                plugin: sb_str(item, "plugin"),
                plugin_opts: sb_str(item, "plugin_opts"),
            })
        }
        "hysteria2" => {
            let password = sb_str(item, "password").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr(
                        "sing-box Hysteria2 缺少 password",
                        "sing-box Hysteria2 is missing password",
                    )
                    .to_string(),
                )
            })?;
            let obfs = item.get("obfs").and_then(|o| {
                let obfs_type = sb_str(o, "type")?;
                Some(Hysteria2Obfs {
                    obfs_type,
                    password: sb_str(o, "password").unwrap_or_default(),
                })
            });
            let hop_interval = sb_u32(item, "hop_interval")
                .filter(|&v| v > 0)
                .unwrap_or(30);
            let port_hopping = item
                .get("server_ports")
                .and_then(|v| {
                    v.as_array()
                        .and_then(|arr| arr.first())
                        .and_then(|s| s.as_str())
                        .or_else(|| v.as_str())
                })
                .and_then(|s| parse_port_hopping_str(s, hop_interval));
            let tls = sb_parse_tls(item.get("tls"), true);
            ProtocolConfig::Hysteria2(Hysteria2Config {
                password,
                obfs,
                up_mbps: sb_u32(item, "up_mbps"),
                down_mbps: sb_u32(item, "down_mbps"),
                port_hopping,
                tls,
            })
        }
        "tuic" => {
            let uuid = sb_str(item, "uuid").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr("sing-box TUIC 缺少 uuid", "sing-box TUIC is missing uuid")
                        .to_string(),
                )
            })?;
            let password = sb_str(item, "password").unwrap_or_default();
            let congestion_control =
                sb_str(item, "congestion_control").unwrap_or_else(|| "bbr".to_string());
            let udp_relay_mode =
                sb_str(item, "udp_relay_mode").unwrap_or_else(|| "native".to_string());
            let zero_rtt = item
                .get("zero_rtt_handshake")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let disable_sni = item
                .get("tls")
                .and_then(|t| t.get("disable_sni"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let tls = sb_parse_tls(item.get("tls"), true);
            ProtocolConfig::TuicV5(TuicV5Config {
                uuid,
                password,
                congestion_control,
                udp_relay_mode,
                zero_rtt,
                disable_sni,
                tls,
            })
        }
        "anytls" => {
            let password = sb_str(item, "password").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr(
                        "sing-box AnyTLS 缺少 password",
                        "sing-box AnyTLS is missing password",
                    )
                    .to_string(),
                )
            })?;
            let tls = sb_parse_tls(item.get("tls"), true);
            ProtocolConfig::AnyTls(AnyTlsConfig {
                password,
                tls,
                idle_session_check_interval_secs: sb_u32(item, "idle_session_check_interval"),
                idle_session_timeout_secs: sb_u32(item, "idle_session_timeout"),
                min_idle_session: sb_u32(item, "min_idle_session"),
            })
        }
        "wireguard" => {
            let private_key = sb_str(item, "private_key").ok_or_else(|| {
                IrError::InvalidShareLink(
                    crate::i18n::tr(
                        "sing-box WireGuard 缺少 private_key",
                        "sing-box WireGuard is missing private_key",
                    )
                    .to_string(),
                )
            })?;
            let peer_public_key = sb_str(item, "peer_public_key")
                .or_else(|| peer0.and_then(|p| sb_str(p, "public_key")))
                .ok_or_else(|| {
                    IrError::InvalidShareLink(
                        crate::i18n::tr(
                            "sing-box WireGuard 缺少 peer_public_key",
                            "sing-box WireGuard is missing peer_public_key",
                        )
                        .to_string(),
                    )
                })?;
            let preshared_key = sb_str(item, "pre_shared_key")
                .or_else(|| peer0.and_then(|p| sb_str(p, "pre_shared_key")));
            let local_addresses = match item.get("local_address").or_else(|| item.get("address")) {
                Some(serde_json::Value::Array(arr)) => arr
                    .iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect(),
                Some(serde_json::Value::String(s)) => vec![s.clone()],
                _ => vec!["10.0.0.2/32".to_string()],
            };
            let mtu = sb_u16(item, "mtu").unwrap_or(1280);
            let reserved = sb_reserved(
                item.get("reserved")
                    .or_else(|| peer0.and_then(|p| p.get("reserved"))),
            );
            ProtocolConfig::WireGuard(WireGuardConfig {
                private_key,
                peer_public_key,
                preshared_key,
                local_addresses,
                mtu,
                reserved,
            })
        }
        "socks" => {
            let username = sb_str(item, "username");
            let password = sb_str(item, "password");
            let tls = item.get("tls").and_then(|t| {
                let parsed = sb_parse_tls(Some(t), false);
                if parsed.enabled { Some(parsed) } else { None }
            });
            ProtocolConfig::Socks5(Socks5Config {
                username,
                password,
                tls,
            })
        }
        "http" => {
            let username = sb_str(item, "username");
            let password = sb_str(item, "password");
            let tls = sb_parse_tls(item.get("tls"), false);
            ProtocolConfig::HttpProxy(HttpProxyConfig {
                username,
                password,
                tls,
            })
        }
        "ssh" => {
            let user = sb_str(item, "user").unwrap_or_else(|| "root".to_string());
            let password = sb_str(item, "password");
            let private_key = sb_str_or_joined(item.get("private_key"));
            let private_key_passphrase = sb_str(item, "private_key_passphrase");
            let host_key = match item.get("host_key") {
                Some(serde_json::Value::Array(arr)) => {
                    arr.first().and_then(|v| v.as_str()).map(ToOwned::to_owned)
                }
                Some(serde_json::Value::String(s)) if !s.is_empty() => Some(s.clone()),
                _ => None,
            };
            ProtocolConfig::Ssh(SshConfig {
                user,
                password,
                private_key,
                private_key_passphrase,
                host_key,
            })
        }
        "hysteria" => {
            let auth_str = sb_str(item, "auth_str")
                .or_else(|| sb_str(item, "auth"))
                .unwrap_or_default();
            let tls = sb_parse_tls(item.get("tls"), true);
            ProtocolConfig::Hysteria(Hysteria1Config {
                auth_str,
                protocol: "udp".to_string(),
                obfs: sb_str(item, "obfs"),
                up_mbps: sb_u32(item, "up_mbps"),
                down_mbps: sb_u32(item, "down_mbps"),
                tls,
            })
        }
        other => {
            return Err(IrError::Unsupported(crate::trf!(
                "不支持的 sing-box 出站类型: {other}",
                "Unsupported sing-box outbound type: {other}"
            )));
        }
    };

    let mut node = StandaloneNode::new(name, server, port, protocol);
    if let Some(net) = item.get("network") {
        let tcp_only = net
            .as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("tcp"))
            || net.as_array().is_some_and(|arr| {
                !arr.is_empty()
                    && arr.iter().all(|v| {
                        v.as_str()
                            .is_some_and(|s| s.trim().eq_ignore_ascii_case("tcp"))
                    })
            });
        if tcp_only {
            node.dial_opts.udp = false;
        }
    }
    if let Some(mux) = item.get("multiplex")
        && mux
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        node.dial_opts.mux_enabled = true;
        node.dial_opts.mux_protocol = sb_str(mux, "protocol");
        node.dial_opts.mux_max_streams =
            sb_u16(mux, "max_streams").or_else(|| sb_u16(mux, "max_connections"));
    }
    if item
        .get("tcp_fast_open")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        node.dial_opts.tfo = true;
    }
    if let Some(uot) = item.get("udp_over_tcp") {
        let enabled = uot.as_bool().unwrap_or_else(|| {
            uot.get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        });
        if enabled {
            node.dial_opts.udp_over_tcp = true;
        }
    }
    if let Some(tls_obj) = item.get("tls") {
        if let Some(ech) = tls_obj.get("ech") {
            if ech
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                node.dial_opts.ech_enabled = true;
            }
            if let Some(cfg) = sb_str_or_joined(ech.get("config")) {
                node.dial_opts.ech_config = Some(cfg);
                node.dial_opts.ech_enabled = true;
            }
        }
        if let Some(cert) = sb_str_or_joined(
            tls_obj
                .get("client_certificate")
                .or_else(|| tls_obj.get("certificate")),
        ) {
            node.dial_opts.mtls_cert_pem = Some(cert);
        }
        if let Some(key) =
            sb_str_or_joined(tls_obj.get("client_key").or_else(|| tls_obj.get("key")))
        {
            node.dial_opts.mtls_key_pem = Some(key);
        }
    }

    Ok(node)
}

fn sb_parse_tls(val: Option<&serde_json::Value>, default_enabled: bool) -> TlsSettings {
    let Some(t) = val else {
        return TlsSettings {
            enabled: default_enabled,
            ..Default::default()
        };
    };
    let reality = t.get("reality").and_then(|r| {
        if !r.get("enabled").and_then(|e| e.as_bool()).unwrap_or(false) {
            return None;
        }
        Some(RealityConfig {
            public_key: sb_str(r, "public_key").unwrap_or_default(),
            short_id: sb_str(r, "short_id").unwrap_or_default(),
            spider_x: None,
        })
    });
    let enabled = t
        .get("enabled")
        .and_then(|e| e.as_bool())
        .unwrap_or(reality.is_some() || default_enabled);
    let alpn = match t.get("alpn") {
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str().map(ToOwned::to_owned))
            .collect(),
        Some(serde_json::Value::String(s)) if !s.is_empty() => vec![s.clone()],
        _ => Vec::new(),
    };
    let fingerprint = t.get("utls").and_then(|u| sb_str(u, "fingerprint"));
    let cert_sha256_pin = sb_str(t, "certificate_public_key_sha256").or_else(|| {
        t.get("certificate_public_key_sha256")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned)
    });
    TlsSettings {
        enabled,
        server_name: sb_str(t, "server_name"),
        alpn,
        insecure: t.get("insecure").and_then(|i| i.as_bool()).unwrap_or(false),
        fingerprint,
        cert_sha256_pin,
        reality,
    }
}

fn sb_parse_transport(val: Option<&serde_json::Value>) -> TransportSettings {
    let Some(tr) = val else {
        return TransportSettings::Tcp;
    };
    let kind = sb_str(tr, "type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match kind.as_str() {
        "ws" => {
            let path = sb_str(tr, "path").unwrap_or_else(|| "/".to_string());
            let host = tr
                .get("headers")
                .and_then(|h| sb_str(h, "Host").or_else(|| sb_str(h, "host")));
            TransportSettings::Ws { path, host }
        }
        "grpc" => TransportSettings::Grpc {
            service_name: sb_str(tr, "service_name").unwrap_or_default(),
        },
        "httpupgrade" => TransportSettings::HttpUpgrade {
            path: sb_str(tr, "path").unwrap_or_else(|| "/".to_string()),
            host: sb_str(tr, "host"),
        },
        "http" => {
            let path = sb_str(tr, "path").unwrap_or_else(|| "/".to_string());
            let host = match tr.get("host") {
                Some(serde_json::Value::Array(arr)) => {
                    arr.first().and_then(|v| v.as_str()).map(ToOwned::to_owned)
                }
                Some(serde_json::Value::String(s)) if !s.is_empty() => Some(s.clone()),
                _ => None,
            };
            TransportSettings::Xhttp {
                path,
                host,
                mode: None,
            }
        }
        _ => TransportSettings::Tcp,
    }
}

fn sb_reserved(val: Option<&serde_json::Value>) -> Option<[u8; 3]> {
    let arr = val?.as_array()?;
    if arr.len() == 3 {
        let a = arr[0].as_u64().and_then(|n| u8::try_from(n).ok())?;
        let b = arr[1].as_u64().and_then(|n| u8::try_from(n).ok())?;
        let c = arr[2].as_u64().and_then(|n| u8::try_from(n).ok())?;
        Some([a, b, c])
    } else {
        None
    }
}

fn sb_str(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn sb_u16(v: &serde_json::Value, key: &str) -> Option<u16> {
    match v.get(key)? {
        serde_json::Value::Number(n) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
        serde_json::Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn sb_u32(v: &serde_json::Value, key: &str) -> Option<u32> {
    match v.get(key)? {
        serde_json::Value::Number(n) => n.as_u64().and_then(|x| u32::try_from(x).ok()),
        serde_json::Value::String(s) => s.trim().trim_end_matches('s').parse::<u32>().ok(),
        _ => None,
    }
}

fn parse_port_hopping_str(raw: &str, hop_interval_secs: u32) -> Option<PortHopping> {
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

// ---- Lossless Clash / Mihomo Full Topology Parser ----

fn parse_clash_yaml_full(text: &str) -> Result<ParsedSubscriptionBundle> {
    let doc = parse_safe_yaml(text)?;

    let mut nodes = Vec::new();
    let mut node_dialer_names: Vec<(NodeId, String)> = Vec::new();
    let mut last_err: Option<IrError> = None;
    if let Some(proxies) = doc.get("proxies").and_then(|v| v.as_sequence()) {
        for item in proxies {
            match parse_clash_proxy_item(item) {
                Ok(node) => {
                    if let Some(dialer) = yaml_str(item, "dialer-proxy") {
                        node_dialer_names.push((node.id, dialer));
                    }
                    nodes.push(node);
                }
                Err(e) => last_err = Some(e),
            }
        }
    }

    // `proxy-providers` are fetched by the caller and merged by `finalize_subscription`.
    let mut proxy_providers: Vec<(String, String)> = Vec::new();
    if let Some(pp_map) = doc.get("proxy-providers").and_then(|v| v.as_mapping()) {
        for (k, v) in pp_map {
            let Some(name) = k.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let ptype = yaml_str(v, "type")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "http".to_string());
            let Some(url) = yaml_str(v, "url").filter(|_| ptype == "http") else {
                continue;
            };
            let valid = Url::parse(&url)
                .ok()
                .is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some());
            if valid && proxy_providers.len() < MAX_PROXY_PROVIDERS {
                proxy_providers.push((name.to_string(), url));
            }
        }
    }

    if nodes.is_empty() && proxy_providers.is_empty() {
        return Err(last_err.unwrap_or_else(|| {
            IrError::InvalidShareLink(
                crate::i18n::tr(
                    "Clash YAML proxies 中没有可识别的节点",
                    "The Clash YAML proxies list contains no recognizable node",
                )
                .to_string(),
            )
        }));
    }

    let mut node_by_name: HashMap<String, NodeId> = HashMap::with_capacity(nodes.len());
    for node in &nodes {
        node_by_name.entry(node.name.clone()).or_insert(node.id);
    }

    // Two-pass parsing of `proxy-groups` so nested group references resolve regardless of order!
    let mut proxy_groups: Vec<ProxyGroup> = Vec::new();
    let mut raw_group_member_names: Vec<Vec<String>> = Vec::new();
    let mut group_id_by_name: HashMap<String, GroupId> = HashMap::new();
    let mut relay_specs: Vec<(String, Vec<String>)> = Vec::new();
    let mut group_provider_uses: Vec<(GroupId, Vec<String>)> = Vec::new();

    if let Some(groups_seq) = doc.get("proxy-groups").and_then(|v| v.as_sequence()) {
        for g_item in groups_seq {
            let Some(g_name) = yaml_str(g_item, "name") else {
                continue;
            };
            let g_type = yaml_str(g_item, "type")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "select".to_string());
            if g_type == "relay" {
                relay_specs.push((g_name, yaml_seq_strings(g_item.get("proxies"))));
                continue;
            }
            let kind = match g_type.as_str() {
                "url-test" | "urltest" => ProxyGroupKind::UrlTest,
                "fallback" => ProxyGroupKind::Fallback,
                "load-balance" | "loadbalance" => ProxyGroupKind::LoadBalance,
                "smart" => ProxyGroupKind::Smart,
                _ => ProxyGroupKind::Select,
            };

            let mut group = ProxyGroup::new(g_name.clone(), kind, Vec::new());
            if let Some(u) = yaml_str(g_item, "url") {
                group.test_url = u;
            }
            if let Some(iv) = yaml_u32(g_item, "interval") {
                group.interval_secs = iv.max(10);
            }
            if let Some(tol) = yaml_u16(g_item, "tolerance") {
                group.tolerance_ms = tol;
            }
            group.include_all_nodes = yaml_bool(g_item, "include-all")
                .or_else(|| yaml_bool(g_item, "include-all-proxies"))
                .unwrap_or(false);
            group.filter_regex = yaml_str(g_item, "filter");
            group.exclude_regex = yaml_str(g_item, "exclude-filter");
            group.load_balance_strategy = yaml_str(g_item, "strategy");
            group.smart_lightgbm =
                yaml_bool(g_item, "uselightgbm").unwrap_or(kind == ProxyGroupKind::Smart);
            group.smart_collect_data = yaml_bool(g_item, "collectdata").unwrap_or(false);
            group.smart_policy_priority = yaml_str(g_item, "policy-priority");

            let member_names = yaml_seq_strings(g_item.get("proxies"));
            let uses = yaml_seq_strings(g_item.get("use"));
            if !uses.is_empty() {
                group_provider_uses.push((group.id, uses));
            }
            group_id_by_name.insert(g_name, group.id);
            proxy_groups.push(group);
            raw_group_member_names.push(member_names);
        }
    }

    // `relay` groups whose members resolve to nodes or policy groups become multi-hop chains
    // (Clash order: first member is the entry hop).
    let mut chains: Vec<ProxyChain> = Vec::new();
    let mut chain_id_by_name: HashMap<String, ChainId> = HashMap::new();
    let parsed_node_ref_map: HashMap<NodeId, &StandaloneNode> =
        nodes.iter().map(|n| (n.id, n)).collect();
    for (name, members) in relay_specs {
        let targets: Option<Vec<OutboundTarget>> = members
            .iter()
            .map(|m| {
                let trimmed = m.trim();
                node_by_name
                    .get(trimmed)
                    .copied()
                    .map(OutboundTarget::Node)
                    .or_else(|| {
                        group_id_by_name
                            .get(trimmed)
                            .copied()
                            .map(OutboundTarget::Group)
                    })
            })
            .collect();
        match targets {
            Some(targets) if targets.len() >= 2 => {
                let chain = ProxyChain::new_with_targets(name.clone(), targets);
                if chain.validate_ref(&parsed_node_ref_map).is_ok() {
                    chain_id_by_name.insert(name, chain.id);
                    chains.push(chain);
                } else {
                    let group = ProxyGroup::new(name.clone(), ProxyGroupKind::Select, Vec::new());
                    group_id_by_name.insert(name, group.id);
                    proxy_groups.push(group);
                    raw_group_member_names.push(members);
                }
            }
            _ => {
                let group = ProxyGroup::new(name.clone(), ProxyGroupKind::Select, Vec::new());
                group_id_by_name.insert(name, group.id);
                proxy_groups.push(group);
                raw_group_member_names.push(members);
            }
        }
    }

    for (idx, names) in raw_group_member_names.into_iter().enumerate() {
        let g = &mut proxy_groups[idx];
        let mut seen_sub_groups = HashSet::with_capacity(names.len());
        let mut seen_members = HashSet::with_capacity(names.len());
        let mut seen_ordered = HashSet::with_capacity(names.len());
        for nm in names {
            let trimmed = nm.trim();
            if trimmed.eq_ignore_ascii_case("DIRECT") || trimmed.eq_ignore_ascii_case("PASS") {
                // Clash `PASS` means passthrough to next rule, not REJECT/Block.
                g.include_direct = true;
                if seen_ordered.insert(OutboundTarget::Direct) {
                    g.ordered_entries.push(OutboundTarget::Direct);
                }
            } else if trimmed.eq_ignore_ascii_case("REJECT")
                || trimmed.eq_ignore_ascii_case("REJECT-DROP")
            {
                g.include_reject = true;
                if seen_ordered.insert(OutboundTarget::Block) {
                    g.ordered_entries.push(OutboundTarget::Block);
                }
            } else if let Some(&child_gid) = group_id_by_name.get(trimmed) {
                if child_gid != g.id && seen_sub_groups.insert(child_gid) {
                    g.sub_groups.push(child_gid);
                    seen_ordered.insert(OutboundTarget::Group(child_gid));
                    g.ordered_entries.push(OutboundTarget::Group(child_gid));
                }
            } else if let Some(&cid) = chain_id_by_name.get(trimmed) {
                if !g.chains.contains(&cid) {
                    g.chains.push(cid);
                }
                if seen_ordered.insert(OutboundTarget::Chain(cid)) {
                    g.ordered_entries.push(OutboundTarget::Chain(cid));
                }
            } else if let Some(&nid) = node_by_name.get(trimmed)
                && seen_members.insert(nid)
            {
                g.members.push(nid);
                seen_ordered.insert(OutboundTarget::Node(nid));
                g.ordered_entries.push(OutboundTarget::Node(nid));
            }
        }
    }

    // Break ONLY cyclic edges in external YAML `proxy-groups` while preserving valid sub-group trees.
    if ProxyGroup::validate_dag(&proxy_groups).is_err() {
        break_proxy_group_cycles(&mut proxy_groups);
    }

    // Parse `rule-providers` (`http`, `inline`, and `file`)
    let mut rule_providers: Vec<RuleProvider> = Vec::new();
    if let Some(rp_map) = doc.get("rule-providers").and_then(|v| v.as_mapping()) {
        for (k, v) in rp_map {
            let Some(name) = k.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let ptype = yaml_str(v, "type")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "http".to_string());
            let behavior = yaml_str(v, "behavior").unwrap_or_else(|| "domain".to_string());
            let raw_format = yaml_str(v, "format").unwrap_or_default();

            match ptype.as_str() {
                "inline" => {
                    let payload = yaml_seq_strings(v.get("payload"));
                    if !payload.is_empty() {
                        rule_providers.push(RuleProvider::new_inline(name, behavior, payload));
                    }
                }
                "file" => {
                    if let Some(file_path) = yaml_str(v, "path") {
                        rule_providers.push(RuleProvider::new_file(
                            name, file_path, behavior, raw_format,
                        ));
                    }
                }
                _ => {
                    let Some(url) = yaml_str(v, "url") else {
                        continue;
                    };
                    let url_valid = Url::parse(&url)
                        .ok()
                        .map(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
                        .unwrap_or(false);
                    if !url_valid {
                        continue;
                    }
                    // Pass `raw_format` (empty when omitted) directly so `RuleProvider::new` ->
                    // `normalize_ruleset_format` strips `?query` / `#fragment` before inspecting extensions.
                    rule_providers.push(RuleProvider::new(name, url, behavior, raw_format));
                }
            }
        }
    }

    let resolve_target_name = |raw_target: &str| -> OutboundTarget {
        let t = raw_target.trim();
        if t.eq_ignore_ascii_case("DIRECT") {
            OutboundTarget::Direct
        } else if t.eq_ignore_ascii_case("REJECT") || t.eq_ignore_ascii_case("REJECT-DROP") {
            OutboundTarget::Block
        } else if let Some(&gid) = group_id_by_name.get(t) {
            OutboundTarget::Group(gid)
        } else if let Some(&cid) = chain_id_by_name.get(t) {
            OutboundTarget::Chain(cid)
        } else if let Some(&nid) = node_by_name.get(t) {
            OutboundTarget::Node(nid)
        } else {
            OutboundTarget::DefaultOutbound
        }
    };

    // Mihomo `dialer-proxy`: the node dials through another node, group or relay chain.
    for (nid, dialer_name) in node_dialer_names {
        let d = dialer_name.trim();
        let target = if let Some(&gid) = group_id_by_name.get(d) {
            Some(OutboundTarget::Group(gid))
        } else if let Some(&cid) = chain_id_by_name.get(d) {
            Some(OutboundTarget::Chain(cid))
        } else {
            node_by_name
                .get(d)
                .copied()
                .filter(|dn| *dn != nid)
                .map(OutboundTarget::Node)
        };
        if let Some(node) = nodes.iter_mut().find(|n| n.id == nid) {
            node.dial_opts.dialer = target;
        }
    }
    break_node_dialer_cycles(&mut nodes);

    // Parse `rules` and `MATCH` default target
    let mut traffic_rules: Vec<TrafficRule> = Vec::new();
    let mut default_target: Option<OutboundTarget> = None;

    if let Some(rules_seq) = doc.get("rules").and_then(|v| v.as_sequence()) {
        for (idx, r_val) in rules_seq.iter().enumerate() {
            let Some(line) = r_val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            if let Some(parsed_rule) = parse_clash_rule_line(line, &resolve_target_name) {
                match parsed_rule {
                    ParsedClashRule::Match(target) => {
                        default_target = Some(target);
                    }
                    ParsedClashRule::Traffic(mut tr) => {
                        tr.priority = (idx as i32 + 1) * 10;
                        traffic_rules.push(tr);
                    }
                }
            }
        }
    }

    if default_target.is_none() {
        default_target = proxy_groups
            .first()
            .map(|g| OutboundTarget::Group(g.id))
            .or_else(|| select_first_usable_node(&nodes));
    }

    Ok(ParsedSubscriptionBundle {
        nodes,
        proxy_groups,
        traffic_rules,
        rule_providers,
        default_target,
        chains,
        proxy_providers,
        group_provider_uses,
    })
}

/// Removes node → node `dialer-proxy` edges that would close a dialing loop.
fn break_node_dialer_cycles(nodes: &mut [StandaloneNode]) {
    let dialer_of: HashMap<NodeId, NodeId> = nodes
        .iter()
        .filter_map(|n| match n.dial_opts.dialer {
            Some(OutboundTarget::Node(d)) => Some((n.id, d)),
            _ => None,
        })
        .collect();
    let looping: HashSet<NodeId> = dialer_of
        .keys()
        .copied()
        .filter(|start| {
            let mut cur = *start;
            for _ in 0..=dialer_of.len() {
                match dialer_of.get(&cur) {
                    Some(next) if next == start => return true,
                    Some(next) => cur = *next,
                    None => return false,
                }
            }
            false
        })
        .collect();
    for node in nodes.iter_mut().filter(|n| looping.contains(&n.id)) {
        node.dial_opts.dialer = None;
    }
}

fn break_proxy_group_cycles(groups: &mut [ProxyGroup]) {
    let idx_by_id: HashMap<GroupId, usize> =
        groups.iter().enumerate().map(|(i, g)| (g.id, i)).collect();
    let mut state = vec![0u8; groups.len()]; // 0 = unvisited, 1 = on stack, 2 = done
    let mut edges_to_remove: Vec<(usize, GroupId)> = Vec::new();

    for start in 0..groups.len() {
        if state[start] != 0 {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        state[start] = 1;
        while let Some((node_idx, next_child)) = stack.last_mut() {
            let cur = *node_idx;
            if *next_child < groups[cur].sub_groups.len() {
                let child_id = groups[cur].sub_groups[*next_child];
                *next_child += 1;
                if let Some(&child_idx) = idx_by_id.get(&child_id) {
                    if state[child_idx] == 1 {
                        edges_to_remove.push((cur, child_id));
                    } else if state[child_idx] == 0 {
                        state[child_idx] = 1;
                        stack.push((child_idx, 0));
                    }
                }
            } else {
                state[cur] = 2;
                stack.pop();
            }
        }
    }

    for (owner_idx, bad_child) in edges_to_remove {
        groups[owner_idx].sub_groups.retain(|&id| id != bad_child);
        groups[owner_idx]
            .ordered_entries
            .retain(|entry| *entry != OutboundTarget::Group(bad_child));
    }
}

enum ParsedClashRule {
    Match(OutboundTarget),
    Traffic(TrafficRule),
}

fn strip_trailing_rule_flags(raw: &str) -> (&str, bool, bool) {
    let mut cur = raw.trim();
    let mut no_resolve = false;
    let mut source_match = false;
    while let Some((head, tail)) = cur.rsplit_once(',') {
        let t = tail.trim();
        if t.eq_ignore_ascii_case("no-resolve") {
            no_resolve = true;
            cur = head.trim();
        } else if t.eq_ignore_ascii_case("src") {
            source_match = true;
            cur = head.trim();
        } else {
            break;
        }
    }
    (cur, no_resolve, source_match)
}

fn is_valid_compound_rule_expr(expr: &str) -> bool {
    let trimmed = expr.trim();
    if !trimmed.starts_with('(') || !trimmed.ends_with(')') {
        return false;
    }
    let mut depth = 0i32;
    let mut has_inner_token = false;
    for ch in trimmed.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            c if !c.is_whitespace() && c != ',' => {
                has_inner_token = true;
            }
            _ => {}
        }
    }
    depth == 0 && has_inner_token
}

fn parse_clash_rule_line<F>(line: &str, resolve_target: &F) -> Option<ParsedClashRule>
where
    F: Fn(&str) -> OutboundTarget,
{
    let (rule_type_raw, rest) = line.split_once(',')?;
    let rule_type = rule_type_raw.trim().to_ascii_uppercase();
    let rest = rest.trim();

    if rule_type == "MATCH" || rule_type == "FINAL" {
        let tgt_name = rest.split(',').next()?.trim();
        if tgt_name.eq_ignore_ascii_case("PASS") {
            return None;
        }
        return Some(ParsedClashRule::Match(resolve_target(tgt_name)));
    }

    // Compound rules (`AND,((NETWORK,udp),(DST-PORT,443)),REJECT[,no-resolve]`) and `DOMAIN-REGEX`
    // (`DOMAIN-REGEX,^foo{1,3}\.bar$,PROXY[,no-resolve]`) may contain commas inside the payload!
    if matches!(rule_type.as_str(), "AND" | "OR" | "NOT" | "DOMAIN-REGEX") {
        let (body, no_resolve, source_match) = strip_trailing_rule_flags(rest);
        let (expr, tgt_name) = body.rsplit_once(',')?;
        let expr = expr.trim();
        let tgt_name = tgt_name.trim();
        if expr.is_empty() || tgt_name.is_empty() || tgt_name.eq_ignore_ascii_case("PASS") {
            return None;
        }
        let kind = match rule_type.as_str() {
            "AND" => {
                if !is_valid_compound_rule_expr(expr) {
                    return None;
                }
                TrafficRuleKind::LogicalAnd
            }
            "OR" => {
                if !is_valid_compound_rule_expr(expr) {
                    return None;
                }
                TrafficRuleKind::LogicalOr
            }
            "NOT" => {
                if !is_valid_compound_rule_expr(expr) {
                    return None;
                }
                TrafficRuleKind::LogicalNot
            }
            _ => TrafficRuleKind::DomainRegex,
        };
        let mut tr = TrafficRule::new(kind, expr, resolve_target(tgt_name));
        tr.no_resolve = no_resolve;
        tr.source_match = source_match;
        return Some(ParsedClashRule::Traffic(tr));
    }

    let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        return None;
    }
    let payload = parts[0];
    let target_name = parts[1];
    if payload.is_empty() || target_name.is_empty() || target_name.eq_ignore_ascii_case("PASS") {
        return None;
    }
    let mut no_resolve = false;
    let mut source_match = false;
    if let Some(tail) = parts.get(2..) {
        for flag in tail {
            if flag.eq_ignore_ascii_case("no-resolve") {
                no_resolve = true;
            } else if flag.eq_ignore_ascii_case("src") {
                source_match = true;
            }
        }
    }

    let kind = match rule_type.as_str() {
        "DOMAIN" => TrafficRuleKind::Domain,
        "DOMAIN-SUFFIX" => TrafficRuleKind::DomainSuffix,
        "DOMAIN-KEYWORD" => TrafficRuleKind::DomainKeyword,
        "DOMAIN-WILDCARD" => TrafficRuleKind::DomainWildcard,
        "IP-CIDR" | "IP-CIDR6" => TrafficRuleKind::IpCidr,
        "SRC-IP-CIDR" => TrafficRuleKind::SrcIpCidr,
        "IP-SUFFIX" => TrafficRuleKind::IpSuffix,
        "GEOSITE" => TrafficRuleKind::GeoSite,
        "GEOIP" => TrafficRuleKind::GeoIp,
        "IP-ASN" => TrafficRuleKind::IpAsn,
        "DST-PORT" => TrafficRuleKind::DstPort,
        "SRC-PORT" => TrafficRuleKind::SrcPort,
        "NETWORK" => TrafficRuleKind::Network,
        "PROCESS-NAME" => TrafficRuleKind::ProcessName,
        "PROCESS-PATH" => TrafficRuleKind::ProcessPath,
        "RULE-SET" => TrafficRuleKind::RuleSet,
        _ => return None,
    };

    let mut tr = TrafficRule::new(kind, payload, resolve_target(target_name));
    tr.no_resolve = no_resolve;
    tr.source_match = source_match;
    Some(ParsedClashRule::Traffic(tr))
}

// ---- Built-in Sub-Store Node Transformation Pipeline ----

/// Applies CoreFlow's built-in Sub-Store pipeline (filtering, regex rename, regional flag injection,
/// prefix/suffix formatting, endpoint deduplication, and duplicate title disambiguation) while
/// preserving each kept node's `NodeId`.
pub fn apply_substore_pipeline(
    nodes: Vec<StandaloneNode>,
    pipeline: &SubStorePipeline,
) -> Vec<StandaloneNode> {
    apply_substore_pipeline_with_remap(nodes, pipeline).0
}

fn node_dedup_key(node: &StandaloneNode) -> (String, u16, crate::ProtocolKind, String, String) {
    let proto_sig = serde_json::to_string(&node.protocol).unwrap_or_default();
    let dial_sig = serde_json::to_string(&node.dial_opts).unwrap_or_default();
    (
        node.server.trim().to_ascii_lowercase(),
        node.port,
        node.protocol_kind(),
        proto_sig,
        dial_sig,
    )
}

fn apply_substore_pipeline_with_remap(
    nodes: Vec<StandaloneNode>,
    pipeline: &SubStorePipeline,
) -> (Vec<StandaloneNode>, HashMap<NodeId, NodeId>) {
    let has_inc_pat = !pipeline.include_regex.trim().is_empty();
    let inc_re = if !has_inc_pat {
        None
    } else {
        RegexBuilder::new(pipeline.include_regex.trim())
            .case_insensitive(true)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SIZE_LIMIT)
            .build()
            .ok()
    };

    // Fail closed if `include_regex` was specified but failed to compile (e.g. invalid syntax / PCRE lookaround).
    if has_inc_pat && inc_re.is_none() {
        return (Vec::new(), HashMap::new());
    }

    let exc_re = if pipeline.exclude_regex.trim().is_empty() {
        None
    } else {
        RegexBuilder::new(pipeline.exclude_regex.trim())
            .case_insensitive(true)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SIZE_LIMIT)
            .build()
            .ok()
    };

    let rename_re = if pipeline.rename_pattern.trim().is_empty() {
        None
    } else {
        RegexBuilder::new(pipeline.rename_pattern.trim())
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SIZE_LIMIT)
            .build()
            .ok()
    };

    let mut seen_endpoints: HashMap<(String, u16, crate::ProtocolKind, String, String), NodeId> =
        HashMap::new();
    let mut dedup_remap: HashMap<NodeId, NodeId> = HashMap::new();
    let mut name_counts: HashMap<String, usize> = HashMap::new();
    let mut used_names: HashSet<String> = HashSet::with_capacity(nodes.len());
    let mut out = Vec::with_capacity(nodes.len());

    for mut node in nodes {
        if let Some(re) = &inc_re
            && !re.is_match(&node.name)
        {
            continue;
        }
        if let Some(re) = &exc_re
            && re.is_match(&node.name)
        {
            continue;
        }
        if pipeline.deduplicate {
            let key = node_dedup_key(&node);
            if let Some(&kept_id) = seen_endpoints.get(&key) {
                dedup_remap.insert(node.id, kept_id);
                continue;
            }
            seen_endpoints.insert(key, node.id);
        }

        let mut new_name = node.name.trim().to_string();
        if let Some(re) = &rename_re {
            new_name = re
                .replace_all(&new_name, pipeline.rename_replacement.as_str())
                .trim()
                .to_string();
        }
        if pipeline.auto_region_flag
            && !starts_with_regional_flag(&new_name)
            && let Some(flag) = detect_region_flag(&new_name)
        {
            new_name = format!("{flag} {new_name}");
        }
        if !pipeline.name_prefix.is_empty() {
            new_name = format!("{}{new_name}", pipeline.name_prefix);
        }
        if !pipeline.name_suffix.is_empty() {
            new_name = format!("{new_name}{}", pipeline.name_suffix);
        }
        if new_name.is_empty() {
            new_name = format!("{}-{}", node.protocol_kind().short_badge(), node.server);
        }

        if pipeline.deduplicate {
            if used_names.contains(&new_name) {
                let base_name = new_name;
                let count = name_counts.entry(base_name.clone()).or_insert(1);
                loop {
                    *count += 1;
                    let candidate = format!("{base_name} #{count}");
                    if !used_names.contains(&candidate) {
                        new_name = candidate;
                        break;
                    }
                }
            }
            used_names.insert(new_name.clone());
        }

        node.name = new_name;
        out.push(node);
    }

    (out, dedup_remap)
}

fn starts_with_regional_flag(s: &str) -> bool {
    let mut chars = s.trim_start().chars();
    let Some(c1) = chars.next() else {
        return false;
    };
    let Some(c2) = chars.next() else {
        return false;
    };
    let is_ri = |c: char| ('\u{1F1E6}'..='\u{1F1FF}').contains(&c);
    is_ri(c1) && is_ri(c2)
}

fn detect_region_flag(name: &str) -> Option<&'static str> {
    let upper = name.to_ascii_uppercase();
    const TABLE: &[(&[&str], &str)] = &[
        (&["香港", "HONG KONG", "HONGKONG", "HKG", "HK"], "🇭🇰"),
        (
            &["台湾", "台北", "新北", "彰化", "TAIWAN", "TPE", "TW"],
            "🇹🇼",
        ),
        (
            &[
                "日本", "东京", "大阪", "埼玉", "JAPAN", "TOKYO", "OSAKA", "NRT", "KIX", "JP",
            ],
            "🇯🇵",
        ),
        (&["新加坡", "狮城", "SINGAPORE", "SIN", "SGP", "SG"], "🇸🇬"),
        (
            &[
                "美国",
                "洛杉矶",
                "圣何塞",
                "西雅图",
                "硅谷",
                "达拉斯",
                "芝加哥",
                "纽约",
                "UNITED STATES",
                "USA",
                "LAX",
                "SJC",
                "SEA",
                "US",
            ],
            "🇺🇸",
        ),
        (
            &["韩国", "首尔", "春川", "KOREA", "SEOUL", "ICN", "KR"],
            "🇰🇷",
        ),
        (
            &[
                "英国",
                "伦敦",
                "UNITED KINGDOM",
                "LONDON",
                "LHR",
                "UK",
                "GB",
            ],
            "🇬🇧",
        ),
        (
            &["德国", "法兰克福", "GERMANY", "FRANKFURT", "FRA", "DE"],
            "🇩🇪",
        ),
        (&["法国", "巴黎", "FRANCE", "PARIS", "CDG", "FR"], "🇫🇷"),
        (
            &[
                "荷兰",
                "阿姆斯特丹",
                "NETHERLANDS",
                "AMSTERDAM",
                "AMS",
                "NL",
            ],
            "🇳🇱",
        ),
        (
            &["加拿大", "多伦多", "温哥华", "CANADA", "YYZ", "YVR", "CA"],
            "🇨🇦",
        ),
        (
            &[
                "澳大利亚",
                "澳洲",
                "悉尼",
                "墨尔本",
                "AUSTRALIA",
                "SYD",
                "AU",
            ],
            "🇦🇺",
        ),
        (
            &[
                "俄罗斯",
                "莫斯科",
                "伯力",
                "新西伯利亚",
                "RUSSIA",
                "MOSCOW",
                "RU",
            ],
            "🇷🇺",
        ),
        (&["印度", "孟买", "INDIA", "MUMBAI", "IN"], "🇮🇳"),
        (&["土耳其", "伊斯坦布尔", "TURKEY", "ISTANBUL", "TR"], "🇹🇷"),
        (&["马来西亚", "吉隆坡", "MALAYSIA", "MY"], "🇲🇾"),
        (&["泰国", "曼谷", "THAILAND", "BANGKOK", "TH"], "🇹🇭"),
        (&["越南", "胡志明", "河内", "VIETNAM", "VN"], "🇻🇳"),
        (&["菲律宾", "马尼拉", "PHILIPPINES", "PH"], "🇵🇭"),
        (&["印尼", "印度尼西亚", "雅加达", "INDONESIA", "ID"], "🇮🇩"),
        (&["阿根廷", "ARGENTINA", "AR"], "🇦🇷"),
        (&["巴西", "圣保罗", "BRAZIL", "BR"], "🇧🇷"),
        (&["瑞士", "苏黎世", "SWITZERLAND", "ZURICH", "CH"], "🇨🇭"),
        (&["瑞典", "斯德哥尔摩", "SWEDEN", "SE"], "🇸🇪"),
        (&["阿联酋", "迪拜", "DUBAI", "UAE", "AE"], "🇦🇪"),
        (&["澳门", "MACAU", "MACAO", "MO"], "🇲🇴"),
    ];

    let ascii_tokens: Vec<&str> = upper
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|s| !s.is_empty())
        .collect();

    for (keywords, flag) in TABLE {
        for kw in *keywords {
            if kw.len() <= 2 && kw.is_ascii() {
                // Match short ASCII ISO codes only on word boundaries so "US" doesn't match "PLUS"
                if ascii_tokens.contains(kw) {
                    return Some(flag);
                }
            } else if name.contains(kw) || upper.contains(kw) {
                return Some(flag);
            }
        }
    }
    None
}
