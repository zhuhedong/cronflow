use std::collections::HashSet;
use std::net::TcpListener;

use coreflow_ir::{CoreKind, OutboundTarget, RoutingMode, UnifiedIrBundle};
use rand::Rng;

use crate::compiler::{DynamicInboundEntry, OutboundIndex};
use crate::{AdapterError, Result};

/// Scans enabled `AppRule`s and `default_outbound` according to `RoutingMode`, deduplicates distinct
/// `OutboundTarget`s, and allocates one dedicated `127.0.0.1` loopback SOCKS5 inbound per unique target
/// while avoiding collisions with reserved local ports (`mixed_port`, `mixed_port + 1`,
/// `control_api_port`, and Xray DNS port `23953`) as well as ports already occupied on the host.
pub fn build_dynamic_inbound_map(
    bundle: &UnifiedIrBundle,
    port_base: u16,
    direct_tag: &str,
    block_tag: &str,
) -> Result<Vec<DynamicInboundEntry>> {
    let active = bundle.without_disabled_subscriptions();
    let index = OutboundIndex::from_bundle(&active);
    build_dynamic_inbound_map_with_options(
        &active,
        active.runtime.active_core,
        &index,
        port_base,
        direct_tag,
        block_tag,
        &[],
        None,
    )
}

/// Core-aware dynamic inbound mapper that reserves ports for the actual `target_core` being compiled
/// (even when `bundle.runtime.active_core` differs during preview or core switching).
pub fn build_dynamic_inbound_map_for_core(
    bundle: &UnifiedIrBundle,
    target_core: CoreKind,
    outbound_index: &OutboundIndex,
    port_base: u16,
    direct_tag: &str,
    block_tag: &str,
) -> Result<Vec<DynamicInboundEntry>> {
    build_dynamic_inbound_map_with_options(
        bundle,
        target_core,
        outbound_index,
        port_base,
        direct_tag,
        block_tag,
        &[],
        None,
    )
}

/// Core-aware dynamic inbound mapper supporting seamless `(port, socks_user, socks_pass)` reuse
/// across running core reloads (`reuse_dynamic_inbounds`) and local DNS listener port reservation.
#[allow(clippy::too_many_arguments)]
pub fn build_dynamic_inbound_map_with_options(
    bundle: &UnifiedIrBundle,
    target_core: CoreKind,
    outbound_index: &OutboundIndex,
    port_base: u16,
    direct_tag: &str,
    block_tag: &str,
    reuse_dynamic_inbounds: &[DynamicInboundEntry],
    local_dns_listen_port: Option<u16>,
) -> Result<Vec<DynamicInboundEntry>> {
    let active = bundle.without_disabled_subscriptions();
    let bundle = &active;
    if bundle.runtime.routing_mode == RoutingMode::Direct {
        return Ok(Vec::new());
    }

    let mut reserved_ports: HashSet<u16> = HashSet::new();
    reserved_ports.insert(bundle.runtime.mixed_port);
    reserved_ports.insert(bundle.runtime.control_api_port);
    if target_core == CoreKind::Xray {
        reserved_ports.insert(bundle.runtime.mixed_port.saturating_add(1));
        reserved_ports.insert(23953);
    }
    if let Some(dns_port) = local_dns_listen_port.filter(|&p| p > 0) {
        reserved_ports.insert(dns_port);
    }

    let mut seen: HashSet<OutboundTarget> = HashSet::new();
    let mut ordered_targets: Vec<OutboundTarget> = Vec::new();

    // Always include `DefaultOutbound` when `default_outbound` is a proxy or `Block` (including
    // `app_whitelist_only: true` and `default_outbound == OutboundTarget::Block`) so diverted
    // traffic targeting `DefaultOutbound` has a dedicated loopback port instead of leaking direct.
    let mut push_unique = |target: OutboundTarget| {
        if matches!(target, OutboundTarget::Direct | OutboundTarget::Block) {
            return;
        }
        if seen.insert(target.clone()) {
            ordered_targets.push(target);
        }
    };

    if !matches!(
        bundle.runtime.default_outbound,
        OutboundTarget::Direct | OutboundTarget::DefaultOutbound
    ) {
        push_unique(OutboundTarget::DefaultOutbound);
    }

    if bundle.runtime.routing_mode == RoutingMode::Rule {
        for rule in bundle.app_rules.iter().filter(|r| r.enabled) {
            push_unique(rule.target.clone());
        }
    }

    // First pass: claim valid reusable `(port, inbound_tag, socks_user, socks_pass)` slots so
    // newly allocated targets cannot steal a port that another target is reusing.
    let mut reused_for_idx: Vec<Option<&DynamicInboundEntry>> = vec![None; ordered_targets.len()];
    let mut used_tags: HashSet<String> = HashSet::new();
    let mut used_users: HashSet<String> = HashSet::new();

    for (idx, target) in ordered_targets.iter().enumerate() {
        if let Some(prev) = reuse_dynamic_inbounds.iter().find(|e| {
            e.target == *target
                && e.listen_port >= 1024
                && !reserved_ports.contains(&e.listen_port)
                && !e.inbound_tag.trim().is_empty()
                && !used_tags.contains(e.inbound_tag.trim())
                && !e.socks_user.trim().is_empty()
                && !used_users.contains(e.socks_user.trim())
                && !e.socks_pass.trim().is_empty()
        }) {
            reserved_ports.insert(prev.listen_port);
            used_tags.insert(prev.inbound_tag.trim().to_string());
            used_users.insert(prev.socks_user.trim().to_string());
            reused_for_idx[idx] = Some(prev);
        }
    }

    let mut rng = rand::thread_rng();
    let mut next_port: u32 = u32::from(port_base.max(1024));
    let mut entries = Vec::with_capacity(ordered_targets.len());

    for (idx, target) in ordered_targets.into_iter().enumerate() {
        let target_outbound_tag = outbound_index.resolve_tag(
            &target,
            &bundle.runtime.default_outbound,
            direct_tag,
            block_tag,
        );

        if let Some(prev) = reused_for_idx[idx] {
            entries.push(DynamicInboundEntry {
                target,
                inbound_tag: prev.inbound_tag.trim().to_string(),
                listen_addr: "127.0.0.1".to_string(),
                listen_port: prev.listen_port,
                socks_user: prev.socks_user.trim().to_string(),
                socks_pass: prev.socks_pass.clone(),
                target_outbound_tag,
            });
            continue;
        }

        while next_port <= u32::from(u16::MAX) {
            let cand = next_port as u16;
            if !reserved_ports.contains(&cand) && is_loopback_port_available(cand) {
                break;
            }
            next_port += 1;
        }
        if next_port > u32::from(u16::MAX) {
            return Err(AdapterError::Compile(coreflow_ir::trf!(
                "动态本地入站端口耗尽（起始端口 {port_base}，共需 {} 个目标端口）",
                "Ran out of dynamic local inbound ports (base {port_base}, {} target ports needed)",
                idx + 1
            )));
        }
        let listen_port = next_port as u16;
        reserved_ports.insert(listen_port);
        next_port += 1;

        let mut tag_idx = idx;
        let inbound_tag = loop {
            let cand_tag = format!("cf-in-{tag_idx:02}-{listen_port}");
            if used_tags.insert(cand_tag.clone()) {
                break cand_tag;
            }
            tag_idx += 1;
        };
        let mut user_idx = idx;
        let socks_user = loop {
            let cand_user = format!("cf{user_idx}");
            if used_users.insert(cand_user.clone()) {
                break cand_user;
            }
            user_idx += 1;
        };
        let token: u64 = rng.r#gen();
        entries.push(DynamicInboundEntry {
            target,
            inbound_tag,
            listen_addr: "127.0.0.1".to_string(),
            listen_port,
            socks_user,
            socks_pass: format!("{token:016x}"),
            target_outbound_tag,
        });
    }

    Ok(entries)
}

fn is_loopback_port_available(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}
