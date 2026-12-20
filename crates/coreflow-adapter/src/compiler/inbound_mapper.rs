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
    let index = OutboundIndex::from_bundle(bundle);
    build_dynamic_inbound_map_for_core(
        bundle,
        bundle.runtime.active_core,
        &index,
        port_base,
        direct_tag,
        block_tag,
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

    let mut seen: HashSet<OutboundTarget> = HashSet::new();
    let mut ordered_targets: Vec<OutboundTarget> = Vec::new();

    // Always include default outbound so diverted traffic falling back to DefaultOutbound has a loopback port.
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
        OutboundTarget::Direct | OutboundTarget::Block
    ) {
        push_unique(OutboundTarget::DefaultOutbound);
    }

    if bundle.runtime.routing_mode == RoutingMode::Rule {
        for rule in bundle.app_rules.iter().filter(|r| r.enabled) {
            push_unique(rule.target.clone());
        }
    }

    let mut rng = rand::thread_rng();
    let mut next_port: u32 = u32::from(port_base.max(1024));
    let mut entries = Vec::with_capacity(ordered_targets.len());

    for (idx, target) in ordered_targets.into_iter().enumerate() {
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

        let target_outbound_tag = outbound_index.resolve_tag(
            &target,
            &bundle.runtime.default_outbound,
            direct_tag,
            block_tag,
        );
        let inbound_tag = format!("cf-in-{idx:02}-{listen_port}");
        let token: u64 = rng.r#gen();
        entries.push(DynamicInboundEntry {
            target,
            inbound_tag,
            listen_addr: "127.0.0.1".to_string(),
            listen_port,
            socks_user: format!("cf{idx}"),
            socks_pass: format!("{token:016x}"),
            target_outbound_tag,
        });
    }

    Ok(entries)
}

fn is_loopback_port_available(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}
