use std::collections::HashMap;

use coreflow_ir::{AppRule, OutboundTarget};
use parking_lot::RwLock;

use crate::{InterceptionPlan, TargetPortEntry};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowAction {
    Direct,
    Block,
    ForwardSocks5 {
        addr: String,
        port: u16,
        user: String,
        pass: String,
        matched_rule: String,
        outbound_label: String,
        force_dns_hijack: bool,
    },
}

struct RouterInner {
    rules: Vec<AppRule>,
    whitelist_only: bool,
    port_map: HashMap<OutboundTarget, TargetPortEntry>,
}

/// Thread-safe, hot-reloadable per-process flow router mapping `(bundle_id, process_name, exe_path)`
/// to either `Direct`, `Block`, or a dedicated loopback SOCKS5 inbound entry.
pub struct ProcessFlowRouter {
    inner: RwLock<RouterInner>,
}

impl Default for ProcessFlowRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessFlowRouter {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(RouterInner {
                rules: Vec::new(),
                whitelist_only: false,
                port_map: HashMap::new(),
            }),
        }
    }

    pub fn update_plan(&self, plan: &InterceptionPlan) {
        let mut rules: Vec<AppRule> = plan
            .app_rules
            .iter()
            .filter(|r| r.enabled)
            .cloned()
            .collect();
        rules.sort_by_key(|r| r.priority);

        let port_map = plan
            .target_ports
            .iter()
            .cloned()
            .map(|entry| (entry.target.clone(), entry))
            .collect();

        let mut guard = self.inner.write();
        guard.rules = rules;
        guard.whitelist_only = plan.app_whitelist_only;
        guard.port_map = port_map;
    }

    pub fn decide(
        &self,
        bundle_id: Option<&str>,
        process_name: &str,
        exe_path: &str,
    ) -> FlowAction {
        let guard = self.inner.read();

        for rule in &guard.rules {
            if rule.matcher.matches_process(bundle_id, process_name, exe_path) {
                return resolve_target_action(
                    &rule.target,
                    &rule.display_name,
                    rule.force_dns_hijack,
                    &guard.port_map,
                );
            }
        }

        if guard.whitelist_only {
            FlowAction::Direct
        } else {
            resolve_target_action(
                &OutboundTarget::DefaultOutbound,
                "DEFAULT",
                true,
                &guard.port_map,
            )
        }
    }
}

fn resolve_target_action(
    target: &OutboundTarget,
    matched_rule: &str,
    force_dns_hijack: bool,
    port_map: &HashMap<OutboundTarget, TargetPortEntry>,
) -> FlowAction {
    match target {
        OutboundTarget::Direct => FlowAction::Direct,
        OutboundTarget::Block => FlowAction::Block,
        other => {
            if let Some(entry) = port_map
                .get(other)
                .or_else(|| port_map.get(&OutboundTarget::DefaultOutbound))
            {
                FlowAction::ForwardSocks5 {
                    addr: entry.listen_addr.clone(),
                    port: entry.listen_port,
                    user: entry.socks_user.clone(),
                    pass: entry.socks_pass.clone(),
                    matched_rule: matched_rule.to_string(),
                    outbound_label: entry.outbound_label.clone(),
                    force_dns_hijack,
                }
            } else {
                FlowAction::Direct
            }
        }
    }
}
