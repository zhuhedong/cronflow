use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};

use coreflow_ir::{AppMatcher, AppRule, OutboundTarget, RunningProcessInfo};
use parking_lot::RwLock;

use crate::{InterceptionPlan, TargetPortEntry};

const MAX_ANCESTOR_DEPTH: usize = 16;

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

#[derive(Debug, Clone)]
struct CompiledRule {
    action: FlowAction,
    include_children: bool,
}

#[derive(Debug, Clone)]
struct CompiledPathRule {
    order_idx: usize,
    include_children: bool,
    /// Pre-normalized pattern (lowercased on macOS/Windows, trimmed on Linux).
    pattern: String,
    /// When `Some(prefix)`, the original pattern ended with `'*'`.
    wildcard_prefix: Option<String>,
}

impl CompiledPathRule {
    fn from_pattern(order_idx: usize, include_children: bool, raw_pattern: &str) -> Self {
        let norm = normalize_path_owned(raw_pattern);
        let wildcard_prefix = norm.strip_suffix('*').map(ToOwned::to_owned);
        Self {
            order_idx,
            include_children,
            pattern: norm,
            wildcard_prefix,
        }
    }

    fn matches_normalized(&self, exe_norm: &str) -> bool {
        if let Some(prefix) = &self.wildcard_prefix {
            if prefix.is_empty() {
                return !exe_norm.is_empty();
            }
            if prefix.ends_with('/') || prefix.ends_with('\\') {
                exe_norm.starts_with(prefix.as_str())
            } else if exe_norm == prefix {
                true
            } else if let Some(rest) = exe_norm.strip_prefix(prefix.as_str()) {
                matches!(
                    rest.as_bytes().first(),
                    Some(b'/' | b'\\' | b'.' | b'-' | b'_')
                )
            } else {
                false
            }
        } else {
            exe_norm == self.pattern
        }
    }
}

struct RouterInner {
    compiled_rules: Vec<CompiledRule>,
    /// Lowercased `bundle_id` -> highest-priority `order_idx` (all enabled rules).
    bundle_index: HashMap<String, usize>,
    /// Lowercased `process_name` -> highest-priority `order_idx` (all enabled rules).
    process_index: HashMap<String, usize>,
    /// Lowercased `bundle_id` -> highest-priority `order_idx` (`include_child_processes == true` only).
    child_bundle_index: HashMap<String, usize>,
    /// Lowercased `process_name` -> highest-priority `order_idx` (`include_child_processes == true` only).
    child_process_index: HashMap<String, usize>,
    /// Pre-normalized `ExecutablePath` rules in priority order.
    path_rules: Vec<CompiledPathRule>,
    has_child_rules: bool,
    has_proxy_targets: bool,
    primary_proxy_upstream: Option<FlowAction>,
    mixed_port: u16,
    default_action: FlowAction,
}

impl RouterInner {
    fn empty() -> Self {
        Self {
            compiled_rules: Vec::new(),
            bundle_index: HashMap::new(),
            process_index: HashMap::new(),
            child_bundle_index: HashMap::new(),
            child_process_index: HashMap::new(),
            path_rules: Vec::new(),
            has_child_rules: false,
            has_proxy_targets: false,
            primary_proxy_upstream: None,
            mixed_port: 0,
            default_action: FlowAction::Direct,
        }
    }

    fn match_single(
        &self,
        bundle_id: Option<&str>,
        process_name: &str,
        exe_path: &str,
        children_only: bool,
    ) -> Option<usize> {
        let mut best_idx: Option<usize> = None;

        if let Some(bid) = bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
            let map = if children_only {
                &self.child_bundle_index
            } else {
                &self.bundle_index
            };
            if let Some(idx) = lookup_lowercase_ascii(map, bid)
                && best_idx.is_none_or(|cur| idx < cur)
            {
                best_idx = Some(idx);
            }
        }

        let pname = process_name.trim();
        if !pname.is_empty() {
            let map = if children_only {
                &self.child_process_index
            } else {
                &self.process_index
            };
            if let Some(idx) = lookup_lowercase_ascii(map, pname)
                && best_idx.is_none_or(|cur| idx < cur)
            {
                best_idx = Some(idx);
            }
        }

        if !self.path_rules.is_empty() {
            with_normalized_path(exe_path, |exe_norm| {
                for pr in &self.path_rules {
                    if children_only && !pr.include_children {
                        continue;
                    }
                    // `path_rules` is already sorted by `order_idx`; stop once `pr.order_idx` cannot beat `best_idx`.
                    if best_idx.is_some_and(|cur| pr.order_idx >= cur) {
                        break;
                    }
                    if pr.matches_normalized(exe_norm) {
                        best_idx = Some(pr.order_idx);
                        break;
                    }
                }
            });
        }

        best_idx
    }
}

/// Thread-safe, hot-reloadable per-process flow router mapping `(bundle_id, process_name, exe_path)`
/// (plus optional `ppid` ancestor chain when `include_child_processes` is enabled) to `Direct`, `Block`,
/// or a dedicated loopback SOCKS5 inbound entry in O(1) without per-flow heap allocations.
pub struct ProcessFlowRouter {
    inner: RwLock<RouterInner>,
    plan_epoch: AtomicU64,
}

impl Default for ProcessFlowRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessFlowRouter {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(RouterInner::empty()),
            plan_epoch: AtomicU64::new(0),
        }
    }

    /// Monotonically increasing generation counter bumped on every `update_plan*` call so
    /// `SmoltcpNetstack` can immediately invalidate cached UDP NAT bindings and stale flows.
    pub fn plan_epoch(&self) -> u64 {
        self.plan_epoch.load(Ordering::Acquire)
    }

    pub fn update_plan(&self, plan: &InterceptionPlan) {
        self.update_plan_inner(plan, None);
    }

    /// Hot-reloads the router with an explicit `default_outbound` override so `OutboundTarget::Block`
    /// is honored even if the caller did not insert a `DefaultOutbound` sentinel into `target_ports`.
    pub fn update_plan_with_default(
        &self,
        plan: &InterceptionPlan,
        default_outbound: &OutboundTarget,
    ) {
        self.update_plan_inner(plan, Some(default_outbound));
    }

    fn update_plan_inner(
        &self,
        plan: &InterceptionPlan,
        explicit_default: Option<&OutboundTarget>,
    ) {
        let mut rules: Vec<AppRule> = plan
            .app_rules
            .iter()
            .filter(|r| r.enabled)
            .cloned()
            .collect();
        rules.sort_by_key(|r| r.priority);

        let port_map: HashMap<OutboundTarget, TargetPortEntry> = plan
            .target_ports
            .iter()
            .cloned()
            .map(|entry| (entry.target.clone(), entry))
            .collect();

        let default_target_action = resolve_default_target_action(explicit_default, &port_map);

        let primary_proxy_upstream = match &default_target_action {
            act @ FlowAction::ForwardSocks5 { .. } => Some(act.clone()),
            _ => plan
                .target_ports
                .iter()
                .find(|e| e.has_socks5_endpoint())
                .map(|entry| entry_to_flow_action(entry, "PROXY", true)),
        };

        let mut compiled_rules = Vec::with_capacity(rules.len());
        let mut bundle_index = HashMap::new();
        let mut process_index = HashMap::new();
        let mut child_bundle_index = HashMap::new();
        let mut child_process_index = HashMap::new();
        let mut path_rules = Vec::new();
        let mut has_child_rules = false;

        for (order_idx, rule) in rules.into_iter().enumerate() {
            let action = resolve_target_action(
                &rule.target,
                &rule.display_name,
                rule.force_dns_hijack,
                &port_map,
                &default_target_action,
            );
            let include_children = rule.include_child_processes;
            if include_children {
                has_child_rules = true;
            }
            compiled_rules.push(CompiledRule {
                action,
                include_children,
            });

            match &rule.matcher {
                AppMatcher::BundleId(target) => {
                    let key = target.trim().to_ascii_lowercase();
                    if !key.is_empty() {
                        bundle_index.entry(key.clone()).or_insert(order_idx);
                        if include_children {
                            child_bundle_index.entry(key).or_insert(order_idx);
                        }
                    }
                }
                AppMatcher::ProcessName(target) => {
                    let key = target.trim().to_ascii_lowercase();
                    if !key.is_empty() {
                        process_index.entry(key.clone()).or_insert(order_idx);
                        if include_children {
                            child_process_index.entry(key).or_insert(order_idx);
                        }
                    }
                }
                AppMatcher::ExecutablePath(pattern) => {
                    path_rules.push(CompiledPathRule::from_pattern(
                        order_idx,
                        include_children,
                        pattern,
                    ));
                }
            }
        }

        let default_action = if plan.app_whitelist_only {
            FlowAction::Direct
        } else {
            default_target_action
        };

        {
            let mut guard = self.inner.write();
            guard.compiled_rules = compiled_rules;
            guard.bundle_index = bundle_index;
            guard.process_index = process_index;
            guard.child_bundle_index = child_bundle_index;
            guard.child_process_index = child_process_index;
            guard.path_rules = path_rules;
            guard.has_child_rules = has_child_rules;
            guard.has_proxy_targets = primary_proxy_upstream.is_some();
            guard.primary_proxy_upstream = primary_proxy_upstream;
            guard.mixed_port = plan.mixed_port;
            guard.default_action = default_action;
        }
        self.plan_epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Whether any currently enabled `AppRule` requests `include_child_processes` inheritance.
    pub fn has_child_process_rules(&self) -> bool {
        self.inner.read().has_child_rules
    }

    /// Whether the active plan has at least one upstream proxy target inbound configured.
    pub fn has_active_proxy_targets(&self) -> bool {
        self.inner.read().has_proxy_targets
    }

    /// Returns the primary configured SOCKS5 upstream (`DefaultOutbound` or first valid `target_ports` entry),
    /// used for tunneling hijacked DNS queries when `dns_hijack_addr` is a virtual TUN sentinel (`198.18.0.1:53`).
    pub fn primary_proxy_upstream(&self) -> Option<FlowAction> {
        self.inner.read().primary_proxy_upstream.clone()
    }

    /// Returns the active plan's local mixed SOCKS5/HTTP listener port (`0` if unconfigured).
    pub fn mixed_port(&self) -> u16 {
        self.inner.read().mixed_port
    }

    pub fn decide(
        &self,
        bundle_id: Option<&str>,
        process_name: &str,
        exe_path: &str,
    ) -> FlowAction {
        let guard = self.inner.read();
        if let Some(idx) = guard.match_single(bundle_id, process_name, exe_path, false) {
            return guard.compiled_rules[idx].action.clone();
        }
        guard.default_action.clone()
    }

    /// Evaluates per-process rules and, when any enabled rule sets `include_child_processes == true`,
    /// walks the `ppid` ancestor chain (up to 16 levels, cycle-safe) so child CLI tools spawned by
    /// terminals/IDEs inherit higher-priority parent `AppRule`s.
    pub fn decide_with_ancestors<F>(
        &self,
        pid: Option<u32>,
        bundle_id: Option<&str>,
        process_name: &str,
        exe_path: &str,
        mut parent_of: F,
    ) -> FlowAction
    where
        F: FnMut(u32) -> Option<RunningProcessInfo>,
    {
        let (mut best_idx, has_child_rules) = {
            let guard = self.inner.read();
            let direct = guard.match_single(bundle_id, process_name, exe_path, false);
            if !guard.has_child_rules || direct == Some(0) || pid.is_none() {
                return match direct {
                    Some(idx) => guard.compiled_rules[idx].action.clone(),
                    None => guard.default_action.clone(),
                };
            }
            (direct, guard.has_child_rules)
        };

        if has_child_rules && let Some(start_pid) = pid.filter(|&p| p > 1) {
            let mut visited = HashSet::with_capacity(8);
            visited.insert(start_pid);
            let mut cur_pid = start_pid;

            for _ in 0..MAX_ANCESTOR_DEPTH {
                let Some(parent) = parent_of(cur_pid) else {
                    break;
                };
                if parent.pid <= 1 || !visited.insert(parent.pid) {
                    break;
                }
                let anc_match = {
                    let guard = self.inner.read();
                    guard.match_single(
                        parent.bundle_id.as_deref(),
                        &parent.name,
                        &parent.executable_path,
                        true,
                    )
                };
                if let Some(idx) = anc_match {
                    if best_idx.is_none_or(|cur| idx < cur) {
                        best_idx = Some(idx);
                    }
                    if best_idx == Some(0) {
                        break;
                    }
                }
                cur_pid = parent.pid;
            }
        }

        let guard = self.inner.read();
        match best_idx {
            Some(idx) if idx < guard.compiled_rules.len() => {
                let rule = &guard.compiled_rules[idx];
                let _ = rule.include_children;
                rule.action.clone()
            }
            _ => guard.default_action.clone(),
        }
    }
}

/// Zero-heap-allocation ASCII lowercase lookup for keys <= 256 bytes.
fn lookup_lowercase_ascii<V>(map: &HashMap<String, V>, raw: &str) -> Option<V>
where
    V: Copy,
{
    if map.is_empty() {
        return None;
    }
    let bytes = raw.as_bytes();
    if bytes.len() <= 256 {
        let mut buf = [0u8; 256];
        buf[..bytes.len()].copy_from_slice(bytes);
        buf[..bytes.len()].make_ascii_lowercase();
        if let Ok(s) = std::str::from_utf8(&buf[..bytes.len()]) {
            return map.get(s).copied();
        }
    }
    let fallback = raw.to_ascii_lowercase();
    map.get(fallback.as_str()).copied()
}

fn normalize_path_owned(raw: &str) -> String {
    let trimmed = raw.trim();
    if cfg!(any(target_os = "macos", target_os = "windows")) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

/// Zero-heap-allocation path normalization for paths <= 1024 bytes on case-insensitive OSes.
fn with_normalized_path<R>(raw: &str, f: impl FnOnce(&str) -> R) -> R {
    let trimmed = raw.trim();
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        return f(trimmed);
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() <= 1024 {
        let mut buf = [0u8; 1024];
        buf[..bytes.len()].copy_from_slice(bytes);
        buf[..bytes.len()].make_ascii_lowercase();
        if let Ok(s) = std::str::from_utf8(&buf[..bytes.len()]) {
            return f(s);
        }
    }
    let owned = trimmed.to_ascii_lowercase();
    f(&owned)
}

fn entry_to_flow_action(
    entry: &TargetPortEntry,
    matched_rule: &str,
    force_dns_hijack: bool,
) -> FlowAction {
    if entry.is_block_entry() {
        FlowAction::Block
    } else if entry.is_direct_entry() || !entry.has_socks5_endpoint() {
        FlowAction::Direct
    } else {
        FlowAction::ForwardSocks5 {
            addr: entry.listen_addr.clone(),
            port: entry.listen_port,
            user: entry.socks_user.clone(),
            pass: entry.socks_pass.clone(),
            matched_rule: matched_rule.to_string(),
            outbound_label: entry.outbound_label.clone(),
            force_dns_hijack,
        }
    }
}

fn with_rule_metadata(base: &FlowAction, matched_rule: &str, force_dns_hijack: bool) -> FlowAction {
    match base {
        FlowAction::Direct => FlowAction::Direct,
        FlowAction::Block => FlowAction::Block,
        FlowAction::ForwardSocks5 {
            addr,
            port,
            user,
            pass,
            outbound_label,
            ..
        } => FlowAction::ForwardSocks5 {
            addr: addr.clone(),
            port: *port,
            user: user.clone(),
            pass: pass.clone(),
            matched_rule: matched_rule.to_string(),
            outbound_label: outbound_label.clone(),
            force_dns_hijack,
        },
    }
}

fn resolve_default_target_action(
    explicit_default: Option<&OutboundTarget>,
    port_map: &HashMap<OutboundTarget, TargetPortEntry>,
) -> FlowAction {
    if let Some(target) = explicit_default {
        return match target {
            OutboundTarget::Block => FlowAction::Block,
            OutboundTarget::Direct => FlowAction::Direct,
            other => port_map
                .get(other)
                .or_else(|| port_map.get(&OutboundTarget::DefaultOutbound))
                .map(|entry| entry_to_flow_action(entry, "DEFAULT", true))
                .unwrap_or(FlowAction::Direct),
        };
    }

    if let Some(entry) = port_map.get(&OutboundTarget::DefaultOutbound) {
        entry_to_flow_action(entry, "DEFAULT", true)
    } else if port_map.contains_key(&OutboundTarget::Block) {
        FlowAction::Block
    } else {
        FlowAction::Direct
    }
}

fn resolve_target_action(
    target: &OutboundTarget,
    matched_rule: &str,
    force_dns_hijack: bool,
    port_map: &HashMap<OutboundTarget, TargetPortEntry>,
    default_target_action: &FlowAction,
) -> FlowAction {
    match target {
        OutboundTarget::Direct => FlowAction::Direct,
        OutboundTarget::Block => FlowAction::Block,
        OutboundTarget::DefaultOutbound => {
            if let Some(entry) = port_map.get(&OutboundTarget::DefaultOutbound) {
                entry_to_flow_action(entry, matched_rule, force_dns_hijack)
            } else {
                with_rule_metadata(default_target_action, matched_rule, force_dns_hijack)
            }
        }
        other => {
            if let Some(entry) = port_map.get(other) {
                entry_to_flow_action(entry, matched_rule, force_dns_hijack)
            } else {
                with_rule_metadata(default_target_action, matched_rule, force_dns_hijack)
            }
        }
    }
}
