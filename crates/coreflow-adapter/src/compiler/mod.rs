pub mod inbound_mapper;
pub mod mihomo;
pub mod singbox;
pub mod xray;

use std::collections::{HashMap, HashSet};

use coreflow_ir::{
    ChainId, CompatDiagnostic, CoreKind, GroupId, NodeId, OutboundTarget, UnifiedIrBundle,
};
use serde::{Deserialize, Serialize};

use crate::{AdapterError, Result, check_compatibility, has_blocking_errors};

pub use inbound_mapper::*;
pub use mihomo::MihomoCompiler;
pub use singbox::SingBoxCompiler;
pub use xray::XrayCompiler;

#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub control_api_secret: String,
    /// Primary physical network interface on macOS (e.g. `en0`) used to prevent TUN routing loops.
    pub outbound_interface: Option<String>,
    /// Forces generation of per-target 127.0.0.1 SOCKS5 inbounds (Plan B & Xray-core).
    pub use_dynamic_inbound_mapping: bool,
    /// Starting local loopback port for dynamically assigned SOCKS5 inbounds.
    pub dynamic_port_base: u16,
    /// Expanded macOS `.app` executable paths keyed by lowercase Bundle ID.
    pub resolved_bundle_paths: HashMap<String, Vec<String>>,
    /// Pre-downloaded local `.srs` rule-set binary paths keyed by sanitized rule-set stem or tag.
    pub local_ruleset_paths: HashMap<String, String>,
    /// Explicitly permits executing `SubscriptionProfile.profile_override_script` from remote/imported
    /// subscription profiles (`false` by default; global user `ConfigOverride.js_script` is unaffected).
    pub allow_remote_sub_js: bool,
    /// Set by privileged daemons: the compiled configuration is passed through
    /// [`crate::config_policy::enforce_privileged_policy`] with these directories as the only
    /// locations core file paths may point into.
    pub privileged_path_roots: Option<Vec<std::path::PathBuf>>,
    /// The Mihomo binary is a Smart-capable fork; official MetaCubeX builds reject `type: smart`,
    /// so Smart groups compile to `url-test` unless this is set.
    pub mihomo_smart_supported: bool,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            control_api_secret: format!("cf-{}", uuid::Uuid::new_v4().simple()),
            outbound_interface: None,
            use_dynamic_inbound_mapping: false,
            dynamic_port_base: 24000,
            resolved_bundle_paths: HashMap::new(),
            local_ruleset_paths: HashMap::new(),
            allow_remote_sub_js: false,
            privileged_path_roots: None,
            mihomo_smart_supported: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicInboundEntry {
    pub target: OutboundTarget,
    pub inbound_tag: String,
    pub listen_addr: String,
    pub listen_port: u16,
    pub socks_user: String,
    pub socks_pass: String,
    pub target_outbound_tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledArtifact {
    pub core_kind: CoreKind,
    pub config_filename: String,
    pub config_content: String,
    pub control_api_addr: String,
    pub control_api_secret: String,
    pub dynamic_inbounds: Vec<DynamicInboundEntry>,
    pub diagnostics: Vec<CompatDiagnostic>,
}

pub trait CoreCompiler: Send + Sync {
    fn kind(&self) -> CoreKind;
    fn compile(&self, bundle: &UnifiedIrBundle, opts: &CompileOptions) -> Result<CompiledArtifact>;
}

pub fn compiler_for(kind: CoreKind) -> Box<dyn CoreCompiler> {
    match kind {
        CoreKind::SingBox => Box::new(SingBoxCompiler),
        CoreKind::Mihomo => Box::new(MihomoCompiler),
        CoreKind::Xray => Box::new(XrayCompiler),
    }
}

/// Validates compatibility and compiles a `UnifiedIrBundle` for the active or requested core.
pub fn compile_bundle(
    bundle: &UnifiedIrBundle,
    kind: CoreKind,
    opts: &CompileOptions,
) -> Result<CompiledArtifact> {
    if opts.control_api_secret.trim().is_empty() {
        return Err(AdapterError::Compile(
            coreflow_ir::i18n::tr(
                "控制 API 鉴权密钥 (control_api_secret) 不能为空",
                "The control API secret (control_api_secret) must not be empty",
            )
            .to_string(),
        ));
    }
    let diagnostics = check_compatibility(bundle, kind);
    if has_blocking_errors(&diagnostics) {
        let summary = diagnostics
            .iter()
            .filter(|d| d.severity == coreflow_ir::DiagnosticSeverity::Error)
            .map(|d| d.message.clone())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(AdapterError::Incompatible(summary));
    }

    let mut artifact = compiler_for(kind).compile(bundle, opts)?;
    if let Some(roots) = &opts.privileged_path_roots {
        artifact.config_content =
            crate::config_policy::enforce_privileged_policy(kind, &artifact.config_content, roots)?;
    }
    artifact.diagnostics = diagnostics;
    Ok(artifact)
}

/// sing-box selector wrapping every proxy-type default outbound target so that switching the
/// default node / chain / group is a zero-restart `PUT /proxies/cf-default` Clash API call.
pub const SINGBOX_DEFAULT_SELECTOR: &str = "cf-default";

/// Clash API mode name used by sing-box `clash_mode` rules and `clash_api.default_mode`.
pub fn singbox_clash_mode_name(mode: coreflow_ir::RoutingMode) -> &'static str {
    match mode {
        coreflow_ir::RoutingMode::Rule => "Rule",
        coreflow_ir::RoutingMode::Global => "Global",
        coreflow_ir::RoutingMode::Direct => "Direct",
    }
}

/// Runtime state (selector choices + Clash mode) a running core must expose so that it matches a
/// compiled config, independent of what the core restored from its `cache.db`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeSelections {
    /// `(selector_tag, selected_outbound_tag)` pairs applied via `PUT /proxies/{selector}`.
    pub selections: Vec<(String, String)>,
    /// Clash mode applied via `PATCH /configs`.
    pub mode: Option<String>,
}

impl RuntimeSelections {
    pub fn is_empty(&self) -> bool {
        self.selections.is_empty() && self.mode.is_none()
    }
}

fn singbox_selector_defaults(root: &serde_json::Value) -> Vec<(String, Option<String>)> {
    root["outbounds"]
        .as_array()
        .map(|outs| {
            outs.iter()
                .filter(|o| o["type"] == "selector")
                .filter_map(|o| {
                    let tag = o["tag"].as_str()?.to_string();
                    Some((tag, o["default"].as_str().map(str::to_string)))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn singbox_default_mode(root: &serde_json::Value) -> Option<String> {
    root["experimental"]["clash_api"]["default_mode"]
        .as_str()
        .map(str::to_string)
}

/// Removes every field that [`RuntimeSelections`] can change at runtime (selector defaults and
/// the Clash default mode) so two configs can be compared for structural equality.
fn strip_singbox_runtime_fields(root: &mut serde_json::Value) {
    if let Some(outs) = root["outbounds"].as_array_mut() {
        for o in outs.iter_mut().filter(|o| o["type"] == "selector") {
            if let Some(obj) = o.as_object_mut() {
                obj.remove("default");
            }
        }
    }
    if let Some(api) = root["experimental"]["clash_api"].as_object_mut() {
        api.remove("default_mode");
    }
}

/// Selector defaults and Clash mode declared by a compiled sing-box config. Applied right after
/// every (re)start because sing-box prefers the selections / mode cached in `cache.db` over the
/// `default` fields of the config it was started with.
pub fn singbox_runtime_selections(config: &str) -> RuntimeSelections {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(config) else {
        return RuntimeSelections::default();
    };
    RuntimeSelections {
        selections: singbox_selector_defaults(&root)
            .into_iter()
            .filter_map(|(tag, default)| default.map(|d| (tag, d)))
            .collect(),
        mode: singbox_default_mode(&root),
    }
}

/// Returns the Clash API calls that turn a running sing-box config into `next_config` without a
/// restart, or `None` when the configs differ structurally and the core must be restarted.
/// An empty plan means the running config is already equivalent (no restart, nothing to apply).
pub fn singbox_hot_switch_plan(
    running_config: &str,
    next_config: &str,
) -> Option<RuntimeSelections> {
    let mut running: serde_json::Value = serde_json::from_str(running_config).ok()?;
    let mut next: serde_json::Value = serde_json::from_str(next_config).ok()?;
    let running_defaults: HashMap<String, Option<String>> =
        singbox_selector_defaults(&running).into_iter().collect();
    let next_defaults = singbox_selector_defaults(&next);
    let running_mode = singbox_default_mode(&running);
    let next_mode = singbox_default_mode(&next);

    strip_singbox_runtime_fields(&mut running);
    strip_singbox_runtime_fields(&mut next);
    if running != next {
        return None;
    }

    let mut plan = RuntimeSelections::default();
    for (tag, default) in next_defaults {
        let previous = running_defaults.get(&tag).cloned().flatten();
        match default {
            Some(target) if previous.as_deref() != Some(target.as_str()) => {
                plan.selections.push((tag, target));
            }
            Some(_) => {}
            None if previous.is_some() => return None,
            None => {}
        }
    }
    if next_mode != running_mode {
        plan.mode = Some(next_mode?);
    }
    Some(plan)
}

/// Applies a [`RuntimeSelections`] delta onto a serialized sing-box config JSON in memory so the
/// daemon's `running_singbox_config` tracks hot-switched selector defaults and Clash modes.
pub fn apply_singbox_runtime_selections_to_json(
    running_config: &str,
    plan: &RuntimeSelections,
) -> Option<String> {
    let mut root: serde_json::Value = serde_json::from_str(running_config).ok()?;
    if !plan.selections.is_empty()
        && let Some(outs) = root["outbounds"].as_array_mut()
    {
        for (selector, target) in &plan.selections {
            if let Some(sel) = outs
                .iter_mut()
                .find(|o| o["type"] == "selector" && o["tag"].as_str() == Some(selector.as_str()))
                && let Some(obj) = sel.as_object_mut()
            {
                obj.insert(
                    "default".to_string(),
                    serde_json::Value::String(target.clone()),
                );
            }
        }
    }
    if let Some(mode) = &plan.mode
        && let Some(api) = root["experimental"]["clash_api"].as_object_mut()
    {
        api.insert(
            "default_mode".to_string(),
            serde_json::Value::String(mode.clone()),
        );
    }
    serde_json::to_string_pretty(&root).ok()
}

/// Computes a zero-restart hot-switch plan for an already-running sing-box config, including
/// seamless `Rule <-> Global <-> Direct` mode transitions when the running config was compiled
/// with `clash_mode` rules (`default_mode` present).
pub fn singbox_hot_switch_plan_for_bundle(
    running_config: &str,
    next_artifact_config: &str,
    next_bundle: &UnifiedIrBundle,
    opts: &CompileOptions,
) -> Option<RuntimeSelections> {
    if let Some(plan) = singbox_hot_switch_plan(running_config, next_artifact_config) {
        return Some(plan);
    }
    // Fast-fail before cloning/recompiling `next_bundle` if `running_config` does not have `default_mode`
    // (`hot_modes` active).
    if next_bundle.runtime.routing_mode == coreflow_ir::RoutingMode::Direct
        && !opts.use_dynamic_inbound_mapping
    {
        let running_val: serde_json::Value = serde_json::from_str(running_config).ok()?;
        singbox_default_mode(&running_val)?;

        let mut projected = next_bundle.clone();
        projected.runtime.routing_mode = coreflow_ir::RoutingMode::Rule;
        let cand = compile_bundle(&projected, CoreKind::SingBox, opts).ok()?;
        let mut cand_val: serde_json::Value = serde_json::from_str(&cand.config_content).ok()?;
        if let Some(api) = cand_val["experimental"]["clash_api"].as_object_mut() {
            api.insert(
                "default_mode".to_string(),
                serde_json::Value::String("Direct".to_string()),
            );
        }
        let cand_str = serde_json::to_string_pretty(&cand_val).ok()?;
        return singbox_hot_switch_plan(running_config, &cand_str);
    }
    None
}

/// Precomputed `O(1)` lookup index for resolving `OutboundTarget` tags across 10k+ routing rules.
#[derive(Debug, Clone)]
pub struct OutboundIndex {
    nodes: HashSet<NodeId>,
    groups: HashSet<GroupId>,
    chain_last_hop: HashMap<ChainId, usize>,
}

impl OutboundIndex {
    pub fn from_bundle(bundle: &UnifiedIrBundle) -> Self {
        Self {
            nodes: bundle.nodes.iter().map(|n| n.id).collect(),
            groups: bundle.proxy_groups.iter().map(|g| g.id).collect(),
            chain_last_hop: bundle
                .chains
                .iter()
                .map(|c| (c.id, c.hops.len().saturating_sub(1)))
                .collect(),
        }
    }

    pub fn resolve_tag(
        &self,
        target: &OutboundTarget,
        default_outbound: &OutboundTarget,
        direct_tag: &str,
        block_tag: &str,
    ) -> String {
        match target {
            OutboundTarget::Direct => direct_tag.to_string(),
            OutboundTarget::Block => block_tag.to_string(),
            OutboundTarget::Node(id) => {
                if self.nodes.contains(id) {
                    node_tag(*id)
                } else {
                    direct_tag.to_string()
                }
            }
            OutboundTarget::Chain(id) => self
                .chain_last_hop
                .get(id)
                .map(|&last| chain_hop_tag(*id, last))
                .unwrap_or_else(|| direct_tag.to_string()),
            OutboundTarget::Group(gid) => {
                if self.groups.contains(gid) {
                    group_tag(*gid)
                } else {
                    direct_tag.to_string()
                }
            }
            OutboundTarget::DefaultOutbound => {
                if matches!(default_outbound, OutboundTarget::DefaultOutbound) {
                    direct_tag.to_string()
                } else {
                    self.resolve_tag(
                        default_outbound,
                        &OutboundTarget::Direct,
                        direct_tag,
                        block_tag,
                    )
                }
            }
        }
    }
}

/// Builds a reverse lookup table from internal compiler tags (`node-<uuid>`, `group-<uuid>`,
/// `chain-<uuid>-hop-<n>`, `cf-default`) to human-readable node, group, and chain names.
pub fn build_tag_label_map(bundle: &UnifiedIrBundle) -> HashMap<String, String> {
    let mut map = HashMap::with_capacity(
        bundle.nodes.len() + bundle.proxy_groups.len() + bundle.chains.len() * 2 + 6,
    );
    for node in &bundle.nodes {
        map.insert(node_tag(node.id), node.name.clone());
    }
    for group in &bundle.proxy_groups {
        map.insert(group_tag(group.id), group.name.clone());
    }
    for chain in &bundle.chains {
        for idx in 0..chain.hops.len() {
            let label = if idx + 1 == chain.hops.len() {
                chain.name.clone()
            } else {
                coreflow_ir::trf!("{} (跳 {})", "{} (hop {})", chain.name, idx + 1)
            };
            map.insert(chain_hop_tag(chain.id, idx), label);
        }
    }
    map.insert(
        SINGBOX_DEFAULT_SELECTOR.to_string(),
        coreflow_ir::i18n::tr("默认代理", "Default proxy").to_string(),
    );
    map.insert("direct".to_string(), "DIRECT".to_string());
    map.insert("DIRECT".to_string(), "DIRECT".to_string());
    map.insert("block".to_string(), "REJECT".to_string());
    map.insert("REJECT".to_string(), "REJECT".to_string());
    map
}

pub fn node_tag(id: coreflow_ir::NodeId) -> String {
    format!("node-{}", id.simple())
}

pub fn group_tag(id: coreflow_ir::GroupId) -> String {
    format!("group-{}", id.simple())
}

pub fn chain_hop_tag(chain_id: coreflow_ir::ChainId, hop_index: usize) -> String {
    format!("chain-{}-hop-{}", chain_id.simple(), hop_index)
}

/// Resolves a node's `dialer` (Mihomo `dialer-proxy`) to the compiled tag it must dial through, or
/// `None` when the target is missing, was not compiled, or would route the node through itself.
pub(crate) fn resolve_dialer_tag(
    node: &coreflow_ir::StandaloneNode,
    bundle: &UnifiedIrBundle,
    compiled_node_ids: &HashSet<NodeId>,
    resolved_group_nodes: &HashMap<GroupId, Vec<NodeId>>,
    available_group_ids: &HashSet<GroupId>,
) -> Option<String> {
    match node.dial_opts.dialer.as_ref()? {
        OutboundTarget::Node(nid) if *nid != node.id && compiled_node_ids.contains(nid) => {
            Some(node_tag(*nid))
        }
        OutboundTarget::Group(gid)
            if available_group_ids.contains(gid)
                && !resolved_group_nodes
                    .get(gid)
                    .is_some_and(|members| members.contains(&node.id)) =>
        {
            Some(group_tag(*gid))
        }
        OutboundTarget::Chain(cid) => bundle
            .chains
            .iter()
            .find(|c| c.id == *cid && !c.hops.is_empty() && !c.hops.contains(&node.id))
            .map(|c| chain_hop_tag(c.id, c.hops.len() - 1)),
        _ => None,
    }
}

/// Final-hop tags of the chains a group offers as members.
pub(crate) fn group_chain_member_tags(
    group: &coreflow_ir::ProxyGroup,
    bundle: &UnifiedIrBundle,
) -> Vec<String> {
    group
        .chains
        .iter()
        .filter_map(|cid| {
            bundle
                .chains
                .iter()
                .find(|c| c.id == *cid && !c.hops.is_empty())
        })
        .map(|c| chain_hop_tag(c.id, c.hops.len() - 1))
        .collect()
}

pub fn resolve_outbound_tag(
    target: &OutboundTarget,
    bundle: &UnifiedIrBundle,
    direct_tag: &str,
    block_tag: &str,
) -> String {
    match target {
        OutboundTarget::Direct => direct_tag.to_string(),
        OutboundTarget::Block => block_tag.to_string(),
        OutboundTarget::Node(id) => {
            if bundle.nodes.iter().any(|n| n.id == *id) {
                node_tag(*id)
            } else {
                direct_tag.to_string()
            }
        }
        OutboundTarget::Chain(id) => bundle
            .chains
            .iter()
            .find(|c| c.id == *id)
            .map(|c| chain_hop_tag(c.id, c.hops.len().saturating_sub(1)))
            .unwrap_or_else(|| direct_tag.to_string()),
        OutboundTarget::Group(gid) => {
            if bundle.proxy_groups.iter().any(|g| g.id == *gid) {
                group_tag(*gid)
            } else {
                direct_tag.to_string()
            }
        }
        OutboundTarget::DefaultOutbound => {
            if matches!(
                bundle.runtime.default_outbound,
                OutboundTarget::DefaultOutbound
            ) {
                direct_tag.to_string()
            } else {
                resolve_outbound_tag(
                    &bundle.runtime.default_outbound,
                    bundle,
                    direct_tag,
                    block_tag,
                )
            }
        }
    }
}
