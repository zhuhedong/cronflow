use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::model::{default_true, is_false, is_true};
use crate::{IrError, NodeId, OutboundTarget, Result, StandaloneNode};

pub type GroupId = Uuid;
pub type SubId = Uuid;

const MAX_GROUP_REGEX_BYTES: usize = 256 * 1024;

#[derive(Default)]
struct CachedRegexSlot(Mutex<Option<(String, Option<regex::Regex>)>>);

impl Clone for CachedRegexSlot {
    fn clone(&self) -> Self {
        Self(Mutex::new(self.0.lock().clone()))
    }
}

impl PartialEq for CachedRegexSlot {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for CachedRegexSlot {}

impl std::fmt::Debug for CachedRegexSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CachedRegexSlot")
    }
}

impl CachedRegexSlot {
    fn resolve(&self, raw: Option<&str>) -> (bool, Option<regex::Regex>) {
        let Some(pat) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return (false, None);
        };
        let mut guard = self.0.lock();
        if let Some((cached_pat, cached_re)) = guard.as_ref()
            && cached_pat == pat
        {
            return (true, cached_re.clone());
        }
        let built = regex::RegexBuilder::new(pat)
            .case_insensitive(true)
            .size_limit(MAX_GROUP_REGEX_BYTES)
            .dfa_size_limit(MAX_GROUP_REGEX_BYTES)
            .build()
            .ok();
        *guard = Some((pat.to_string(), built.clone()));
        (true, built)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProxyGroupKind {
    #[default]
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
    Smart,
}

impl ProxyGroupKind {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Select => crate::i18n::tr("手动选择 (Select)", "Select"),
            Self::UrlTest => crate::i18n::tr("自动测速 (URL-Test)", "URL-Test"),
            Self::Fallback => crate::i18n::tr("故障转移 (Fallback)", "Fallback"),
            Self::LoadBalance => crate::i18n::tr("负载均衡 (Load-Balance)", "Load-Balance"),
            Self::Smart => crate::i18n::tr("智能优选 (Smart)", "Smart"),
        }
    }

    pub const fn all() -> [ProxyGroupKind; 5] {
        [
            Self::Select,
            Self::UrlTest,
            Self::Fallback,
            Self::LoadBalance,
            Self::Smart,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyGroup {
    pub id: GroupId,
    pub name: String,
    #[serde(default)]
    pub kind: ProxyGroupKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<NodeId>,
    /// Nested child policy groups (`proxy-groups` referencing other `proxy-groups`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sub_groups: Vec<GroupId>,
    /// Multi-hop chains offered as members (Clash `relay` groups referenced from other groups).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chains: Vec<crate::ChainId>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub include_direct: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub include_reject: bool,
    /// Exact Clash `proxies:` member order (`Direct`, `Block`, `Group(gid)`, `Chain(cid)`, `Node(nid)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ordered_entries: Vec<OutboundTarget>,
    /// Dynamic `include-all` matching across available nodes.
    #[serde(default, skip_serializing_if = "is_false")]
    pub include_all_nodes: bool,
    /// Optional regex matching node names (`filter` in Mihomo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_regex: Option<String>,
    /// Optional regex excluding node names (`exclude-filter` in Mihomo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_regex: Option<String>,
    /// Load-balancing strategy (`consistent-hashing`, `round-robin`, `sticky-sessions`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_balance_strategy: Option<String>,
    /// Smart group LightGBM weighting (`uselightgbm` in Mihomo Smart core).
    #[serde(default, skip_serializing_if = "is_false")]
    pub smart_lightgbm: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub smart_collect_data: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart_policy_priority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sub_id: Option<SubId>,
    #[serde(default = "default_group_test_url")]
    pub test_url: String,
    #[serde(default = "default_group_interval_secs")]
    pub interval_secs: u32,
    #[serde(default = "default_group_tolerance_ms")]
    pub tolerance_ms: u16,
    /// User-selected active target inside a `Select` policy group, persisted across reloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<OutboundTarget>,
    #[serde(skip)]
    inc_regex_cache: CachedRegexSlot,
    #[serde(skip)]
    exc_regex_cache: CachedRegexSlot,
}

fn default_group_test_url() -> String {
    "https://www.gstatic.com/generate_204".to_string()
}

fn default_group_interval_secs() -> u32 {
    300
}

fn default_group_tolerance_ms() -> u16 {
    50
}

impl ProxyGroup {
    pub fn new(name: impl Into<String>, kind: ProxyGroupKind, members: Vec<NodeId>) -> Self {
        Self {
            id: Uuid::now_v7(),
            name: name.into(),
            kind,
            members,
            sub_groups: Vec::new(),
            chains: Vec::new(),
            include_direct: false,
            include_reject: false,
            ordered_entries: Vec::new(),
            include_all_nodes: false,
            filter_regex: None,
            exclude_regex: None,
            load_balance_strategy: None,
            smart_lightgbm: kind == ProxyGroupKind::Smart,
            smart_collect_data: false,
            smart_policy_priority: None,
            source_sub_id: None,
            test_url: default_group_test_url(),
            interval_secs: default_group_interval_secs(),
            tolerance_ms: default_group_tolerance_ms(),
            selected: None,
            inc_regex_cache: CachedRegexSlot::default(),
            exc_regex_cache: CachedRegexSlot::default(),
        }
    }

    /// Reconciles `ordered_entries` against the group's current `members`, `sub_groups`,
    /// `chains`, `include_direct`, and `include_reject` fields so Clash `proxies:` order
    /// (such as `[DIRECT, 🚀 节点选择]`, `[REJECT, DIRECT]`, or `[Node, SubGroup]`) is preserved.
    ///
    /// On legacy rows where `ordered_entries` is empty, if `include_reject && include_direct`
    /// and `members`, `sub_groups`, and `chains` are all empty, `Block` is emitted before `Direct`
    /// so reject-first adblock groups (`[REJECT, DIRECT]`) retain their blocking default.
    pub fn effective_ordered_entries(&self) -> Vec<OutboundTarget> {
        let member_set: HashSet<NodeId> = self.members.iter().copied().collect();
        let sub_group_set: HashSet<GroupId> = self
            .sub_groups
            .iter()
            .copied()
            .filter(|&gid| gid != self.id)
            .collect();
        let chain_set: HashSet<crate::ChainId> = self.chains.iter().copied().collect();

        let is_valid = |entry: &OutboundTarget| -> bool {
            match entry {
                OutboundTarget::Direct => self.include_direct,
                OutboundTarget::Block => self.include_reject,
                OutboundTarget::Group(gid) => sub_group_set.contains(gid),
                OutboundTarget::Chain(cid) => chain_set.contains(cid),
                OutboundTarget::Node(nid) => member_set.contains(nid),
                OutboundTarget::DefaultOutbound => false,
            }
        };

        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for entry in &self.ordered_entries {
            if is_valid(entry) && seen.insert(entry.clone()) {
                out.push(entry.clone());
            }
        }

        let legacy_reject_before_direct = self.ordered_entries.is_empty()
            && self.include_reject
            && self.include_direct
            && self.members.is_empty()
            && self.sub_groups.is_empty()
            && self.chains.is_empty();

        for &gid in &self.sub_groups {
            if gid != self.id && seen.insert(OutboundTarget::Group(gid)) {
                out.push(OutboundTarget::Group(gid));
            }
        }
        for &nid in &self.members {
            if seen.insert(OutboundTarget::Node(nid)) {
                out.push(OutboundTarget::Node(nid));
            }
        }
        for &cid in &self.chains {
            if seen.insert(OutboundTarget::Chain(cid)) {
                out.push(OutboundTarget::Chain(cid));
            }
        }

        if legacy_reject_before_direct {
            if seen.insert(OutboundTarget::Block) {
                out.push(OutboundTarget::Block);
            }
            if seen.insert(OutboundTarget::Direct) {
                out.push(OutboundTarget::Direct);
            }
        } else {
            if self.include_direct && seen.insert(OutboundTarget::Direct) {
                out.push(OutboundTarget::Direct);
            }
            if self.include_reject && seen.insert(OutboundTarget::Block) {
                out.push(OutboundTarget::Block);
            }
        }

        out
    }

    /// Resolves the effective list of `NodeId`s matched by explicit `members` plus dynamic
    /// `include_all_nodes` / `filter_regex` / `exclude_regex`.
    pub fn resolve_matching_nodes(&self, all_nodes: &[StandaloneNode]) -> Vec<NodeId> {
        let name_index: HashMap<NodeId, &str> =
            all_nodes.iter().map(|n| (n.id, n.name.as_str())).collect();
        self.resolve_matching_nodes_with_index(all_nodes, &name_index)
    }

    /// Resolves matching `NodeId`s using a prebuilt `NodeId -> &str` name index to avoid `O(G * N)`
    /// map rebuilds when evaluating many groups in a single pass.
    pub fn resolve_matching_nodes_with_index(
        &self,
        all_nodes: &[StandaloneNode],
        name_index: &HashMap<NodeId, &str>,
    ) -> Vec<NodeId> {
        let (has_inc_pat, inc_re) = self.inc_regex_cache.resolve(self.filter_regex.as_deref());
        let (_has_exc_pat, exc_re) = self.exc_regex_cache.resolve(self.exclude_regex.as_deref());

        let mut out: Vec<NodeId> = Vec::new();
        let mut seen: HashSet<NodeId> = HashSet::new();

        // When `include_all_nodes` is false and explicit `members` are present, apply both
        // `filter_regex` and `exclude_regex` strictly to `self.members` without scanning global `all_nodes`.
        // When `include_all_nodes` is true, `self.members` may hold pre-materialized members from
        // before Sub-Store renaming/flagging, so preserve them unless excluded by `exclude_regex`.
        let filter_explicit_by_inc = !self.include_all_nodes && !self.members.is_empty();
        if filter_explicit_by_inc && has_inc_pat && inc_re.is_none() {
            return out;
        }

        for mid in &self.members {
            if let Some(&nm) = name_index.get(mid) {
                let inc_ok =
                    !filter_explicit_by_inc || inc_re.as_ref().is_none_or(|r| r.is_match(nm));
                let exc_hit = exc_re.as_ref().is_some_and(|r| r.is_match(nm));
                if inc_ok && !exc_hit && seen.insert(*mid) {
                    out.push(*mid);
                }
            }
        }

        let scan_all = self.include_all_nodes
            || (self.members.is_empty() && self.sub_groups.is_empty() && has_inc_pat);

        // Fail closed if `filter_regex` was provided for dynamic scanning but failed to compile.
        if scan_all && has_inc_pat && inc_re.is_none() {
            return out;
        }

        if scan_all {
            for node in all_nodes {
                if let Some(group_sub_id) = self.source_sub_id
                    && node.source_sub_id != Some(group_sub_id)
                {
                    continue;
                }
                let inc_ok = inc_re.as_ref().is_none_or(|r| r.is_match(&node.name));
                let exc_hit = exc_re.as_ref().is_some_and(|r| r.is_match(&node.name));
                if inc_ok && !exc_hit && seen.insert(node.id) {
                    out.push(node.id);
                }
            }
        }

        out
    }

    /// Validates that nested `sub_groups` form a valid DAG without cycles or duplicate IDs
    /// using an iterative DFS (immune to stack overflow on deeply nested untrusted input).
    pub fn validate_dag(groups: &[ProxyGroup]) -> Result<()> {
        let mut map: HashMap<GroupId, &ProxyGroup> = HashMap::with_capacity(groups.len());
        for g in groups {
            if map.insert(g.id, g).is_some() {
                return Err(IrError::InvalidChain(crate::trf!(
                    "策略组「{}」存在重复 ID ({})",
                    "Group \"{}\" has a duplicate ID ({})",
                    g.name,
                    g.id
                )));
            }
        }

        let mut children_map: HashMap<GroupId, Vec<GroupId>> = HashMap::with_capacity(groups.len());
        for g in groups {
            let mut kids = g.sub_groups.clone();
            for entry in &g.ordered_entries {
                if let OutboundTarget::Group(gid) = entry
                    && !kids.contains(gid)
                {
                    kids.push(*gid);
                }
            }
            children_map.insert(g.id, kids);
        }

        // 0 = unvisited, 1 = visiting (on active stack), 2 = done
        let mut state: HashMap<GroupId, u8> = HashMap::with_capacity(groups.len());
        for g in groups {
            if state.get(&g.id).copied().unwrap_or(0) != 0 {
                continue;
            }
            let mut stack: Vec<(GroupId, usize)> = vec![(g.id, 0)];
            state.insert(g.id, 1);

            while let Some((gid, idx)) = stack.last_mut() {
                let current_gid = *gid;
                let children = children_map
                    .get(&current_gid)
                    .map(|v| v.as_slice())
                    .unwrap_or(&[]);
                if *idx < children.len() {
                    let child = children[*idx];
                    *idx += 1;
                    if child == current_gid {
                        let name = map
                            .get(&current_gid)
                            .map(|gr| gr.name.as_str())
                            .unwrap_or(crate::i18n::tr("未知策略组", "unknown group"));
                        return Err(IrError::InvalidChain(crate::trf!(
                            "策略组「{name}」不能嵌套引用自身",
                            "Group \"{name}\" cannot contain itself"
                        )));
                    }
                    if !map.contains_key(&child) {
                        continue;
                    }
                    match state.get(&child).copied().unwrap_or(0) {
                        1 => {
                            let name = map
                                .get(&child)
                                .map(|gr| gr.name.as_str())
                                .unwrap_or(crate::i18n::tr("未知策略组", "unknown group"));
                            return Err(IrError::InvalidChain(crate::trf!(
                                "嵌套策略组「{name}」存在循环引用",
                                "Nested group \"{name}\" has a reference cycle"
                            )));
                        }
                        0 => {
                            state.insert(child, 1);
                            stack.push((child, 0));
                        }
                        _ => {}
                    }
                } else {
                    state.insert(current_gid, 2);
                    stack.pop();
                }
            }
        }
        Ok(())
    }
}

/// Controls whether fetching a subscription imports its full routing topology or only proxy nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionImportMode {
    /// Losslessly imports `proxies`, `proxy-groups` (including nested & Smart), `rule-providers`, and `rules`.
    #[default]
    FullTopology,
    /// Extracts only proxy nodes so user rules/groups stay untouched.
    NodesOnly,
}

impl SubscriptionImportMode {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::FullTopology => crate::i18n::tr(
                "完整拓扑 (节点+策略组+分流规则)",
                "Full topology (nodes + groups + rules)",
            ),
            Self::NodesOnly => crate::i18n::tr("仅提取节点", "Nodes only"),
        }
    }
}

/// Built-in Sub-Store node transformation, filtering, flag injection, and deduplication pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubStorePipeline {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Regex of node names to keep (empty = keep all).
    #[serde(default)]
    pub include_regex: String,
    /// Regex of node names to drop (e.g. `到期|剩余流量|官网|套餐`).
    #[serde(default = "default_substore_exclude")]
    pub exclude_regex: String,
    /// Regex pattern for renaming node titles.
    #[serde(default)]
    pub rename_pattern: String,
    /// Replacement string (`$1`, etc.) for `rename_pattern`.
    #[serde(default)]
    pub rename_replacement: String,
    /// Automatically prepend regional flag emoji (`🇭🇰`, `🇯🇵`, `🇺🇸`, `🇸🇬`, etc.) when missing.
    #[serde(default = "default_true")]
    pub auto_region_flag: bool,
    #[serde(default)]
    pub name_prefix: String,
    #[serde(default)]
    pub name_suffix: String,
    /// Deduplicate nodes sharing identical `(server, port, protocol, dial_opts)` and disambiguate duplicate titles.
    #[serde(default = "default_true")]
    pub deduplicate: bool,
}

fn default_substore_exclude() -> String {
    "剩余流量|套餐到期|距离下次重置|官网|群组|公告".to_string()
}

impl Default for SubStorePipeline {
    fn default() -> Self {
        Self {
            enabled: true,
            include_regex: String::new(),
            exclude_regex: default_substore_exclude(),
            rename_pattern: String::new(),
            rename_replacement: String::new(),
            auto_region_flag: true,
            name_prefix: String::new(),
            name_suffix: String::new(),
            deduplicate: true,
        }
    }
}

impl SubStorePipeline {
    /// Validates `include_regex`, `exclude_regex`, and `rename_pattern` against Rust's bounded regex engine
    /// so invalid syntax or unsupported PCRE lookaround is reported instead of silently failing open.
    pub fn validate_regexes(&self) -> Result<()> {
        for (label, pat, case_i) in [
            (
                crate::i18n::tr(
                    "Sub-Store 保留正则 (include_regex)",
                    "Sub-Store include regex (include_regex)",
                ),
                self.include_regex.trim(),
                true,
            ),
            (
                crate::i18n::tr(
                    "Sub-Store 排除正则 (exclude_regex)",
                    "Sub-Store exclude regex (exclude_regex)",
                ),
                self.exclude_regex.trim(),
                true,
            ),
            (
                crate::i18n::tr(
                    "Sub-Store 重命名正则 (rename_pattern)",
                    "Sub-Store rename regex (rename_pattern)",
                ),
                self.rename_pattern.trim(),
                false,
            ),
        ] {
            if pat.is_empty() {
                continue;
            }
            regex::RegexBuilder::new(pat)
                .case_insensitive(case_i)
                .size_limit(MAX_GROUP_REGEX_BYTES)
                .dfa_size_limit(MAX_GROUP_REGEX_BYTES)
                .build()
                .map_err(|e| {
                    IrError::InvalidShareLink(crate::trf!(
                        "{label} 语法无效: {e}",
                        "{label} is invalid: {e}"
                    ))
                })?;
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionProfile {
    pub id: SubId,
    pub name: String,
    pub url: String,
    #[serde(default = "default_sub_user_agent")]
    pub user_agent: String,
    #[serde(default = "default_sub_update_interval_mins")]
    pub update_interval_mins: u32,
    #[serde(default)]
    pub import_mode: SubscriptionImportMode,
    #[serde(default)]
    pub pipeline: SubStorePipeline,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile_override_yaml: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile_override_script: String,
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_ids: Vec<NodeId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_ids: Vec<GroupId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_ids: Vec<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provider_names: Vec<String>,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for SubscriptionProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubscriptionProfile")
            .field("id", &self.id)
            .field("name", &self.name)
            .field(
                "url",
                &if self.url.is_empty() {
                    ""
                } else {
                    "[REDACTED_URL]"
                },
            )
            .field("user_agent", &self.user_agent)
            .field("update_interval_mins", &self.update_interval_mins)
            .field("import_mode", &self.import_mode)
            .field("enabled", &self.enabled)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl Drop for SubscriptionProfile {
    fn drop(&mut self) {
        self.url.zeroize();
    }
}

fn default_sub_user_agent() -> String {
    "clash.meta/1.19.0 (CoreFlow/0.2; Mihomo)".to_string()
}

fn default_sub_update_interval_mins() -> u32 {
    360
}

impl SubscriptionProfile {
    pub fn new(name: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            id: Uuid::now_v7(),
            name: name.into(),
            url: url.into(),
            user_agent: default_sub_user_agent(),
            update_interval_mins: default_sub_update_interval_mins(),
            import_mode: SubscriptionImportMode::FullTopology,
            pipeline: SubStorePipeline::default(),
            profile_override_yaml: String::new(),
            profile_override_script: String::new(),
            upload_bytes: 0,
            download_bytes: 0,
            total_bytes: None,
            expire_unix: None,
            node_ids: Vec::new(),
            group_ids: Vec::new(),
            rule_ids: Vec::new(),
            provider_names: Vec::new(),
            enabled: true,
            updated_at: None,
        }
    }
}
