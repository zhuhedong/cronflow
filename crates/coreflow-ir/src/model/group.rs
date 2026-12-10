use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{IrError, NodeId, OutboundTarget, Result, StandaloneNode};

pub type GroupId = Uuid;
pub type SubId = Uuid;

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
            Self::Select => "手动选择 (Select)",
            Self::UrlTest => "自动测速 (URL-Test)",
            Self::Fallback => "故障转移 (Fallback)",
            Self::LoadBalance => "负载均衡 (Load-Balance)",
            Self::Smart => "智能优选 (Smart)",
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
    #[serde(default)]
    pub members: Vec<NodeId>,
    /// Nested child policy groups (`proxy-groups` referencing other `proxy-groups`).
    #[serde(default)]
    pub sub_groups: Vec<GroupId>,
    #[serde(default)]
    pub include_direct: bool,
    #[serde(default)]
    pub include_reject: bool,
    /// Dynamic `include-all` matching across available nodes.
    #[serde(default)]
    pub include_all_nodes: bool,
    /// Optional regex matching node names (`filter` in Mihomo).
    #[serde(default)]
    pub filter_regex: Option<String>,
    /// Optional regex excluding node names (`exclude-filter` in Mihomo).
    #[serde(default)]
    pub exclude_regex: Option<String>,
    /// Smart group LightGBM weighting (`uselightgbm` in Mihomo Smart core).
    #[serde(default)]
    pub smart_lightgbm: bool,
    #[serde(default)]
    pub smart_collect_data: bool,
    #[serde(default)]
    pub smart_policy_priority: Option<String>,
    #[serde(default)]
    pub source_sub_id: Option<SubId>,
    #[serde(default = "default_group_test_url")]
    pub test_url: String,
    #[serde(default = "default_group_interval_secs")]
    pub interval_secs: u32,
    #[serde(default = "default_group_tolerance_ms")]
    pub tolerance_ms: u16,
    /// User-selected active target inside a `Select` policy group, persisted across reloads.
    #[serde(default)]
    pub selected: Option<OutboundTarget>,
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
            include_direct: false,
            include_reject: false,
            include_all_nodes: false,
            filter_regex: None,
            exclude_regex: None,
            smart_lightgbm: kind == ProxyGroupKind::Smart,
            smart_collect_data: false,
            smart_policy_priority: None,
            source_sub_id: None,
            test_url: default_group_test_url(),
            interval_secs: default_group_interval_secs(),
            tolerance_ms: default_group_tolerance_ms(),
            selected: None,
        }
    }

    /// Resolves the effective list of `NodeId`s matched by explicit `members` plus dynamic
    /// `include_all_nodes` / `filter_regex` / `exclude_regex`.
    pub fn resolve_matching_nodes(&self, all_nodes: &[StandaloneNode]) -> Vec<NodeId> {
        const MAX_REGEX_BYTES: usize = 256 * 1024;
        let compile_bounded = |raw: Option<&str>| -> (bool, Option<regex::Regex>) {
            let Some(pat) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
                return (false, None);
            };
            let built = regex::RegexBuilder::new(pat)
                .case_insensitive(true)
                .size_limit(MAX_REGEX_BYTES)
                .dfa_size_limit(MAX_REGEX_BYTES)
                .build()
                .ok();
            (true, built)
        };

        let (has_inc_pat, inc_re) = compile_bounded(self.filter_regex.as_deref());
        let (_has_exc_pat, exc_re) = compile_bounded(self.exclude_regex.as_deref());

        let name_map: HashMap<NodeId, &str> =
            all_nodes.iter().map(|n| (n.id, n.name.as_str())).collect();

        let mut out: Vec<NodeId> = Vec::new();
        let mut seen: HashSet<NodeId> = HashSet::new();
        for mid in &self.members {
            if let Some(&nm) = name_map.get(mid) {
                let exc_hit = exc_re.as_ref().is_some_and(|r| r.is_match(nm));
                if !exc_hit && seen.insert(*mid) {
                    out.push(*mid);
                }
            }
        }

        // Fail closed if `filter_regex` was provided but failed to compile (e.g., unsupported PCRE lookaround)
        if has_inc_pat && inc_re.is_none() {
            return out;
        }

        if self.include_all_nodes || inc_re.is_some() {
            for node in all_nodes {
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
                return Err(IrError::InvalidChain(format!(
                    "策略组「{}」存在重复 ID ({})",
                    g.name, g.id
                )));
            }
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
                let children = map.get(&current_gid).map(|gr| gr.sub_groups.as_slice()).unwrap_or(&[]);
                if *idx < children.len() {
                    let child = children[*idx];
                    *idx += 1;
                    if child == current_gid {
                        let name = map
                            .get(&current_gid)
                            .map(|gr| gr.name.as_str())
                            .unwrap_or("未知策略组");
                        return Err(IrError::InvalidChain(format!(
                            "策略组「{name}」不能嵌套引用自身"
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
                                .unwrap_or("未知策略组");
                            return Err(IrError::InvalidChain(format!(
                                "嵌套策略组「{name}」存在循环引用"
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
            Self::FullTopology => "完整拓扑 (节点+策略组+分流规则)",
            Self::NodesOnly => "仅提取节点",
        }
    }
}

/// Built-in Sub-Store node transformation, filtering, flag injection, and deduplication pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubStorePipeline {
    #[serde(default = "default_sub_enabled")]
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
    #[serde(default = "default_sub_enabled")]
    pub auto_region_flag: bool,
    #[serde(default)]
    pub name_prefix: String,
    #[serde(default)]
    pub name_suffix: String,
    /// Deduplicate nodes sharing identical `(server, port, protocol)` and disambiguate duplicate titles.
    #[serde(default = "default_sub_enabled")]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default)]
    pub profile_override_yaml: String,
    #[serde(default)]
    pub profile_override_script: String,
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub total_bytes: Option<u64>,
    #[serde(default)]
    pub expire_unix: Option<i64>,
    #[serde(default)]
    pub node_ids: Vec<NodeId>,
    #[serde(default)]
    pub group_ids: Vec<GroupId>,
    #[serde(default)]
    pub rule_ids: Vec<Uuid>,
    #[serde(default)]
    pub provider_names: Vec<String>,
    #[serde(default = "default_sub_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
}

fn default_sub_user_agent() -> String {
    "clash.meta/1.19.0 (CoreFlow/0.2; Mihomo)".to_string()
}

fn default_sub_update_interval_mins() -> u32 {
    360
}

fn default_sub_enabled() -> bool {
    true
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
