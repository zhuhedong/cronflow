use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{IrError, NodeId, ProtocolConfig, ProtocolKind, Result, StandaloneNode};

pub type ChainId = Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyChain {
    pub id: ChainId,
    pub name: String,
    /// Ordered hops from entry relay to exit residential node: [entry_relay, ..., final_exit].
    #[serde(default)]
    pub hops: Vec<NodeId>,
    /// Generalized hop sequence (`Node(id)` or `Group(gid)`) for Clash `relay` chains referencing policy groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hop_targets: Vec<crate::OutboundTarget>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// Subscription that generated this chain (Clash `relay` group), replaced on re-sync.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sub_id: Option<crate::SubId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub fn node_requires_udp_dial(node: &StandaloneNode) -> bool {
    match &node.protocol {
        ProtocolConfig::Hysteria2(_)
        | ProtocolConfig::Hysteria(_)
        | ProtocolConfig::TuicV5(_)
        | ProtocolConfig::WireGuard(_) => true,
        ProtocolConfig::Mieru(cfg) => cfg.transport.trim().eq_ignore_ascii_case("UDP"),
        _ => false,
    }
}

pub fn node_is_tcp_only_relay(node: &StandaloneNode) -> bool {
    matches!(
        node.protocol_kind(),
        ProtocolKind::HttpProxy | ProtocolKind::Ssh
    )
}

impl ProxyChain {
    pub fn new(name: impl Into<String>, hops: Vec<NodeId>) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::now_v7(),
            name: name.into(),
            hops,
            hop_targets: Vec::new(),
            notes: String::new(),
            source_sub_id: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Creates a `ProxyChain` from generalized hop targets (`Node` or `Group`).
    /// Populates `hops` when all targets are nodes, and `hop_targets` when any target is a group.
    pub fn new_with_targets(name: impl Into<String>, targets: Vec<crate::OutboundTarget>) -> Self {
        let all_nodes: Option<Vec<NodeId>> = targets
            .iter()
            .map(|t| match t {
                crate::OutboundTarget::Node(nid) => Some(*nid),
                _ => None,
            })
            .collect();
        let now = Utc::now();
        match all_nodes {
            Some(hops) => Self {
                id: Uuid::now_v7(),
                name: name.into(),
                hops,
                hop_targets: Vec::new(),
                notes: String::new(),
                source_sub_id: None,
                created_at: now,
                updated_at: now,
            },
            None => Self {
                id: Uuid::now_v7(),
                name: name.into(),
                hops: Vec::new(),
                hop_targets: targets,
                notes: String::new(),
                source_sub_id: None,
                created_at: now,
                updated_at: now,
            },
        }
    }

    /// Returns the ordered hop targets (`Node` / `Group`) for this chain, seamlessly bridging
    /// pure-node `hops` chains and generalized `[Group/Node, ...]` `hop_targets` chains.
    pub fn effective_hop_targets(&self) -> Vec<crate::OutboundTarget> {
        if !self.hop_targets.is_empty() && self.hops.is_empty() {
            self.hop_targets.clone()
        } else if !self.hops.is_empty() {
            self.hops
                .iter()
                .copied()
                .map(crate::OutboundTarget::Node)
                .collect()
        } else {
            self.hop_targets.clone()
        }
    }

    pub fn hop_len(&self) -> usize {
        if !self.hop_targets.is_empty() && self.hops.is_empty() {
            self.hop_targets.len()
        } else {
            self.hops.len().max(self.hop_targets.len())
        }
    }

    pub fn referenced_node_ids(&self) -> Vec<NodeId> {
        let mut out = Vec::new();
        for nid in &self.hops {
            if !out.contains(nid) {
                out.push(*nid);
            }
        }
        for t in &self.hop_targets {
            if let crate::OutboundTarget::Node(nid) = t
                && !out.contains(nid)
            {
                out.push(*nid);
            }
        }
        out
    }

    pub fn referenced_group_ids(&self) -> Vec<crate::GroupId> {
        let mut out = Vec::new();
        for t in &self.hop_targets {
            if let crate::OutboundTarget::Group(gid) = t
                && !out.contains(gid)
            {
                out.push(*gid);
            }
        }
        out
    }

    pub fn contains_node(&self, nid: &NodeId) -> bool {
        self.hops.contains(nid)
            || self
                .hop_targets
                .iter()
                .any(|t| matches!(t, crate::OutboundTarget::Node(id) if id == nid))
    }

    /// Validates chain integrity as a strict DAG path:
    /// - must contain at least 2 hops
    /// - every referenced node must exist
    /// - no duplicate nodes/groups, self-loops, or cycles
    /// - adjacent node hops must be transport-compatible (cannot dial UDP/QUIC over TCP-only HTTP/SSH relay)
    pub fn validate(&self, nodes: &HashMap<NodeId, StandaloneNode>) -> Result<()> {
        self.validate_with(|id| nodes.get(id))
    }

    /// Validates chain integrity against borrowed node references without cloning `StandaloneNode`s.
    pub fn validate_ref(&self, nodes: &HashMap<NodeId, &StandaloneNode>) -> Result<()> {
        self.validate_with(|id| nodes.get(id).copied())
    }

    fn validate_with<'a, F>(&self, lookup: F) -> Result<()>
    where
        F: Fn(&NodeId) -> Option<&'a StandaloneNode>,
    {
        if self.name.trim().is_empty() {
            return Err(IrError::InvalidChain(
                crate::i18n::tr(
                    "链式代理名称不能为空",
                    "The proxy chain name must not be empty",
                )
                .to_string(),
            ));
        }
        let targets = self.effective_hop_targets();
        if targets.len() < 2 {
            return Err(IrError::InvalidChain(
                crate::i18n::tr(
                    "链式代理至少需要包含 2 个有序单机节点（入口中转 → 出口落地）",
                    "A proxy chain needs at least 2 ordered nodes (entry relay -> exit)",
                )
                .to_string(),
            ));
        }
        let mut seen_nodes = HashSet::with_capacity(targets.len());
        let mut seen_groups = HashSet::new();
        let mut prev_node: Option<&StandaloneNode> = None;

        for (idx, hop_target) in targets.iter().enumerate() {
            match hop_target {
                crate::OutboundTarget::Node(hop_id) => {
                    let Some(cur_node) = lookup(hop_id) else {
                        return Err(IrError::InvalidChain(crate::trf!(
                            "第 {} 跳引用的节点 {} 不存在",
                            "Hop {} references node {}, which does not exist",
                            idx + 1,
                            hop_id
                        )));
                    };
                    if !seen_nodes.insert(*hop_id) {
                        return Err(IrError::InvalidChain(crate::trf!(
                            "检测到重复节点或环路引用（节点 {} 在链路中出现多次）",
                            "Duplicate node or loop detected (node {} appears more than once in the chain)",
                            hop_id
                        )));
                    }
                    if let Some(prev) = prev_node
                        && node_is_tcp_only_relay(prev)
                        && node_requires_udp_dial(cur_node)
                    {
                        return Err(IrError::InvalidChain(crate::trf!(
                            "第 {} 跳「{}」({}) 仅支持 TCP 转发，无法承载第 {} 跳「{}」({}) 所需的 UDP/QUIC 协议",
                            "Hop {} \"{}\" ({}) only forwards TCP and cannot carry the UDP/QUIC needed by hop {} \"{}\" ({})",
                            idx,
                            prev.name,
                            prev.protocol_kind().display_name(),
                            idx + 1,
                            cur_node.name,
                            cur_node.protocol_kind().display_name()
                        )));
                    }
                    prev_node = Some(cur_node);
                }
                crate::OutboundTarget::Group(gid) => {
                    if !seen_groups.insert(*gid) {
                        return Err(IrError::InvalidChain(crate::trf!(
                            "检测到重复策略组引用（策略组 {} 在链路中出现多次）",
                            "Duplicate group detected (group {} appears more than once in the chain)",
                            gid
                        )));
                    }
                    prev_node = None;
                }
                _ => {
                    return Err(IrError::InvalidChain(crate::trf!(
                        "第 {} 跳包含不支持的出口类型（仅允许节点或策略组）",
                        "Hop {} uses an unsupported target kind (only nodes or groups are allowed)",
                        idx + 1
                    )));
                }
            }
        }
        Ok(())
    }

    /// Validates all chains collectively (defends against any cross-chain or node deletion inconsistency).
    pub fn validate_all(
        chains: &[ProxyChain],
        nodes: &HashMap<NodeId, StandaloneNode>,
    ) -> Result<()> {
        let mut ids = HashSet::with_capacity(chains.len());
        for chain in chains {
            if !ids.insert(chain.id) {
                return Err(IrError::InvalidChain(crate::trf!(
                    "存在重复链 ID: {}",
                    "Duplicate chain ID: {}",
                    chain.id
                )));
            }
            chain.validate(nodes)?;
        }
        Ok(())
    }

    /// Validates all chains collectively using borrowed `StandaloneNode` references.
    pub fn validate_all_ref(
        chains: &[ProxyChain],
        nodes: &HashMap<NodeId, &StandaloneNode>,
    ) -> Result<()> {
        let mut ids = HashSet::with_capacity(chains.len());
        for chain in chains {
            if !ids.insert(chain.id) {
                return Err(IrError::InvalidChain(crate::trf!(
                    "存在重复链 ID: {}",
                    "Duplicate chain ID: {}",
                    chain.id
                )));
            }
            chain.validate_ref(nodes)?;
        }
        Ok(())
    }
}
