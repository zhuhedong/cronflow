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
    pub hops: Vec<NodeId>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// Subscription that generated this chain (Clash `relay` group), replaced on re-sync.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sub_id: Option<crate::SubId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn node_requires_udp_dial(node: &StandaloneNode) -> bool {
    match &node.protocol {
        ProtocolConfig::Hysteria2(_)
        | ProtocolConfig::Hysteria(_)
        | ProtocolConfig::TuicV5(_)
        | ProtocolConfig::WireGuard(_) => true,
        ProtocolConfig::Mieru(cfg) => cfg.transport.trim().eq_ignore_ascii_case("UDP"),
        _ => false,
    }
}

fn node_is_tcp_only_relay(node: &StandaloneNode) -> bool {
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
            notes: String::new(),
            source_sub_id: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Validates chain integrity as a strict DAG path:
    /// - must contain at least 2 hops
    /// - every referenced node must exist
    /// - no duplicate nodes, self-loops, or cycles
    /// - adjacent hops must be transport-compatible (cannot dial UDP/QUIC over TCP-only HTTP/SSH relay)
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
        if self.hops.len() < 2 {
            return Err(IrError::InvalidChain(
                crate::i18n::tr(
                    "链式代理至少需要包含 2 个有序单机节点（入口中转 → 出口落地）",
                    "A proxy chain needs at least 2 ordered nodes (entry relay -> exit)",
                )
                .to_string(),
            ));
        }
        let mut seen = HashSet::with_capacity(self.hops.len());
        let mut prev_node: Option<&StandaloneNode> = None;

        for (idx, hop_id) in self.hops.iter().enumerate() {
            let Some(cur_node) = lookup(hop_id) else {
                return Err(IrError::InvalidChain(crate::trf!(
                    "第 {} 跳引用的节点 {} 不存在",
                    "Hop {} references node {}, which does not exist",
                    idx + 1,
                    hop_id
                )));
            };
            if !seen.insert(*hop_id) {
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
