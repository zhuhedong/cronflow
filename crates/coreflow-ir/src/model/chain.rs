use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{IrError, NodeId, Result, StandaloneNode};

pub type ChainId = Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyChain {
    pub id: ChainId,
    pub name: String,
    /// Ordered hops from entry relay to exit residential node: [entry_relay, ..., final_exit].
    pub hops: Vec<NodeId>,
    #[serde(default)]
    pub notes: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ProxyChain {
    pub fn new(name: impl Into<String>, hops: Vec<NodeId>) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::now_v7(),
            name: name.into(),
            hops,
            notes: String::new(),
            created_at: now,
            updated_at: now,
        }
    }

    /// Validates chain integrity as a strict DAG path:
    /// - must contain at least 2 hops
    /// - every referenced node must exist
    /// - no duplicate nodes, self-loops, or cycles
    pub fn validate(&self, nodes: &HashMap<NodeId, StandaloneNode>) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(IrError::InvalidChain("链式代理名称不能为空".to_string()));
        }
        if self.hops.len() < 2 {
            return Err(IrError::InvalidChain(
                "链式代理至少需要包含 2 个有序单机节点（入口中转 → 出口落地）".to_string(),
            ));
        }
        let mut seen = HashSet::with_capacity(self.hops.len());
        for (idx, hop_id) in self.hops.iter().enumerate() {
            if !nodes.contains_key(hop_id) {
                return Err(IrError::InvalidChain(format!(
                    "第 {} 跳引用的节点 {} 不存在",
                    idx + 1,
                    hop_id
                )));
            }
            if !seen.insert(*hop_id) {
                return Err(IrError::InvalidChain(format!(
                    "检测到重复节点或环路引用（节点 {} 在链路中出现多次）",
                    hop_id
                )));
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
                return Err(IrError::InvalidChain(format!(
                    "存在重复链 ID: {}",
                    chain.id
                )));
            }
            chain.validate(nodes)?;
        }
        Ok(())
    }
}
