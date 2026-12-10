pub mod inbound_mapper;
pub mod mihomo;
pub mod singbox;
pub mod xray;

use std::collections::HashMap;

use coreflow_ir::{CompatDiagnostic, CoreKind, OutboundTarget, UnifiedIrBundle};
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
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            control_api_secret: format!("cf-{}", uuid::Uuid::new_v4().simple()),
            outbound_interface: None,
            use_dynamic_inbound_mapping: false,
            dynamic_port_base: 24000,
            resolved_bundle_paths: HashMap::new(),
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
    artifact.diagnostics = diagnostics;
    Ok(artifact)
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
            if matches!(bundle.runtime.default_outbound, OutboundTarget::DefaultOutbound) {
                direct_tag.to_string()
            } else {
                resolve_outbound_tag(&bundle.runtime.default_outbound, bundle, direct_tag, block_tag)
            }
        }
    }
}
