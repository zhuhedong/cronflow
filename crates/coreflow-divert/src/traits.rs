use async_trait::async_trait;
use coreflow_ir::{AppRule, EngineMode, OutboundTarget};
use serde::{Deserialize, Serialize};

use crate::Result;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledRoute {
    pub dest_cidr: String,
    pub is_ipv6: bool,
    pub via_interface: Option<String>,
    pub via_gateway: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterceptorCapabilities {
    pub mode: EngineMode,
    pub requires_root: bool,
    pub supports_bundle_id: bool,
    pub supports_process_matching: bool,
    pub creates_virtual_nic: bool,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetPortEntry {
    pub target: OutboundTarget,
    pub listen_addr: String,
    pub listen_port: u16,
    pub socks_user: String,
    pub socks_pass: String,
    pub outbound_label: String,
}

impl TargetPortEntry {
    /// Creates a sentinel `DefaultOutbound` entry indicating that unmatched traffic (or rules
    /// targeting `DefaultOutbound`) must fail closed with `FlowAction::Block`.
    pub fn block_default() -> Self {
        Self {
            target: OutboundTarget::DefaultOutbound,
            listen_addr: String::new(),
            listen_port: 0,
            socks_user: String::new(),
            socks_pass: String::new(),
            outbound_label: "REJECT".to_string(),
        }
    }

    /// Creates a sentinel `DefaultOutbound` entry indicating that unmatched traffic (or rules
    /// targeting `DefaultOutbound`) should route directly (`FlowAction::Direct`).
    pub fn direct_default() -> Self {
        Self {
            target: OutboundTarget::DefaultOutbound,
            listen_addr: String::new(),
            listen_port: 0,
            socks_user: String::new(),
            socks_pass: String::new(),
            outbound_label: "DIRECT".to_string(),
        }
    }

    /// Returns `true` when this entry represents a drop/reject outbound rather than a SOCKS5 listener.
    pub fn is_block_entry(&self) -> bool {
        if self.target == OutboundTarget::Block {
            return true;
        }
        let label = self.outbound_label.trim();
        if label.eq_ignore_ascii_case("reject")
            || label.eq_ignore_ascii_case("reject-drop")
            || label.eq_ignore_ascii_case("block")
            || label.eq_ignore_ascii_case("blackhole")
        {
            return true;
        }
        self.listen_port == 0 && !label.is_empty() && !label.eq_ignore_ascii_case("direct")
    }

    /// Returns `true` when this entry represents a direct bypass rather than a SOCKS5 listener.
    pub fn is_direct_entry(&self) -> bool {
        if self.target == OutboundTarget::Direct {
            return true;
        }
        let label = self.outbound_label.trim();
        self.listen_port == 0 && (label.is_empty() || label.eq_ignore_ascii_case("direct"))
    }

    /// Returns `true` when this entry carries a valid local SOCKS5 listener address and port.
    pub fn has_socks5_endpoint(&self) -> bool {
        !self.is_block_entry()
            && !self.is_direct_entry()
            && self.listen_port > 0
            && !self.listen_addr.trim().is_empty()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptionPlan {
    pub mode: EngineMode,
    pub app_rules: Vec<AppRule>,
    pub app_whitelist_only: bool,
    pub target_ports: Vec<TargetPortEntry>,
    pub mixed_port: u16,
    /// Optional separate HTTP/HTTPS local proxy port (used by Xray where HTTP runs on `mixed_port + 1`).
    #[serde(default)]
    pub http_port: Option<u16>,
    pub dns_hijack_addr: String,
    pub bypass_domains: Vec<String>,
    pub primary_interface: Option<String>,
    pub primary_gateway: Option<String>,
    /// Optional IPv6 default gateway (for IPv6 VPS `/128` bypass routes).
    #[serde(default)]
    pub primary_gateway_v6: Option<String>,
    pub vps_server_ips: Vec<String>,
    /// Optional subset of `vps_server_ips` representing the active primary outbound hop(s) whose
    /// route installation failure should be treated as fatal.
    #[serde(default)]
    pub primary_vps_ips: Vec<String>,
    /// Process IDs (e.g. `coreflow-service`, active sidecar core) unconditionally bypassed as Direct.
    #[serde(default)]
    pub bypass_pids: Vec<u32>,
}

impl InterceptionPlan {
    /// Annotates `target_ports` with an explicit `Block` or `Direct` `DefaultOutbound` sentinel
    /// when `default_outbound` is `OutboundTarget::Block` or `OutboundTarget::Direct`.
    pub fn set_default_outbound(&mut self, default_outbound: OutboundTarget) {
        if matches!(
            default_outbound,
            OutboundTarget::Block | OutboundTarget::Direct
        ) {
            self.target_ports
                .retain(|e| e.target != OutboundTarget::DefaultOutbound || e.listen_port > 0);
        }
        let has_default = self
            .target_ports
            .iter()
            .any(|e| e.target == OutboundTarget::DefaultOutbound);
        if !has_default {
            match default_outbound {
                OutboundTarget::Block => self.target_ports.push(TargetPortEntry::block_default()),
                OutboundTarget::Direct => self.target_ports.push(TargetPortEntry::direct_default()),
                _ => {}
            }
        }
    }

    /// Builder-style helper for [`InterceptionPlan::set_default_outbound`].
    pub fn with_default_outbound(mut self, default_outbound: OutboundTarget) -> Self {
        self.set_default_outbound(default_outbound);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkChangeEvent {
    pub new_interface: Option<String>,
    pub new_gateway: Option<String>,
    pub reason: String,
}

/// Unified cross-platform traffic interception contract.
/// - macOS: `MacUtunSplitBackend` (Plan A), `MacSystemProxyBackend` (Lightweight), `MacNeAppProxyBackend` (Plan B signed)
/// - Windows: `WinTunSplitBackend` (Plan A), `WinSystemProxyBackend` (Lightweight)
/// - Linux: `LinuxTunSplitBackend` (Plan A), `LinuxSystemProxyBackend` (Lightweight)
#[async_trait]
pub trait TrafficInterceptor: Send + Sync {
    fn capabilities(&self) -> InterceptorCapabilities;
    async fn start(&self, plan: InterceptionPlan) -> Result<()>;
    async fn reload_rules(&self, plan: InterceptionPlan) -> Result<()>;
    async fn stop(&self) -> Result<()>;
    async fn on_network_change(&self, event: NetworkChangeEvent) -> Result<()>;

    /// Verifies the host settings this backend applied are still in place and re-applies them
    /// when another program replaced them. Returns `true` when a repair was performed.
    async fn health_check(&self) -> Result<bool> {
        Ok(false)
    }

    /// Aborts a single active userspace-intercepted flow by connection ID (`true` if found & closed).
    async fn close_connection(&self, _conn_id: &str) -> bool {
        false
    }

    /// Aborts all active userspace-intercepted TCP and UDP flows (returns number of closed flows).
    async fn close_all_connections(&self) -> usize {
        0
    }

    /// Returns a snapshot of kernel routes currently owned by this backend (for `NetworkGuard` persistence).
    fn installed_routes_snapshot(&self) -> Vec<InstalledRoute> {
        Vec::new()
    }

    /// Updates the set of bypassed process IDs in-place without tearing down the TUN adapter.
    fn update_bypass_pids(&self, _bypass_pids: &[u32]) {}

    /// Drains any newly attached network service names encountered during `on_network_change`.
    fn take_newly_attached_services(&self) -> Vec<String> {
        Vec::new()
    }
}
