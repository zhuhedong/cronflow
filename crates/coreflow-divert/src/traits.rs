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

    /// Drains any newly attached network service names encountered during `on_network_change`.
    fn take_newly_attached_services(&self) -> Vec<String> {
        Vec::new()
    }
}
