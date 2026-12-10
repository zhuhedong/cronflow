use async_trait::async_trait;
use coreflow_ir::{AppRule, EngineMode, OutboundTarget};
use serde::{Deserialize, Serialize};

use crate::Result;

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
/// - Windows (future): `WinTunBackend` (Plan A), `WinDivertBackend` (Plan B)
/// - Linux (future): `LinuxTunBackend` (Plan A), `LinuxNftTproxyBackend` (Plan B)
#[async_trait]
pub trait TrafficInterceptor: Send + Sync {
    fn capabilities(&self) -> InterceptorCapabilities;
    async fn start(&self, plan: InterceptionPlan) -> Result<()>;
    async fn reload_rules(&self, plan: InterceptionPlan) -> Result<()>;
    async fn stop(&self) -> Result<()>;
    async fn on_network_change(&self, event: NetworkChangeEvent) -> Result<()>;
}
