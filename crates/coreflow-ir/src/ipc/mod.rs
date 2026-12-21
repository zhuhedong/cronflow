use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::default_true;
use crate::{
    ChainId, CoreBinary, CoreKind, EngineMode, GroupId, NodeId, OutboundTarget, ProxyGroup,
    RuleProvider, StandaloneNode, SubStorePipeline, SubscriptionImportMode, TrafficRule,
    UnifiedIrBundle, WebDavConfig,
};

/// Version 2: privileged daemons refuse client-side tasks, apply the core config policy and
/// carry the client message language.
pub const IPC_PROTOCOL_VERSION: u32 = 2;
pub const DEFAULT_MACOS_SOCKET_PATH: &str = "/var/run/coreflow/service.sock";
pub const DEFAULT_WINDOWS_PIPE_NAME: &str = r"\\.\pipe\coreflow-service";
pub const WINDOWS_SCM_SERVICE_NAME: &str = "CoreFlowService";

/// Strips a Windows extended-length verbatim prefix (`\\?\C:\...` -> `C:\...`,
/// `\\?\UNC\server\share\...` -> `\\server\share\...`) because Win32 `ShellExecuteExW`, SCM
/// `CreateServiceW`, and `netsh advfirewall` reject `\\?\` paths returned by `fs::canonicalize`.
pub fn strip_windows_verbatim_prefix_str(raw: &str) -> String {
    if let Some(unc) = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
    {
        return format!(r"\\{unc}");
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\")
        && rest.as_bytes().get(1) == Some(&b':')
    {
        return rest.to_string();
    }
    raw.to_string()
}
/// Shared maximum IPC frame size across `coreflow-gui` and `coreflow-service` (32 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
/// GitHub `owner/repo` publishing CoreFlow releases; CI overrides it with `COREFLOW_RELEASE_REPO`.
pub const COREFLOW_RELEASE_REPO: &str = match option_env!("COREFLOW_RELEASE_REPO") {
    Some(repo) => repo,
    None => "zhuhedong/cronflow",
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcFrame {
    Request {
        request_id: Uuid,
        payload: IpcRequest,
    },
    Response {
        request_id: Uuid,
        result: IpcResult,
    },
    Event {
        event: IpcEvent,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum IpcRequest {
    AuthHello {
        protocol_version: u32,
        client_version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dev_token: Option<String>,
        /// BCP-47 UI language (`zh-CN` / `en-US`) for daemon-produced messages.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ui_language: Option<String>,
    },
    /// Switches the language of daemon-produced messages at runtime.
    SetMessageLanguage {
        code: String,
    },
    ProxyStart {
        bundle: UnifiedIrBundle,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        core_binary_path: Option<String>,
    },
    ProxyReload {
        bundle: UnifiedIrBundle,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        core_binary_path: Option<String>,
    },
    SelectProxyGroup {
        group_id: GroupId,
        target: OutboundTarget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle: Option<UnifiedIrBundle>,
    },
    ProxyStop,
    ProxyStatus,
    DaemonShutdown,
    CompatCheck {
        bundle: UnifiedIrBundle,
        target_core: CoreKind,
    },
    ProbeTcping {
        node_ids: Vec<NodeId>,
        targets: Vec<(NodeId, String, u16)>,
    },
    ProbeUrlTest {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle: Option<UnifiedIrBundle>,
        node_ids: Vec<NodeId>,
        #[serde(default)]
        chain_ids: Vec<ChainId>,
        test_url: String,
    },
    CoreList,
    CoreVerify {
        binary_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha256: Option<String>,
    },
    CoreDownload {
        kind: CoreKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mirror_prefix: Option<String>,
    },
    SystemListApps,
    SystemListProcesses,
    ConnClose {
        connection_id: String,
    },
    ConnCloseAll,
    NetworkStatus,
    NetworkRecover,
    SubscribeTelemetry {
        enable_logs: bool,
        #[serde(default = "default_true")]
        enable_connections: bool,
        #[serde(default = "default_true")]
        enable_traffic: bool,
    },
    IpIntelCheck {
        mixed_port: u16,
    },
    SubscriptionFetch {
        url: String,
        user_agent: String,
        group_name: String,
        #[serde(default)]
        import_mode: SubscriptionImportMode,
        #[serde(default)]
        pipeline: SubStorePipeline,
    },
    WebDavSync {
        direction: WebDavSyncDirection,
        config: WebDavConfig,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload_json: Option<String>,
    },
    PreviewCompiledConfig {
        bundle: UnifiedIrBundle,
        target_core: CoreKind,
    },
    RequestAuditSnapshot,
    /// Explicitly generates (or rotates) the legacy local root CA and returns capture status.
    MitmStatusOrGenerateCa {
        regenerate: bool,
    },
    /// Returns capture status and any existing legacy CA without generating key material.
    MitmCaptureStatus,
    MitmCaptureToggle {
        enabled: bool,
    },
    RefreshRuleProviders {
        providers: Vec<RuleProvider>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mirror_prefix: Option<String>,
    },
    CheckAppUpdate {
        current_version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mirror_prefix: Option<String>,
    },
}

/// Error code returned when a privileged daemon refuses client-only network/parse work.
pub const HANDLED_BY_CLIENT_CODE: &str = "HANDLED_BY_CLIENT";

impl IpcRequest {
    /// Requests that only touch the network or parse remote content; the desktop client runs them
    /// in its own unprivileged process and a privileged daemon refuses them.
    pub fn runs_in_client_process(&self) -> bool {
        matches!(
            self,
            Self::SubscriptionFetch { .. }
                | Self::WebDavSync { .. }
                | Self::IpIntelCheck { .. }
                | Self::CheckAppUpdate { .. }
                | Self::ProbeTcping { .. }
                | Self::RefreshRuleProviders { .. }
        )
    }

    /// Alias for [`Self::runs_in_client_process`].
    pub fn is_client_only(&self) -> bool {
        self.runs_in_client_process()
    }
}

impl std::fmt::Debug for IpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthHello {
                protocol_version,
                client_version,
                dev_token,
                ui_language,
            } => f
                .debug_struct("AuthHello")
                .field("protocol_version", protocol_version)
                .field("client_version", client_version)
                .field("dev_token", &dev_token.as_ref().map(|_| "[REDACTED]"))
                .field("ui_language", ui_language)
                .finish(),
            Self::SetMessageLanguage { code } => f
                .debug_struct("SetMessageLanguage")
                .field("code", code)
                .finish(),
            Self::ProxyStart {
                bundle,
                core_binary_path,
            } => f
                .debug_struct("ProxyStart")
                .field("bundle", bundle)
                .field("core_binary_path", core_binary_path)
                .finish(),
            Self::ProxyReload {
                bundle,
                core_binary_path,
            } => f
                .debug_struct("ProxyReload")
                .field("bundle", bundle)
                .field("core_binary_path", core_binary_path)
                .finish(),
            Self::SelectProxyGroup {
                group_id,
                target,
                bundle,
            } => f
                .debug_struct("SelectProxyGroup")
                .field("group_id", group_id)
                .field("target", target)
                .field("has_bundle", &bundle.is_some())
                .finish(),
            Self::ProxyStop => f.write_str("ProxyStop"),
            Self::ProxyStatus => f.write_str("ProxyStatus"),
            Self::DaemonShutdown => f.write_str("DaemonShutdown"),
            Self::CompatCheck {
                bundle,
                target_core,
            } => f
                .debug_struct("CompatCheck")
                .field("bundle", bundle)
                .field("target_core", target_core)
                .finish(),
            Self::ProbeTcping { node_ids, targets } => f
                .debug_struct("ProbeTcping")
                .field("node_ids", node_ids)
                .field("targets_len", &targets.len())
                .finish(),
            Self::ProbeUrlTest {
                bundle,
                node_ids,
                chain_ids,
                test_url,
            } => f
                .debug_struct("ProbeUrlTest")
                .field("has_bundle", &bundle.is_some())
                .field("node_ids", node_ids)
                .field("chain_ids", chain_ids)
                .field("test_url", test_url)
                .finish(),
            Self::CoreList => f.write_str("CoreList"),
            Self::CoreVerify {
                binary_path,
                expected_sha256,
            } => f
                .debug_struct("CoreVerify")
                .field("binary_path", binary_path)
                .field("expected_sha256", expected_sha256)
                .finish(),
            Self::CoreDownload {
                kind,
                version,
                mirror_prefix,
            } => f
                .debug_struct("CoreDownload")
                .field("kind", kind)
                .field("version", version)
                .field("mirror_prefix", mirror_prefix)
                .finish(),
            Self::SystemListApps => f.write_str("SystemListApps"),
            Self::SystemListProcesses => f.write_str("SystemListProcesses"),
            Self::ConnClose { connection_id } => f
                .debug_struct("ConnClose")
                .field("connection_id", connection_id)
                .finish(),
            Self::ConnCloseAll => f.write_str("ConnCloseAll"),
            Self::NetworkStatus => f.write_str("NetworkStatus"),
            Self::NetworkRecover => f.write_str("NetworkRecover"),
            Self::SubscribeTelemetry {
                enable_logs,
                enable_connections,
                enable_traffic,
            } => f
                .debug_struct("SubscribeTelemetry")
                .field("enable_logs", enable_logs)
                .field("enable_connections", enable_connections)
                .field("enable_traffic", enable_traffic)
                .finish(),
            Self::IpIntelCheck { mixed_port } => f
                .debug_struct("IpIntelCheck")
                .field("mixed_port", mixed_port)
                .finish(),
            Self::SubscriptionFetch {
                url,
                user_agent,
                group_name,
                import_mode,
                pipeline,
            } => f
                .debug_struct("SubscriptionFetch")
                .field("url", &if url.is_empty() { "" } else { "[REDACTED_URL]" })
                .field("user_agent", user_agent)
                .field("group_name", group_name)
                .field("import_mode", import_mode)
                .field("pipeline", pipeline)
                .finish(),
            Self::WebDavSync {
                direction,
                config,
                payload_json,
            } => f
                .debug_struct("WebDavSync")
                .field("direction", direction)
                .field("config", config)
                .field(
                    "payload_json",
                    &payload_json
                        .as_ref()
                        .map(|p| format!("<{} bytes>", p.len())),
                )
                .finish(),
            Self::PreviewCompiledConfig {
                bundle,
                target_core,
            } => f
                .debug_struct("PreviewCompiledConfig")
                .field("bundle", bundle)
                .field("target_core", target_core)
                .finish(),
            Self::RequestAuditSnapshot => f.write_str("RequestAuditSnapshot"),
            Self::MitmStatusOrGenerateCa { regenerate } => f
                .debug_struct("MitmStatusOrGenerateCa")
                .field("regenerate", regenerate)
                .finish(),
            Self::MitmCaptureStatus => f.write_str("MitmCaptureStatus"),
            Self::MitmCaptureToggle { enabled } => f
                .debug_struct("MitmCaptureToggle")
                .field("enabled", enabled)
                .finish(),
            Self::RefreshRuleProviders {
                providers,
                mirror_prefix,
            } => f
                .debug_struct("RefreshRuleProviders")
                .field("providers_len", &providers.len())
                .field("mirror_prefix", mirror_prefix)
                .finish(),
            Self::CheckAppUpdate {
                current_version,
                mirror_prefix,
            } => f
                .debug_struct("CheckAppUpdate")
                .field("current_version", current_version)
                .field("mirror_prefix", mirror_prefix)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResult {
    Ok { data: IpcResponseData },
    Err { code: String, message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum IpcResponseData {
    Hello(ServiceCapabilities),
    Status(ServiceStatus),
    Compat(Vec<CompatDiagnostic>),
    ProbeResults(Vec<ProbeResult>),
    Cores(Vec<CoreBinary>),
    VerifiedHash { sha256: String, matched: bool },
    InstalledCore(CoreBinary),
    Apps(Vec<InstalledAppInfo>),
    Processes(Vec<RunningProcessInfo>),
    NetworkGuard(NetworkGuardStatus),
    IpIntelReport(IpIntelReport),
    FetchedSubscription(FetchedSubscription),
    WebDavSyncResult(WebDavSyncResult),
    CompiledConfigPreview(CompiledConfigPreview),
    AuditSnapshot(AuditSnapshot),
    MitmCaInfo(MitmCaInfo),
    UpdatedProviders(Vec<RuleProvider>),
    AppUpdateInfo(AppUpdateStatus),
    Ack,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceCapabilities {
    pub service_version: String,
    pub protocol_version: u32,
    pub platform: String,
    pub arch: String,
    pub is_privileged: bool,
    pub supported_modes: Vec<EngineMode>,
    pub ne_extension_available: bool,
    /// True when the daemon honors `SubscribeTelemetry.{enable_connections, enable_traffic}`.
    #[serde(default)]
    pub supports_telemetry_filter: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyRunState {
    Stopped,
    Starting,
    Running,
    Reconciling,
    Stopping,
    Degraded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub state: ProxyRunState,
    pub active_core: Option<CoreKind>,
    pub engine_mode: Option<EngineMode>,
    pub core_pid: Option<u32>,
    pub mixed_port: u16,
    pub control_api_port: u16,
    pub restart_count: u32,
    pub uptime_secs: u64,
    pub active_interface: Option<String>,
    pub last_error: Option<String>,
    #[serde(default)]
    pub routing_mode: Option<crate::RoutingMode>,
    #[serde(default)]
    pub default_outbound: Option<OutboundTarget>,
    #[serde(default)]
    pub config_revision: u64,
}

impl Default for ServiceStatus {
    fn default() -> Self {
        Self {
            state: ProxyRunState::Stopped,
            active_core: None,
            engine_mode: None,
            core_pid: None,
            mixed_port: 7897,
            control_api_port: 19090,
            restart_count: 0,
            uptime_secs: 0,
            active_interface: None,
            last_error: None,
            routing_mode: None,
            default_outbound: None,
            config_revision: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompatDiagnostic {
    pub severity: DiagnosticSeverity,
    pub node_id: Option<NodeId>,
    pub chain_id: Option<ChainId>,
    pub code: String,
    pub message: String,
    pub recommended_core: Option<CoreKind>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub node_id: Option<NodeId>,
    pub chain_id: Option<ChainId>,
    pub tcping_ms: Option<u32>,
    pub http204_ms: Option<u32>,
    pub error: Option<String>,
    pub checked_at: DateTime<Utc>,
}

impl ProbeResult {
    /// HTTP-204 (real connection) latency outcome for a node or chain target.
    pub fn http204(
        node_id: Option<NodeId>,
        chain_id: Option<ChainId>,
        outcome: std::result::Result<u32, String>,
    ) -> Self {
        let (http204_ms, error) = match outcome {
            Ok(ms) => (Some(ms), None),
            Err(e) => (None, Some(e)),
        };
        Self {
            node_id,
            chain_id,
            tcping_ms: None,
            http204_ms,
            error,
            checked_at: Utc::now(),
        }
    }

    /// A probe that could not run or failed before measuring latency.
    pub fn failure(
        node_id: Option<NodeId>,
        chain_id: Option<ChainId>,
        error: impl Into<String>,
    ) -> Self {
        Self {
            node_id,
            chain_id,
            tcping_ms: None,
            http204_ms: None,
            error: Some(error.into()),
            checked_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledAppInfo {
    pub display_name: String,
    pub bundle_id: Option<String>,
    pub app_path: String,
    pub executable_path: String,
    pub icon_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunningProcessInfo {
    pub pid: u32,
    pub name: String,
    pub executable_path: String,
    pub bundle_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficTick {
    pub up_bytes_per_sec: u64,
    pub down_bytes_per_sec: u64,
    pub total_up_bytes: u64,
    pub total_down_bytes: u64,
    pub active_connections: u32,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    pub id: String,
    pub pid: Option<u32>,
    pub app_name: String,
    pub bundle_id: Option<String>,
    pub network: String,
    pub target_host: String,
    pub target_port: u16,
    pub matched_rule: String,
    pub outbound_label: String,
    pub capture_mode: String,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: DateTime<Utc>,
    pub level: LogLevel,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkGuardStatus {
    pub snapshot_present: bool,
    pub snapshot_path: String,
    pub primary_interface: Option<String>,
    pub primary_gateway: Option<String>,
    pub active_utun: Option<String>,
    pub system_proxy_active: bool,
    pub last_reconciled_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ServiceUnlockStatus {
    Unlocked,
    Restricted,
    #[default]
    Failed,
}

impl ServiceUnlockStatus {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Unlocked => crate::i18n::tr("已解锁", "Unlocked"),
            Self::Restricted => crate::i18n::tr("受限", "Restricted"),
            Self::Failed => crate::i18n::tr("失败", "Failed"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceUnlockItem {
    pub name: String,
    pub status: ServiceUnlockStatus,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IpIntelReport {
    #[serde(default)]
    pub exit_ipv4: Option<String>,
    #[serde(default)]
    pub exit_ipv6: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub asn: Option<String>,
    #[serde(default)]
    pub isp: Option<String>,
    #[serde(default)]
    pub is_hosting: Option<bool>,
    #[serde(default)]
    pub risk_hint: String,
    #[serde(default)]
    pub intranet_ips: Vec<String>,
    #[serde(default)]
    pub services: Vec<ServiceUnlockItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FetchedSubscription {
    #[serde(default)]
    pub nodes: Vec<StandaloneNode>,
    #[serde(default)]
    pub proxy_groups: Vec<ProxyGroup>,
    #[serde(default)]
    pub traffic_rules: Vec<TrafficRule>,
    #[serde(default)]
    pub rule_providers: Vec<RuleProvider>,
    #[serde(default)]
    pub default_target: Option<OutboundTarget>,
    /// Clash `relay` groups imported as multi-hop chains.
    #[serde(default)]
    pub chains: Vec<crate::ProxyChain>,
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub total_bytes: Option<u64>,
    #[serde(default)]
    pub expire_unix: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AppUpdateStatus {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub release_notes: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebDavSyncDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WebDavSyncResult {
    #[serde(default)]
    pub payload_json: Option<String>,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CompiledConfigPreview {
    #[serde(default)]
    pub filename: String,
    #[serde(default)]
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestAuditEntry {
    pub id: String,
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub network: String,
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub matched_rule: String,
    #[serde(default)]
    pub outbound_label: String,
    #[serde(default)]
    pub up_bytes: u64,
    #[serde(default)]
    pub down_bytes: u64,
    #[serde(default)]
    pub status: String,
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub ended_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsAuditEntry {
    pub domain: String,
    #[serde(default)]
    pub query_type: String,
    #[serde(default)]
    pub resolved_ips: Vec<String>,
    #[serde(default)]
    pub upstream: String,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub fake_ip: Option<String>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AuditSnapshot {
    #[serde(default)]
    pub history: Vec<RequestAuditEntry>,
    #[serde(default)]
    pub dns_queries: Vec<DnsAuditEntry>,
    #[serde(default)]
    pub core_memory_bytes: u64,
    #[serde(default)]
    pub current_ssid: Option<String>,
    #[serde(default)]
    pub is_wifi: bool,
    #[serde(default)]
    pub is_ethernet: bool,
    #[serde(default)]
    pub intranet_ips: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedHttpEntry {
    pub id: String,
    pub method: String,
    pub url: String,
    pub host: String,
    #[serde(default)]
    pub status_code: Option<u16>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub request_headers: Vec<(String, String)>,
    #[serde(default)]
    pub response_headers: Vec<(String, String)>,
    #[serde(default)]
    pub request_body_preview: String,
    #[serde(default)]
    pub response_body_preview: String,
    #[serde(default)]
    pub duration_ms: Option<u32>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MitmCaInfo {
    #[serde(default)]
    pub cert_pem_path: String,
    #[serde(default)]
    pub cert_fingerprint: String,
    #[serde(default)]
    pub trust_command: String,
    #[serde(default)]
    pub untrust_command: String,
    #[serde(default)]
    pub system_trusted: bool,
    #[serde(default)]
    pub capture_enabled: bool,
    #[serde(default)]
    pub captured_requests: Vec<CapturedHttpEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum IpcEvent {
    TrafficTick(TrafficTick),
    ConnectionsSnapshot(Vec<ConnectionSnapshot>),
    LogBatch(Vec<LogEntry>),
    StateChanged(ServiceStatus),
    Alert {
        severity: DiagnosticSeverity,
        title: String,
        message: String,
        recent_logs: Vec<String>,
    },
}
