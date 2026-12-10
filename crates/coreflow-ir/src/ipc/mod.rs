use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    ChainId, CoreBinary, CoreKind, EngineMode, GroupId, NodeId, OutboundTarget, ProxyGroup,
    RuleProvider, StandaloneNode, SubStorePipeline, SubscriptionImportMode, TrafficRule,
    UnifiedIrBundle, WebDavConfig,
};

pub const IPC_PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_MACOS_SOCKET_PATH: &str = "/var/run/coreflow/service.sock";
pub const DEFAULT_WINDOWS_PIPE_NAME: &str = r"\\.\pipe\coreflow-service";
/// Shared maximum IPC frame size across `coreflow-gui` and `coreflow-service` (16 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum IpcRequest {
    AuthHello {
        protocol_version: u32,
        client_version: String,
        dev_token: Option<String>,
    },
    ProxyStart {
        bundle: UnifiedIrBundle,
        core_binary_path: Option<String>,
    },
    ProxyReload {
        bundle: UnifiedIrBundle,
        core_binary_path: Option<String>,
    },
    SelectProxyGroup {
        group_id: GroupId,
        target: OutboundTarget,
        bundle: UnifiedIrBundle,
    },
    ProxyStop,
    ProxyStatus,
    CompatCheck {
        bundle: UnifiedIrBundle,
        target_core: CoreKind,
    },
    ProbeTcping {
        node_ids: Vec<NodeId>,
        targets: Vec<(NodeId, String, u16)>,
    },
    ProbeUrlTest {
        bundle: UnifiedIrBundle,
        node_ids: Vec<NodeId>,
        chain_ids: Vec<ChainId>,
        test_url: String,
    },
    CoreList,
    CoreVerify {
        binary_path: String,
        expected_sha256: Option<String>,
    },
    CoreDownload {
        kind: CoreKind,
        version: Option<String>,
        #[serde(default)]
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
        payload_json: Option<String>,
    },
    PreviewCompiledConfig {
        bundle: UnifiedIrBundle,
        target_core: CoreKind,
    },
    RequestAuditSnapshot,
    MitmStatusOrGenerateCa {
        regenerate: bool,
    },
    RefreshRuleProviders {
        providers: Vec<RuleProvider>,
        #[serde(default)]
        mirror_prefix: Option<String>,
    },
    CheckAppUpdate {
        current_version: String,
        #[serde(default)]
        mirror_prefix: Option<String>,
    },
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceCapabilities {
    pub service_version: String,
    pub protocol_version: u32,
    pub platform: String,
    pub arch: String,
    pub is_privileged: bool,
    pub supported_modes: Vec<EngineMode>,
    pub ne_extension_available: bool,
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
            Self::Unlocked => "已解锁",
            Self::Restricted => "受限",
            Self::Failed => "失败",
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
