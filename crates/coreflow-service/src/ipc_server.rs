use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use coreflow_adapter::audit::{
    AuditRequestStatus, LiveConnectionObservation, RequestAuditor, sample_process_rss_bytes,
};
use coreflow_adapter::compiler::{
    DynamicInboundEntry, SINGBOX_DEFAULT_SELECTOR, apply_singbox_runtime_selections_to_json,
    build_tag_label_map, chain_hop_tag, group_tag, mihomo_runtime_selections, node_tag,
    resolve_outbound_tag, singbox_hot_switch_plan_for_bundle, singbox_runtime_selections,
};
use coreflow_adapter::ip_intel::{RawUnlockStatus, probe_ip_intel, probe_ip_intel_direct};
use coreflow_adapter::mitm_ca::{
    HttpCaptureRing, MitmCaptureProxy, ensure_or_generate_mitm_ca, inspect_existing_mitm_ca,
};
use coreflow_adapter::probe::node_supports_tcping;
use coreflow_adapter::sidecar::write_restricted_config;
use coreflow_adapter::sub_sync::{
    download_rule_or_geo_asset_with_mirror, fetch_remote_subscription, webdav_download,
    webdav_upload,
};
use coreflow_adapter::{
    CompileOptions, SidecarEvent, SidecarManager, SidecarSpec, TelemetryClient, TelemetryUpdate,
    check_compatibility, compile_bundle, probe_http204_via_socks5, probe_tcping_batch,
};
#[cfg(target_os = "linux")]
use coreflow_divert::linux::{
    LinuxSystemProxyBackend, LinuxTunSplitBackend, detect_linux_primary_ipv6_gateway_for_interface,
};
use coreflow_divert::macos::{
    MacNeAppProxyBackend, NetworkEnvironment, build_bundle_path_map, detect_network_environment,
    list_running_processes, scan_installed_apps,
};
#[cfg(target_os = "macos")]
use coreflow_divert::macos::{
    MacSystemProxyBackend, MacUtunSplitBackend, detect_primary_ipv6_gateway_for_interface,
};
#[cfg(target_os = "windows")]
use coreflow_divert::windows::{
    WinSystemProxyBackend, WinTunSplitBackend, detect_windows_primary_ipv6_gateway_for_interface,
};
use coreflow_divert::{
    InterceptionPlan, NetworkChangeEvent, TargetPortEntry, TrafficInterceptor,
    is_routable_public_vps_ip,
};
use coreflow_ir::{
    AuditSnapshot, CapturedHttpEntry, ChainId, CompiledConfigPreview, ConnectionSnapshot,
    CoreBinary, CoreKind, DiagnosticSeverity, DnsAuditEntry, EngineMode, FetchedSubscription,
    GroupId, HANDLED_BY_CLIENT_CODE, IPC_PROTOCOL_VERSION, IpIntelReport, IpcEvent, IpcFrame,
    IpcRequest, IpcResponseData, IpcResult, LogEntry, MAX_IPC_FRAME_BYTES, MitmCaInfo, NodeId,
    OutboundTarget, ProbeResult, ProxyChain, ProxyGroup, ProxyGroupKind, ProxyRunState,
    RequestAuditEntry, RoutingMode, ServiceCapabilities, ServiceStatus, ServiceUnlockItem,
    ServiceUnlockStatus, StandaloneNode, SubscriptionImportMode, UnifiedIrBundle,
    WebDavSyncDirection, WebDavSyncResult, apply_substore_pipeline, normalize_ruleset_format,
    parse_subscription_full, parse_subscription_payload, sanitize_ruleset_stem,
};
use futures::{SinkExt, StreamExt};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(all(unix, test))]
use tokio::net::UnixStream;
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, broadcast, mpsc};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

use crate::core_manager::CoreBinaryManager;
use crate::ipc_auth::{MAX_PREAUTH_FRAME_BYTES, reject_ipc_client};
#[cfg(unix)]
use crate::ipc_auth::{collect_unix_peer_identity, verify_unix_peer};
use crate::macos_events::{HostEventMonitorGuard, HostSystemEvent, spawn_host_event_monitor};
use crate::network_guard::{NetworkGuard, PrimaryRouteKey, RouteSnapshot};
use crate::platform::is_privileged_process;

#[cfg(target_os = "macos")]
type PlatformTunBackend = MacUtunSplitBackend;
#[cfg(target_os = "windows")]
type PlatformTunBackend = WinTunSplitBackend;
#[cfg(target_os = "linux")]
type PlatformTunBackend = LinuxTunSplitBackend;

#[cfg(target_os = "macos")]
type PlatformSysProxyBackend = MacSystemProxyBackend;
#[cfg(target_os = "windows")]
type PlatformSysProxyBackend = WinSystemProxyBackend;
#[cfg(target_os = "linux")]
type PlatformSysProxyBackend = LinuxSystemProxyBackend;

const MAX_IPC_CONNECTIONS: usize = 16;
const MAX_INFLIGHT_REQUESTS_PER_CONN: usize = 32;
/// Global server-wide byte budget across all concurrent in-flight IPC requests (64 MiB).
const GLOBAL_INFLIGHT_IPC_BYTES: usize = 64 * 1024 * 1024;

fn detect_any_primary_ipv6_gateway_for_interface(primary_iface: Option<&str>) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        detect_primary_ipv6_gateway_for_interface(primary_iface)
    }
    #[cfg(target_os = "linux")]
    {
        detect_linux_primary_ipv6_gateway_for_interface(primary_iface)
    }
    #[cfg(target_os = "windows")]
    {
        detect_windows_primary_ipv6_gateway_for_interface(primary_iface)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = primary_iface;
        None
    }
}

/// Probes the host's primary physical interface, IPv4 gateway, scoped IPv6 gateway, and whether
/// IPv6 should be disabled in compiled core configs (`disable_ipv6 == !has_usable_ipv6`).
fn detect_primary_route_and_ipv6_state() -> ((Option<String>, Option<String>), Option<String>, bool)
{
    let (primary_iface, primary_gw) = NetworkGuard::detect_primary_route();
    let has_usable_ipv6 = coreflow_divert::host_has_usable_ipv6(primary_iface.as_deref());
    let primary_gw_v6 = if has_usable_ipv6 {
        detect_any_primary_ipv6_gateway_for_interface(primary_iface.as_deref())
    } else {
        None
    };
    ((primary_iface, primary_gw), primary_gw_v6, !has_usable_ipv6)
}

/// Returns `true` when an `SCDynamicStore` notification touched ONLY `State:/Network/Global/DNS`
/// and/or `State:/Network/Global/Proxies` (which CoreFlow itself mutates on TUN/SystemProxy start).
fn is_dns_or_proxies_only_sc_event(changed_keys: &[String]) -> bool {
    !changed_keys.is_empty()
        && changed_keys
            .iter()
            .all(|k| k.ends_with("/DNS") || k.ends_with("/Proxies"))
}

/// Determines whether the active proxy core configuration must be recompiled and reloaded
/// when the physical network route changes (`ipv6_changed` forces all cores including `SingBox`
/// to recompile TUN/DNS IPv6 settings; `iface_changed` reloads `Mihomo`/`Xray` interface bindings).
fn should_reload_proxy_on_route_change(
    active_core: Option<CoreKind>,
    iface_changed: bool,
    ipv6_changed: bool,
) -> bool {
    ipv6_changed || (iface_changed && active_core != Some(CoreKind::SingBox))
}

/// Detects known third-party proxy / TUN cores (`FlClashCore`, `verge-mihomo`, `ClashX`, `Surge`)
/// actively running on the host while strictly excluding CoreFlow's own daemon, GUI, and sidecars.
pub(crate) fn detect_conflicting_proxy_processes(
    processes: &[coreflow_ir::RunningProcessInfo],
    self_pid: u32,
    sidecar_pid: Option<u32>,
    managed_cores_dir: &Path,
) -> Vec<String> {
    let cores_dir_lower = managed_cores_dir
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let mut detected: Vec<String> = Vec::new();
    let mut push_unique = |label: &str| {
        if !detected.iter().any(|d| d.eq_ignore_ascii_case(label)) {
            detected.push(label.to_string());
        }
    };

    for proc_info in processes {
        if proc_info.pid == 0 || proc_info.pid == self_pid || Some(proc_info.pid) == sidecar_pid {
            continue;
        }
        let exe_norm = proc_info
            .executable_path
            .trim()
            .replace('\\', "/")
            .to_ascii_lowercase();
        if exe_norm.contains("/coreflow")
            || (!cores_dir_lower.is_empty() && exe_norm.starts_with(&cores_dir_lower))
        {
            continue;
        }
        if proc_info
            .bundle_id
            .as_deref()
            .is_some_and(|b| b.to_ascii_lowercase().starts_with("com.coreflow."))
        {
            continue;
        }

        let raw_name = proc_info.name.trim();
        let stem = raw_name
            .strip_suffix(".exe")
            .or_else(|| raw_name.strip_suffix(".EXE"))
            .unwrap_or(raw_name)
            .to_ascii_lowercase();
        let bundle_lower = proc_info
            .bundle_id
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();

        if matches!(stem.as_str(), "flclashcore" | "flclash")
            || bundle_lower.starts_with("com.follow.clash")
        {
            push_unique("FlClashCore");
        } else if matches!(
            stem.as_str(),
            "verge-mihomo" | "verge-mihomo-alpha" | "clash-verge" | "clash-verge-service"
        ) || bundle_lower.contains("clash-verge")
        {
            push_unique("verge-mihomo");
        } else if matches!(
            stem.as_str(),
            "clashx" | "clashx pro" | "clashx meta" | "com.west2online.clashx.proxyconfighelper"
        ) || bundle_lower.starts_with("com.west2online.clashx")
        {
            push_unique("ClashX");
        } else if matches!(
            stem.as_str(),
            "surge" | "surge-mac" | "surge-cli" | "com.nssurge.surge-mac.helper"
        ) || bundle_lower.starts_with("com.nssurge.surge")
        {
            push_unique("Surge");
        }
    }

    detected
}

/// Returns `true` when `coreflow-divert`'s userspace `SmoltcpNetstack` TUN backend should run:
/// - `EngineMode::UtunSplit` with `CoreKind::Xray` (where Xray lacks a built-in userspace TUN)
/// - `EngineMode::WinDivert` (cross-platform userspace Wintun/TUN process-level split backend)
///
/// Honors `tun_enabled`: never opens a virtual NIC when `tun_enabled == false`.
fn uses_userspace_divert_tun(
    engine_mode: EngineMode,
    core_kind: CoreKind,
    tun_enabled: bool,
) -> bool {
    tun_enabled
        && ((engine_mode == EngineMode::UtunSplit && core_kind == CoreKind::Xray)
            || engine_mode == EngineMode::WinDivert)
}

fn default_core_tun_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "utun88"
    } else {
        "CoreFlowTun"
    }
}

fn parse_local_port(addr: &str) -> Option<u16> {
    addr.trim()
        .parse::<std::net::SocketAddr>()
        .map(|sa| sa.port())
        .ok()
        .or_else(|| addr.trim().rsplit_once(':')?.1.parse::<u16>().ok())
        .filter(|&p| p > 0)
}

/// Rejects TUN-mode configurations where both the TUN interface and the system proxy are disabled,
/// so the service never reports `Running` while intercepting zero host traffic.
fn validate_interception_configuration(bundle: &UnifiedIrBundle) -> anyhow::Result<()> {
    if matches!(
        bundle.runtime.engine_mode,
        EngineMode::UtunSplit | EngineMode::WinDivert
    ) && !bundle.runtime.tun_enabled
        && !bundle.runtime.system_proxy_enabled
    {
        anyhow::bail!(coreflow_ir::i18n::tr(
            "当前处于虚拟网卡 (TUN) 模式，但虚拟网卡与系统代理均已关闭，无法接管任何流量。请开启虚拟网卡 (TUN) 或切换为系统代理模式。",
            "TUN mode is selected, but both the TUN interface and the system proxy are disabled, so no traffic would be intercepted. Enable TUN or switch to System Proxy mode.",
        ));
    }
    Ok(())
}

/// Companion OS system proxy (`127.0.0.1:mixed_port`) must stay disabled when userspace divert TUN
/// is active alongside per-app rules or app-whitelist mode; otherwise proxy-aware browsers connect
/// to `127.0.0.1:mixed_port` over loopback and bypass `ProcessFlowRouter`'s per-PID routing.
fn should_enable_companion_system_proxy(
    engine_mode: EngineMode,
    core_kind: CoreKind,
    bundle: &UnifiedIrBundle,
) -> bool {
    if !bundle.runtime.system_proxy_enabled {
        return false;
    }
    if uses_userspace_divert_tun(engine_mode, core_kind, bundle.runtime.tun_enabled)
        && (!bundle.app_rules.is_empty() || bundle.runtime.app_whitelist_only)
    {
        return false;
    }
    true
}

fn is_tcp_and_udp_loopback_available(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
        && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
}

/// Allocates (or reuses across hot reloads) a loopback TCP+UDP port for `SingBox` / `Mihomo`'s
/// local DNS listener when `coreflow-divert`'s userspace TUN owns packet capture (`tun_active == false`
/// inside the core config, so `198.18.0.1:53` is not bound by the core).
fn resolve_local_dns_listen_port(
    engine_mode: EngineMode,
    core_kind: CoreKind,
    tun_enabled: bool,
    mixed_port: u16,
    control_api_port: u16,
    existing_port: Option<u16>,
) -> anyhow::Result<Option<u16>> {
    if !uses_userspace_divert_tun(engine_mode, core_kind, tun_enabled)
        || core_kind == CoreKind::Xray
    {
        return Ok(None);
    }

    let http_port = mixed_port.saturating_add(1);
    let is_reserved = |p: u16| p == 0 || p == mixed_port || p == http_port || p == control_api_port;

    if let Some(prev) = existing_port.filter(|&p| !is_reserved(p)) {
        return Ok(Some(prev));
    }

    for cand in 23953..=23999 {
        if !is_reserved(cand) && is_tcp_and_udp_loopback_available(cand) {
            return Ok(Some(cand));
        }
    }

    for _ in 0..8 {
        if let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", 0))
            && let Ok(addr) = listener.local_addr()
        {
            let cand = addr.port();
            drop(listener);
            if !is_reserved(cand) && is_tcp_and_udp_loopback_available(cand) {
                return Ok(Some(cand));
            }
        }
    }

    anyhow::bail!(coreflow_ir::i18n::tr(
        "无法为本地 DNS 监听分配可用的回环端口 (127.0.0.1)",
        "Could not allocate an available loopback port (127.0.0.1) for the local DNS listener",
    ))
}

fn compute_dns_hijack_addr(core_kind: CoreKind, local_dns_listen_port: Option<u16>) -> String {
    if let Some(dns_port) = local_dns_listen_port.filter(|&p| p > 0) {
        format!("127.0.0.1:{dns_port}")
    } else if core_kind == CoreKind::Xray {
        "127.0.0.1:23953".to_string()
    } else {
        "198.18.0.1:53".to_string()
    }
}

/// Builds the runtime selector + Clash mode reconciliation plan for a compiled core configuration
/// so neither `sing-box` nor `Mihomo` (`cache.db` / unspecified `select` group defaults) diverges
/// from the user's selected outbound/group state.
fn build_runtime_selections_for_core(
    core_kind: CoreKind,
    bundle: &UnifiedIrBundle,
    config_content: &str,
) -> coreflow_adapter::RuntimeSelections {
    match core_kind {
        CoreKind::SingBox => singbox_runtime_selections(config_content),
        CoreKind::Mihomo => {
            let mode = match bundle.runtime.routing_mode {
                RoutingMode::Rule => "rule",
                RoutingMode::Global => "global",
                RoutingMode::Direct => "direct",
            };
            coreflow_adapter::RuntimeSelections {
                selections: mihomo_runtime_selections(bundle, config_content),
                mode: Some(mode.to_string()),
            }
        }
        CoreKind::Xray => coreflow_adapter::RuntimeSelections::default(),
    }
}

fn resolve_select_group_target_tag(
    core_kind: CoreKind,
    target: &OutboundTarget,
    bundle: &UnifiedIrBundle,
) -> String {
    if core_kind == CoreKind::SingBox {
        match target {
            OutboundTarget::Block => return "cf-block-group".to_string(),
            OutboundTarget::DefaultOutbound => return SINGBOX_DEFAULT_SELECTOR.to_string(),
            _ => {}
        }
    }
    let (direct_tag, block_tag) = if core_kind == CoreKind::Mihomo {
        ("DIRECT", "REJECT")
    } else {
        ("direct", "cf-block-group")
    };
    resolve_outbound_tag(target, bundle, direct_tag, block_tag)
}

/// Returns `true` when `next_bundle` (after applying `group_id.selected = Some(target)`) differs
/// from `prev_bundle` in any field other than `group_id.selected` — including `subscriptions`
/// (`enabled` toggles), `nodes`, `chains`, `rule_providers`, other `proxy_groups`, `app_rules`,
/// `traffic_rules`, or `runtime.{dns, geo_routing, config_override, sniffer, ...}`.
fn bundle_diverged_beyond_group_selection(
    prev_bundle: &UnifiedIrBundle,
    next_bundle_with_selection: &UnifiedIrBundle,
    group_id: GroupId,
    target: &OutboundTarget,
) -> bool {
    let mut normalized_prev = prev_bundle.clone();
    if let Some(g) = normalized_prev
        .proxy_groups
        .iter_mut()
        .find(|g| g.id == group_id)
    {
        g.selected = Some(target.clone());
    }
    normalized_prev != *next_bundle_with_selection
}

#[allow(clippy::too_many_arguments)]
fn build_runtime_interception_plan(
    bundle: &UnifiedIrBundle,
    engine_mode: EngineMode,
    core_kind: CoreKind,
    http_port: u16,
    local_dns_listen_port: Option<u16>,
    dynamic_inbounds: &[DynamicInboundEntry],
    tag_labels: &HashMap<String, String>,
    primary_iface: Option<String>,
    primary_gw: Option<String>,
    primary_gw_v6: Option<String>,
    bypass_pids: Vec<u32>,
) -> InterceptionPlan {
    let target_ports: Vec<TargetPortEntry> = dynamic_inbounds
        .iter()
        .map(|d| TargetPortEntry {
            target: d.target.clone(),
            listen_addr: d.listen_addr.clone(),
            listen_port: d.listen_port,
            socks_user: d.socks_user.clone(),
            socks_pass: d.socks_pass.clone(),
            outbound_label: tag_labels
                .get(&d.target_outbound_tag)
                .cloned()
                .unwrap_or_else(|| d.target_outbound_tag.clone()),
        })
        .collect();
    let (vps_server_ips, primary_vps_ips) = collect_active_vps_hosts(bundle);

    InterceptionPlan {
        mode: engine_mode,
        app_rules: if bundle.runtime.routing_mode == RoutingMode::Rule {
            bundle.app_rules.clone()
        } else {
            Vec::new()
        },
        app_whitelist_only: match bundle.runtime.routing_mode {
            RoutingMode::Direct => true,
            RoutingMode::Global => false,
            RoutingMode::Rule => bundle.runtime.app_whitelist_only,
        },
        target_ports,
        mixed_port: bundle.runtime.mixed_port,
        http_port: Some(http_port),
        dns_hijack_addr: compute_dns_hijack_addr(core_kind, local_dns_listen_port),
        bypass_domains: bundle.runtime.system_proxy_bypass.clone(),
        primary_interface: primary_iface,
        primary_gateway: primary_gw,
        primary_gateway_v6: primary_gw_v6,
        vps_server_ips,
        primary_vps_ips,
        bypass_pids,
    }
    .with_default_outbound(bundle.runtime.default_outbound.clone())
}

/// Returns `true` for state-mutating IPC requests that must execute in strict FIFO arrival order
/// per client connection so rapid clicks (`Node A -> Node B` or `Start -> Stop`) can never race.
fn is_mutating_ipc_request(req: &IpcRequest) -> bool {
    matches!(
        req,
        IpcRequest::SetMessageLanguage { .. }
            | IpcRequest::ProxyStart { .. }
            | IpcRequest::ProxyReload { .. }
            | IpcRequest::SelectProxyGroup { .. }
            | IpcRequest::ProxyStop
            | IpcRequest::DaemonShutdown
            | IpcRequest::CoreDownload { .. }
            | IpcRequest::ConnClose { .. }
            | IpcRequest::ConnCloseAll
            | IpcRequest::NetworkRecover
            | IpcRequest::WebDavSync { .. }
            | IpcRequest::MitmStatusOrGenerateCa { .. }
            | IpcRequest::MitmCaptureToggle { .. }
            | IpcRequest::RefreshRuleProviders { .. }
    )
}

#[cfg_attr(unix, allow(dead_code))]
fn write_file_atomic_0600(dir: &Path, filename: &str, content: &[u8]) -> anyhow::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".tmp-{}-{}", Uuid::new_v4().simple(), filename));
    {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
    }
    let dest = dir.join(filename);
    fs::rename(&tmp, &dest)?;
    Ok(dest)
}

type BundlePathsCache = Option<(Instant, HashMap<String, Vec<String>>)>;

#[cfg(test)]
type RequestTestDelayHook = Arc<dyn Fn(&IpcRequest) -> Option<Duration> + Send + Sync>;

pub struct ServiceRuntime {
    pub base_dir: PathBuf,
    pub state_dir: PathBuf,
    pub work_dir: PathBuf,
    #[allow(dead_code)]
    pub run_dir: PathBuf,
    pub sidecar: Arc<SidecarManager>,
    pub cores: Arc<CoreBinaryManager>,
    pub guard: Arc<NetworkGuard>,
    pub auditor: Arc<RequestAuditor>,
    pub http_capture: Arc<HttpCaptureRing>,
    pub utun_backend: Arc<PlatformTunBackend>,
    pub sys_proxy_backend: Arc<PlatformSysProxyBackend>,
    pub ne_backend: Arc<MacNeAppProxyBackend>,
    pub status: Arc<Mutex<ServiceStatus>>,
    pub events_tx: broadcast::Sender<IpcEvent>,
    self_weak: Weak<Self>,
    inflight_bytes_sem: Arc<Semaphore>,
    ipc_token: Mutex<Option<String>>,
    lifecycle_lock: AsyncMutex<()>,
    bg_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    telemetry_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    telemetry_stream_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    telemetry_client: Mutex<Option<Arc<TelemetryClient>>>,
    mitm_proxy: AsyncMutex<Option<MitmCaptureProxy>>,
    host_event_guard: Mutex<Option<HostEventMonitorGuard>>,
    shutdown_notify: Arc<Notify>,
    active_mode: Mutex<Option<EngineMode>>,
    active_secret: Mutex<String>,
    active_dynamic_inbounds: Mutex<Vec<DynamicInboundEntry>>,
    active_dns_listen_port: Mutex<Option<u16>>,
    last_bundle: Mutex<Option<(UnifiedIrBundle, Option<String>)>>,
    running_singbox_config: Mutex<Option<String>>,
    active_compiled_config: Mutex<Option<(CoreKind, String)>>,
    config_revision: AtomicU64,
    #[cfg(test)]
    request_test_delay_hook: Mutex<Option<RequestTestDelayHook>>,
    live_log_watchers: AtomicUsize,
    live_conn_watchers: AtomicUsize,
    live_traffic_watchers: AtomicUsize,
    bundle_paths_cache: Mutex<BundlePathsCache>,
    env_cache: Arc<Mutex<Option<(Instant, NetworkEnvironment)>>>,
    last_primary_route: Mutex<Option<PrimaryRouteKey>>,
    system_sleeping: AtomicBool,
    needs_post_wake_restart: AtomicBool,
    suppressed_circuit_break: Mutex<Option<(String, Vec<String>)>>,
}

impl Drop for ServiceRuntime {
    fn drop(&mut self) {
        for task in self.bg_tasks.get_mut().drain(..) {
            task.abort();
        }
        if let Some(task) = self.telemetry_task.get_mut().take() {
            task.abort();
        }
        if let Some(task) = self.telemetry_stream_task.get_mut().take() {
            task.abort();
        }
        if let Some(proxy) = self.mitm_proxy.get_mut().take() {
            proxy.stop();
        }
        let _ = self.host_event_guard.get_mut().take();
    }
}

impl ServiceRuntime {
    pub fn new(base_dir: PathBuf) -> Arc<Self> {
        let state_dir = base_dir.join("state");
        let work_dir = base_dir.join("runtime");
        let run_dir = base_dir.join("run");
        let _ = fs::create_dir_all(&state_dir);
        let _ = fs::create_dir_all(&work_dir);
        let _ = fs::create_dir_all(&run_dir);
        #[cfg(windows)]
        if is_privileged_process() {
            let _ = crate::platform::harden_windows_service_dirs(&base_dir);
        }

        let sidecar = Arc::new(SidecarManager::new());
        let cores = Arc::new(CoreBinaryManager::new(&base_dir));
        let guard = Arc::new(NetworkGuard::new(&state_dir));
        let auditor = Arc::new(RequestAuditor::new());
        let http_capture = Arc::new(HttpCaptureRing::new());
        let (events_tx, _) = broadcast::channel(512);

        let utun_backend = Arc::new(PlatformTunBackend::new());
        #[cfg(target_os = "macos")]
        let sys_proxy_backend = Arc::new(MacSystemProxyBackend::new());
        #[cfg(target_os = "windows")]
        let sys_proxy_backend = Arc::new(WinSystemProxyBackend::new());
        #[cfg(target_os = "linux")]
        let sys_proxy_backend = Arc::new(LinuxSystemProxyBackend::new());

        // Wire pre-apply service hooks on macOS so newly attached network services (USB NICs,
        // iPhone Hotspot) are snapshotted into `network_snapshot.json` BEFORE proxy/DNS mutation!
        #[cfg(target_os = "macos")]
        {
            let guard_for_hook = Arc::clone(&guard);
            let pre_hook: coreflow_divert::macos::PreApplyServiceHook = Arc::new(move |svcs| {
                guard_for_hook.append_missing_macos_services(svcs);
            });
            sys_proxy_backend.set_pre_apply_hook(Arc::clone(&pre_hook));
            utun_backend.set_pre_apply_hook(pre_hook);
        }

        let rt = Arc::new_cyclic(|weak| Self {
            base_dir,
            state_dir,
            work_dir,
            run_dir,
            sidecar,
            cores,
            guard,
            auditor,
            http_capture,
            utun_backend,
            sys_proxy_backend,
            ne_backend: Arc::new(MacNeAppProxyBackend),
            status: Arc::new(Mutex::new(ServiceStatus::default())),
            events_tx,
            self_weak: weak.clone(),
            inflight_bytes_sem: Arc::new(Semaphore::new(GLOBAL_INFLIGHT_IPC_BYTES)),
            ipc_token: Mutex::new(None),
            lifecycle_lock: AsyncMutex::new(()),
            bg_tasks: Mutex::new(Vec::new()),
            telemetry_task: Mutex::new(None),
            telemetry_stream_task: Mutex::new(None),
            telemetry_client: Mutex::new(None),
            mitm_proxy: AsyncMutex::new(None),
            host_event_guard: Mutex::new(None),
            shutdown_notify: Arc::new(Notify::new()),
            active_mode: Mutex::new(None),
            active_secret: Mutex::new(format!("cf-{}", Uuid::new_v4().simple())),
            active_dynamic_inbounds: Mutex::new(Vec::new()),
            active_dns_listen_port: Mutex::new(None),
            last_bundle: Mutex::new(None),
            running_singbox_config: Mutex::new(None),
            active_compiled_config: Mutex::new(None),
            config_revision: AtomicU64::new(0),
            #[cfg(test)]
            request_test_delay_hook: Mutex::new(None),
            live_log_watchers: AtomicUsize::new(0),
            live_conn_watchers: AtomicUsize::new(0),
            live_traffic_watchers: AtomicUsize::new(0),
            bundle_paths_cache: Mutex::new(None),
            env_cache: Arc::new(Mutex::new(None)),
            last_primary_route: Mutex::new(None),
            system_sleeping: AtomicBool::new(false),
            needs_post_wake_restart: AtomicBool::new(false),
            suppressed_circuit_break: Mutex::new(None),
        });

        rt.spawn_sidecar_event_bridge();
        rt.spawn_network_change_watcher();
        rt
    }

    pub fn shutdown_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.shutdown_notify)
    }

    /// Returns the parent directory under which `mitm/coreflow-ca.{crt,key}` lives.
    /// In user-mode production (`<data_dir>/CoreFlow/service`), shares `<data_dir>/CoreFlow`
    /// with offline `CoreFlowStore::default_data_dir()` so GUI and daemon inspect the exact same CA,
    /// while remaining hermetic inside `state_dir` during temp-dir tests or privileged mode.
    fn mitm_parent_dir(&self) -> PathBuf {
        if !is_privileged_process()
            && self.base_dir.file_name().and_then(|s| s.to_str()) == Some("service")
            && let Some(coreflow_root) = self.base_dir.parent()
        {
            return coreflow_root.to_path_buf();
        }
        self.state_dir.clone()
    }

    /// Whether the resolved Mihomo binary is a Smart-capable fork (official builds reject
    /// `type: smart`, so Smart groups then compile to `url-test`).
    async fn mihomo_smart_supported(&self, kind: CoreKind) -> bool {
        if kind != CoreKind::Mihomo {
            return false;
        }
        let cores = Arc::clone(&self.cores);
        tokio::task::spawn_blocking(move || {
            cores
                .resolve_binary(kind, None)
                .map(|path| cores.binary_version(kind, &path))
                .is_some_and(|version| version.to_ascii_lowercase().contains("smart"))
        })
        .await
        .unwrap_or(false)
    }

    /// Directories the privileged config policy allows core file paths to point into (`None` when
    /// the daemon runs unprivileged and the core inherits only the desktop user's rights).
    fn privileged_policy_roots(&self) -> Option<Vec<PathBuf>> {
        is_privileged_process().then(|| vec![self.work_dir.clone()])
    }

    /// Returns the primary directory where downloaded `rule-providers` are persisted.
    fn primary_rulesets_dir(&self) -> PathBuf {
        if !is_privileged_process()
            && self.base_dir.file_name().and_then(|s| s.to_str()) == Some("service")
            && let Some(coreflow_root) = self.base_dir.parent()
        {
            return coreflow_root.join("rulesets");
        }
        self.work_dir.join("rulesets")
    }

    fn spawn_sidecar_event_bridge(self: &Arc<Self>) {
        let mut rx = self.sidecar.subscribe();
        let mut log_rx = self.sidecar.subscribe_logs();
        let weak_rt: Weak<Self> = Arc::downgrade(self);
        let handle = tokio::spawn(async move {
            let mut log_batch: Vec<LogEntry> = Vec::new();
            let flush = tokio::time::sleep(Duration::from_secs(3600));
            tokio::pin!(flush);
            let mut flush_armed = false;
            loop {
                tokio::select! {
                    log_res = log_rx.recv() => {
                        let entry = match log_res {
                            Ok(entry) => entry,
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                tracing::debug!("sidecar log bridge lagged by {skipped} lines");
                                continue;
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        };
                        let Some(rt) = weak_rt.upgrade() else {
                            break;
                        };
                        rt.auditor
                            .ingest_log_for_dns_and_failures(&entry.source, &entry.message);
                        if rt.live_log_watchers.load(Ordering::Relaxed) == 0 {
                            continue;
                        }
                        log_batch.push(entry);
                        if log_batch.len() >= 32 {
                            let batch = std::mem::take(&mut log_batch);
                            let _ = rt.events_tx.send(IpcEvent::LogBatch(batch));
                            flush_armed = false;
                        } else if !flush_armed {
                            flush.as_mut().reset(
                                tokio::time::Instant::now() + Duration::from_millis(100),
                            );
                            flush_armed = true;
                        }
                    }
                    recv_res = rx.recv() => {
                        let Some(rt) = weak_rt.upgrade() else {
                            break;
                        };
                        let ev = match recv_res {
                            Ok(ev) => ev,
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                // Lost lifecycle events must not hide a tripped circuit breaker:
                                // reconcile against the supervisor's actual state.
                                tracing::warn!("sidecar lifecycle bridge lagged by {skipped} events; reconciling");
                                let lost_core = !rt.sidecar.is_supervising()
                                    && matches!(
                                        rt.status.lock().state,
                                        ProxyRunState::Running | ProxyRunState::Reconciling
                                    );
                                if !lost_core {
                                    continue;
                                }
                                SidecarEvent::CircuitBroken {
                                    reason: coreflow_ir::i18n::tr(
                                        "代理内核已不再受监管（生命周期事件丢失），已执行断网保护回滚",
                                        "The proxy core is no longer supervised (lifecycle events were lost); fail-safe rollback executed",
                                    )
                                    .to_string(),
                                    recent_logs: rt
                                        .sidecar
                                        .recent_logs(50)
                                        .iter()
                                        .map(|l| format!("[{:?}] {}", l.level, l.message))
                                        .collect(),
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        };
                        match ev {
                            SidecarEvent::Started { pid, core_kind } => {
                                // Guard against delayed broadcast events overwriting an intentional Stop!
                                if rt.sidecar.current_pid() != Some(pid) {
                                    continue;
                                }
                                rt.utun_backend.update_bypass_pids(&[std::process::id(), pid]);
                                let restarts = rt.sidecar.restart_count();
                                let snap_opt = {
                                    let mut st = rt.status.lock();
                                    if matches!(
                                        st.state,
                                        ProxyRunState::Stopped
                                            | ProxyRunState::Stopping
                                            | ProxyRunState::Starting
                                    ) {
                                        None
                                    } else {
                                        st.state = ProxyRunState::Running;
                                        st.core_pid = Some(pid);
                                        st.active_core = Some(core_kind);
                                        st.restart_count = restarts;
                                        st.config_revision = rt.current_config_revision();
                                        Some(st.clone())
                                    }
                                };
                                if let Some(snap) = snap_opt {
                                    let _ = rt.events_tx.send(IpcEvent::StateChanged(snap));
                                }
                                if restarts > 0 {
                                    let weak_for_reconcile = Weak::clone(&weak_rt);
                                    tokio::spawn(async move {
                                        if let Some(rt_respawn) = weak_for_reconcile.upgrade() {
                                            rt_respawn
                                                .reconcile_after_crash_respawn(pid, core_kind)
                                                .await;
                                        }
                                    });
                                }
                            }
                            SidecarEvent::Restarting { attempt, backoff_secs, reason } => {
                                let _ = rt.events_tx.send(IpcEvent::Alert {
                                    severity: DiagnosticSeverity::Warning,
                                    title: coreflow_ir::trf!("代理内核异常重启中（第 {attempt} 次）",
                "Proxy core is restarting after a crash (attempt {attempt})"),
                                    message: coreflow_ir::trf!("{reason}，将在 {backoff_secs} 秒后自动恢复。",
                "{reason}; recovering automatically in {backoff_secs} s."),
                                    recent_logs: Vec::new(),
                                });
                            }
                            SidecarEvent::CircuitBroken { reason, recent_logs } => {
                                if rt.system_sleeping.load(Ordering::SeqCst) {
                                    tracing::info!(
                                        "Deferring circuit-breaker recovery until host wakes from sleep ({reason})"
                                    );
                                    *rt.suppressed_circuit_break.lock() = Some((reason, recent_logs));
                                    rt.needs_post_wake_restart.store(true, Ordering::SeqCst);
                                    continue;
                                }
                                tracing::error!("Circuit breaker tripped, executing Fail-Safe rollback");
                                let _ = rt.stop_proxy_internal().await;
                                let snap = {
                                    let mut st = rt.status.lock();
                                    st.state = ProxyRunState::Degraded;
                                    st.last_error = Some(reason.clone());
                                    st.clone()
                                };
                                let _ = rt.events_tx.send(IpcEvent::StateChanged(snap));
                                let _ = rt.events_tx.send(IpcEvent::Alert {
                                    severity: DiagnosticSeverity::Error,
                                    title: coreflow_ir::i18n::tr("内核连续崩溃，已自动触发断网保护", "The core crashed repeatedly; fail-safe network protection was triggered").to_string(),
                                    message: reason,
                                    recent_logs,
                                });
                            }
                            SidecarEvent::Stopped => {
                                rt.auditor.mark_all_closed();
                            }
                        }
                    }
                    _ = &mut flush, if flush_armed => {
                        flush_armed = false;
                        let Some(rt) = weak_rt.upgrade() else {
                            break;
                        };
                        if !log_batch.is_empty() {
                            let batch = std::mem::take(&mut log_batch);
                            let _ = rt.events_tx.send(IpcEvent::LogBatch(batch));
                        }
                    }
                }
            }
        });
        self.bg_tasks.lock().push(handle);
    }

    /// Event-driven macOS `SCDynamicStore` + IOKit sleep/wake listener with a lightweight 30s
    /// fallback sanity check (only while a proxy is active), holding `Weak<ServiceRuntime>` so
    /// dropping `ServiceRuntime` never leaks tasks or runloops.
    fn spawn_network_change_watcher(self: &Arc<Self>) {
        let weak_rt: Weak<Self> = Arc::downgrade(self);
        let (mut host_rx, guard) = spawn_host_event_monitor();
        *self.host_event_guard.lock() = Some(guard);
        let handle = tokio::spawn(async move {
            let mut fallback_tick = tokio::time::interval(Duration::from_secs(30));
            fallback_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let reason_opt: Option<String> = tokio::select! {
                    ev_opt = host_rx.recv() => {
                        let Some(ev) = ev_opt else {
                            break;
                        };
                        let Some(rt) = weak_rt.upgrade() else {
                            break;
                        };
                        match ev {
                            HostSystemEvent::SystemWillSleep => {
                                rt.system_sleeping.store(true, Ordering::SeqCst);
                                tracing::info!("Host entering sleep; pausing circuit-breaker sensitivity");
                                None
                            }
                            HostSystemEvent::SystemDidWake => {
                                *rt.env_cache.lock() = None;
                                drop(rt);
                                tokio::time::sleep(Duration::from_millis(1200)).await;
                                let Some(rt_after) = weak_rt.upgrade() else {
                                    break;
                                };
                                rt_after.system_sleeping.store(false, Ordering::SeqCst);
                                Some("macOS wake from sleep".to_string())
                            }
                            HostSystemEvent::NetworkTopologyChanged { changed_keys } => {
                                *rt.env_cache.lock() = None;
                                if rt.active_mode.lock().is_none() {
                                    None
                                } else {
                                    if changed_keys.iter().any(|k| k.contains("Proxies")) {
                                        rt.guard_system_proxy().await;
                                    }
                                    // CoreFlow itself mutates `State:/Network/Global/DNS` (sentinel 198.18.0.2)
                                    // and `State:/Network/Global/Proxies`; never treat pure DNS/Proxy
                                    // notifications as physical route transitions that flush connections!
                                    if is_dns_or_proxies_only_sc_event(&changed_keys) {
                                        None
                                    } else {
                                        Some(format!("SCDynamicStore ({})", changed_keys.join(", ")))
                                    }
                                }
                            }
                        }
                    }
                    _ = fallback_tick.tick() => {
                        let Some(rt) = weak_rt.upgrade() else {
                            break;
                        };
                        if rt.active_mode.lock().is_none() {
                            None
                        } else {
                            rt.guard_system_proxy().await;
                            Some("periodic route sanity check".to_string())
                        }
                    }
                };

                let Some(reason) = reason_opt else {
                    continue;
                };
                let Some(rt) = weak_rt.upgrade() else {
                    break;
                };
                let woke_up = reason == "macOS wake from sleep";
                let mut current = tokio::task::spawn_blocking(PrimaryRouteKey::detect)
                    .await
                    .unwrap_or_default();
                if woke_up && current.interface.is_none() {
                    for _ in 0..3 {
                        tokio::time::sleep(Duration::from_millis(600)).await;
                        current = tokio::task::spawn_blocking(PrimaryRouteKey::detect)
                            .await
                            .unwrap_or_default();
                        if current.interface.is_some() {
                            break;
                        }
                    }
                }

                // If a circuit-breaker tripped while asleep, recover unconditionally upon waking!
                if woke_up && rt.needs_post_wake_restart.swap(false, Ordering::SeqCst) {
                    let suppressed = rt.suppressed_circuit_break.lock().take();
                    let saved = rt.last_bundle.lock().clone();
                    let restarted = if let Some((bundle, bin_override)) = saved {
                        tracing::info!(
                            "Attempting post-wake proxy restart after sleep-suppressed circuit break"
                        );
                        rt.start_proxy(bundle, bin_override).await.is_ok()
                    } else {
                        false
                    };
                    if !restarted {
                        tracing::error!("Post-wake restart failed; executing Fail-Safe rollback");
                        let _ = rt.stop_proxy_internal().await;
                        let (reason_msg, logs) = suppressed.unwrap_or_else(|| {
                            (
                                coreflow_ir::i18n::tr("休眠期间内核异常退出，唤醒后自动重启失败", "The core exited during sleep and could not be restarted after wake-up").to_string(),
                                Vec::new(),
                            )
                        });
                        let snap = {
                            let mut st = rt.status.lock();
                            st.state = ProxyRunState::Degraded;
                            st.last_error = Some(reason_msg.clone());
                            st.clone()
                        };
                        let _ = rt.events_tx.send(IpcEvent::StateChanged(snap));
                        let _ = rt.events_tx.send(IpcEvent::Alert {
                            severity: DiagnosticSeverity::Error,
                            title: coreflow_ir::i18n::tr("唤醒恢复失败，已自动触发断网保护", "Recovery after wake-up failed; fail-safe network protection was triggered").to_string(),
                            message: reason_msg,
                            recent_logs: logs,
                        });
                    } else {
                        *rt.last_primary_route.lock() = Some(current);
                    }
                    continue;
                }

                let prev_route_opt = rt.last_primary_route.lock().clone();
                let Some(last_route) = prev_route_opt else {
                    if current.interface.is_some() {
                        *rt.last_primary_route.lock() = Some(current);
                    }
                    continue;
                };

                if current == last_route && !woke_up {
                    // Backfill newly discovered SSID without triggering a false connection flush.
                    if last_route.ssid.is_none() && current.ssid.is_some() {
                        let mut guard = rt.last_primary_route.lock();
                        if let Some(saved) = guard.as_mut()
                            && saved.ssid.is_none()
                        {
                            saved.ssid = current.ssid;
                        }
                    }
                    continue;
                }

                if (current != last_route || woke_up) && current.interface.is_some() {
                    let iface_changed = current.interface != last_route.interface;
                    let ipv6_changed = current.has_usable_ipv6 != last_route.has_usable_ipv6;
                    tracing::info!(
                        "Reconciling host primary route ({reason}): {:?} -> {:?}",
                        last_route,
                        current
                    );
                    let mut next_baseline = current.clone();
                    if next_baseline.ssid.is_none() && !iface_changed {
                        next_baseline.ssid = last_route.ssid.clone();
                    }
                    *rt.last_primary_route.lock() = Some(next_baseline);

                    let ev = NetworkChangeEvent {
                        new_interface: current.interface.clone(),
                        new_gateway: current.gateway.clone(),
                        reason,
                    };
                    let active_mode = *rt.active_mode.lock();
                    if let Some(mode) = active_mode {
                        match mode {
                            EngineMode::UtunSplit => {
                                let _ = rt.utun_backend.on_network_change(ev.clone()).await;
                                if rt.guard.status_flags().1 {
                                    let _ = rt.sys_proxy_backend.on_network_change(ev).await;
                                }
                                rt.sync_utun_snapshot_routes().await;
                                #[cfg(target_os = "macos")]
                                if iface_changed {
                                    let (is_sb, tun_on) = {
                                        let st = rt.status.lock();
                                        let tun_en = rt
                                            .last_bundle
                                            .lock()
                                            .as_ref()
                                            .is_some_and(|(b, _)| b.runtime.tun_enabled);
                                        (st.active_core == Some(CoreKind::SingBox), tun_en)
                                    };
                                    if is_sb && tun_on {
                                        let guard_dns = Arc::clone(&rt.guard);
                                        let _ = tokio::task::spawn_blocking(move || {
                                            let svcs =
                                                MacSystemProxyBackend::list_active_network_services();
                                            guard_dns.append_missing_macos_services(&svcs);
                                            coreflow_divert::macos::point_network_services_dns_at_tun_sentinel();
                                        })
                                        .await;
                                    }
                                }
                            }
                            EngineMode::SystemProxy => {
                                let _ = rt.sys_proxy_backend.on_network_change(ev).await;
                            }
                            EngineMode::NeAppProxy => {
                                let _ = rt.ne_backend.on_network_change(ev).await;
                            }
                            EngineMode::WinDivert => {
                                let _ = rt.utun_backend.on_network_change(ev.clone()).await;
                                if rt.guard.status_flags().1 {
                                    let _ = rt.sys_proxy_backend.on_network_change(ev).await;
                                }
                                rt.sync_utun_snapshot_routes().await;
                            }
                        }
                    }
                    rt.status.lock().active_interface = current.interface;

                    let (is_running, active_core) = {
                        let st = rt.status.lock();
                        (st.state == ProxyRunState::Running, st.active_core)
                    };
                    if is_running {
                        if should_reload_proxy_on_route_change(
                            active_core,
                            iface_changed,
                            ipv6_changed,
                        ) {
                            let saved = rt.last_bundle.lock().clone();
                            if let Some((bundle, bin_override)) = saved {
                                let _ = rt.reload_proxy(bundle, bin_override).await;
                            }
                        }
                        // Flush dead pre-transition sockets in BOTH userspace smoltcp and Sidecar core!
                        let _ = rt.utun_backend.close_all_connections().await;
                        let tc_opt = rt.telemetry_client.lock().clone();
                        if let Some(tc) = tc_opt {
                            let _ = tc.close_all_connections().await;
                        }
                    }
                }
            }
        });
        self.bg_tasks.lock().push(handle);
    }

    fn resolve_active_utun_label(&self, use_userspace_divert: bool) -> String {
        if !use_userspace_divert {
            return default_core_tun_name().to_string();
        }
        #[cfg(target_os = "macos")]
        {
            self.utun_backend
                .active_utun_name()
                .unwrap_or_else(|| default_core_tun_name().to_string())
        }
        #[cfg(target_os = "linux")]
        {
            self.utun_backend
                .installed_routes_snapshot()
                .into_iter()
                .find(|r| r.dest_cidr == "0.0.0.0/1")
                .and_then(|r| r.via_interface)
                .unwrap_or_else(|| default_core_tun_name().to_string())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            default_core_tun_name().to_string()
        }
    }

    async fn sync_utun_snapshot_routes(&self) {
        let installed = self.utun_backend.installed_routes_snapshot();
        if installed.is_empty() {
            return;
        }
        let tun_name = self.resolve_active_utun_label(true);
        let guard_routes = Arc::clone(&self.guard);
        let snaps: Vec<RouteSnapshot> = installed.into_iter().map(RouteSnapshot::from).collect();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = guard_routes.update_snapshot_routes(Some(tun_name), snaps);
        })
        .await;
    }

    /// Re-applies the system proxy when another program (or the OS) silently replaced it while
    /// CoreFlow is running, so browsers never silently fall back to a direct connection.
    async fn guard_system_proxy(&self) {
        let sys_active = self.guard.status_flags().1;
        if !sys_active || self.status.lock().state != ProxyRunState::Running {
            return;
        }
        match self.sys_proxy_backend.health_check().await {
            Ok(true) => {
                tracing::warn!(
                    "System proxy was modified externally; restored CoreFlow proxy settings"
                );
                let _ = self.events_tx.send(IpcEvent::Alert {
                    severity: DiagnosticSeverity::Warning,
                    title: coreflow_ir::i18n::tr("系统代理已被其他程序修改", "The system proxy was changed by another program").to_string(),
                    message: coreflow_ir::i18n::tr("CoreFlow 已自动恢复系统代理设置，避免流量绕过代理。", "CoreFlow restored the system proxy settings so traffic does not bypass the proxy.").to_string(),
                    recent_logs: Vec::new(),
                });
            }
            Ok(false) => {}
            Err(err) => tracing::debug!("system proxy health check failed: {err}"),
        }
    }

    pub fn capabilities(&self) -> ServiceCapabilities {
        let is_privileged = is_privileged_process();
        let ne_available = MacNeAppProxyBackend::is_extension_available();
        let mut modes = vec![EngineMode::SystemProxy];
        if is_privileged {
            modes.insert(0, EngineMode::UtunSplit);
            #[cfg(target_os = "windows")]
            modes.push(EngineMode::WinDivert);
        }
        if ne_available {
            modes.push(EngineMode::NeAppProxy);
        }
        ServiceCapabilities {
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: IPC_PROTOCOL_VERSION,
            platform: std::env::consts::OS.to_string(),
            arch: CoreBinary::current_arch().to_string(),
            is_privileged,
            supported_modes: modes,
            ne_extension_available: ne_available,
            supports_telemetry_filter: true,
        }
    }

    fn current_config_revision(&self) -> u64 {
        self.config_revision.load(Ordering::SeqCst)
    }

    fn next_config_revision(&self) -> u64 {
        self.config_revision.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn current_status(&self) -> ServiceStatus {
        let mut st = self.status.lock().clone();
        st.core_pid = self.sidecar.current_pid();
        st.uptime_secs = self.sidecar.uptime_secs();
        st.restart_count = self.sidecar.restart_count();
        st.config_revision = self.current_config_revision();
        st
    }

    async fn cached_bundle_paths(&self) -> HashMap<String, Vec<String>> {
        let hit = {
            let guard = self.bundle_paths_cache.lock();
            guard.as_ref().and_then(|(ts, map)| {
                (ts.elapsed() < Duration::from_secs(120)).then(|| map.clone())
            })
        };
        if let Some(map) = hit {
            return map;
        }
        let fresh = tokio::task::spawn_blocking(build_bundle_path_map)
            .await
            .unwrap_or_default();
        *self.bundle_paths_cache.lock() = Some((Instant::now(), fresh.clone()));
        fresh
    }

    async fn cached_network_environment(&self) -> NetworkEnvironment {
        let hit = {
            let guard = self.env_cache.lock();
            guard
                .as_ref()
                .and_then(|(ts, env)| (ts.elapsed() < Duration::from_secs(15)).then(|| env.clone()))
        };
        if let Some(env) = hit {
            return env;
        }
        let fresh = tokio::task::spawn_blocking(detect_network_environment)
            .await
            .unwrap_or_default();
        *self.env_cache.lock() = Some((Instant::now(), fresh.clone()));
        fresh
    }

    fn sync_live_connections_flag(&self) {
        let live = self.live_conn_watchers.load(Ordering::Relaxed) > 0;
        if let Some(tc) = self.telemetry_client.lock().as_ref() {
            tc.set_live_connections(live);
        }
    }

    fn discover_local_rulesets(&self) -> HashMap<String, String> {
        let mut map = HashMap::new();
        let mut candidate_dirs = vec![self.work_dir.join("rulesets")];
        let primary = self.primary_rulesets_dir();
        if !candidate_dirs.contains(&primary) {
            candidate_dirs.insert(0, primary);
        }
        if !is_privileged_process()
            && let Some(data_dir) = dirs::data_dir()
        {
            let shared = data_dir.join("CoreFlow").join("rulesets");
            if !candidate_dirs.contains(&shared) {
                candidate_dirs.push(shared);
            }
        }

        for dir in candidate_dirs {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("srs") {
                    continue;
                }
                if let Ok(smeta) = fs::symlink_metadata(&path)
                    && !smeta.file_type().is_symlink()
                    && smeta.is_file()
                    && smeta.len() > 0
                    && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                    && let Ok(canon) = fs::canonicalize(&path)
                {
                    let canon_str = canon.to_string_lossy().into_owned();
                    let sanitized = sanitize_ruleset_stem(stem);
                    map.entry(sanitized).or_insert_with(|| canon_str.clone());
                    map.entry(stem.to_string()).or_insert(canon_str);
                }
            }
        }
        map
    }

    async fn wait_for_inbound_ports(
        &self,
        mixed_port: u16,
        http_port: u16,
        control_api_port: u16,
    ) -> anyhow::Result<()> {
        self.sidecar
            .wait_until_ready(mixed_port, Duration::from_secs(8))
            .await?;
        if http_port != mixed_port {
            self.sidecar
                .wait_until_ready(http_port, Duration::from_secs(5))
                .await?;
        }
        if control_api_port > 0 && control_api_port != mixed_port && control_api_port != http_port {
            self.sidecar
                .wait_until_ready(control_api_port, Duration::from_secs(5))
                .await?;
        }
        Ok(())
    }

    pub(crate) async fn reconcile_core_runtime_selections(
        &self,
        core_kind: CoreKind,
        bundle: &UnifiedIrBundle,
        config_content: &str,
        tc: &TelemetryClient,
        startup_grace: Duration,
    ) -> Result<(), coreflow_adapter::AdapterError> {
        *self.active_compiled_config.lock() = Some((core_kind, config_content.to_string()));
        let plan = build_runtime_selections_for_core(core_kind, bundle, config_content);
        if plan.is_empty() {
            if core_kind == CoreKind::SingBox {
                *self.running_singbox_config.lock() = Some(config_content.to_string());
            } else {
                *self.running_singbox_config.lock() = None;
            }
            return Ok(());
        }
        match tc.apply_runtime_selections(&plan, startup_grace).await {
            Ok(()) => {
                if core_kind == CoreKind::SingBox {
                    *self.running_singbox_config.lock() = Some(config_content.to_string());
                } else {
                    *self.running_singbox_config.lock() = None;
                }
                Ok(())
            }
            Err(err) => {
                *self.running_singbox_config.lock() = None;
                tracing::warn!(
                    "Failed to reconcile {} runtime selections: {err}",
                    core_kind.display_name()
                );
                Err(err)
            }
        }
    }

    pub(crate) async fn reconcile_after_crash_respawn(&self, pid: u32, core_kind: CoreKind) {
        if self.sidecar.is_supervising() && self.sidecar.current_pid() != Some(pid) {
            return;
        }
        let control_api_port = self.status.lock().control_api_port;
        if control_api_port > 0 && self.sidecar.is_supervising() {
            let _ = self
                .sidecar
                .wait_until_ready(control_api_port, Duration::from_secs(5))
                .await;
            if self.sidecar.current_pid() != Some(pid) {
                return;
            }
        }
        let bundle_opt = self.last_bundle.lock().as_ref().map(|(b, _)| b.clone());
        let cfg_opt = self.active_compiled_config.lock().clone();
        let tc_opt = self.telemetry_client.lock().clone();
        if let (Some(bundle), Some((cfg_kind, cfg_text)), Some(tc)) = (bundle_opt, cfg_opt, tc_opt)
            && cfg_kind == core_kind
        {
            let _ = self
                .reconcile_core_runtime_selections(
                    core_kind,
                    &bundle,
                    &cfg_text,
                    &tc,
                    Duration::from_secs(3),
                )
                .await;
        }
        let _ = self.utun_backend.close_all_connections().await;
    }

    fn record_running_status_and_emit(
        &self,
        bundle: &UnifiedIrBundle,
        primary_iface: Option<String>,
    ) -> ServiceStatus {
        let rev = self.next_config_revision();
        let snap = {
            let mut st = self.status.lock();
            st.state = ProxyRunState::Running;
            st.active_core = Some(bundle.runtime.active_core);
            st.engine_mode = Some(bundle.runtime.engine_mode);
            st.routing_mode = Some(bundle.runtime.routing_mode);
            st.default_outbound = Some(bundle.runtime.default_outbound.clone());
            st.config_revision = rev;
            st.core_pid = self.sidecar.current_pid();
            st.uptime_secs = self.sidecar.uptime_secs();
            st.restart_count = self.sidecar.restart_count();
            st.mixed_port = bundle.runtime.mixed_port;
            st.control_api_port = bundle.runtime.control_api_port;
            st.active_interface = primary_iface;
            st.last_error = None;
            st.clone()
        };
        let _ = self.events_tx.send(IpcEvent::StateChanged(snap.clone()));
        snap
    }

    pub async fn start_proxy(
        &self,
        bundle: UnifiedIrBundle,
        core_binary_override: Option<String>,
    ) -> anyhow::Result<ServiceStatus> {
        let _guard = self.lifecycle_lock.lock().await;
        self.start_proxy_with_error_handling(bundle, core_binary_override)
            .await
    }

    async fn start_proxy_with_error_handling(
        &self,
        bundle: UnifiedIrBundle,
        core_binary_override: Option<String>,
    ) -> anyhow::Result<ServiceStatus> {
        let res = self
            .start_proxy_unlocked(bundle, core_binary_override)
            .await;
        if let Err(err) = &res {
            let snap = {
                let mut st = self.status.lock();
                st.state = ProxyRunState::Stopped;
                st.active_core = None;
                st.engine_mode = None;
                st.routing_mode = None;
                st.default_outbound = None;
                st.core_pid = None;
                st.uptime_secs = 0;
                st.config_revision = self.current_config_revision();
                st.last_error = Some(err.to_string());
                st.clone()
            };
            let _ = self.events_tx.send(IpcEvent::StateChanged(snap));
        }
        res
    }

    /// Hot-reloads proxy configuration without tearing down System Proxy or TUN when core kind,
    /// engine mode, and listening ports remain unchanged.
    pub async fn reload_proxy(
        &self,
        bundle: UnifiedIrBundle,
        core_binary_override: Option<String>,
    ) -> anyhow::Result<ServiceStatus> {
        let _guard = self.lifecycle_lock.lock().await;
        self.reload_proxy_unlocked(bundle, core_binary_override)
            .await
    }

    async fn reload_proxy_unlocked(
        &self,
        bundle: UnifiedIrBundle,
        core_binary_override: Option<String>,
    ) -> anyhow::Result<ServiceStatus> {
        validate_interception_configuration(&bundle)?;

        let is_privileged = is_privileged_process();
        let effective_override = if is_privileged {
            if core_binary_override.is_some() {
                tracing::warn!("Privileged mode: ignoring the client-supplied core_binary_path");
            }
            None
        } else {
            core_binary_override
        };

        let can_hot_reload = {
            let st = self.status.lock();
            let prev = self.last_bundle.lock();
            st.state == ProxyRunState::Running
                && st.active_core == Some(bundle.runtime.active_core)
                && st.engine_mode == Some(bundle.runtime.engine_mode)
                && st.mixed_port == bundle.runtime.mixed_port
                && st.control_api_port == bundle.runtime.control_api_port
                && prev.as_ref().is_some_and(|(old_b, old_bin)| {
                    old_b.runtime.tun_enabled == bundle.runtime.tun_enabled
                        && old_b.runtime.tun_stack == bundle.runtime.tun_stack
                        && old_b.runtime.system_proxy_enabled == bundle.runtime.system_proxy_enabled
                        && *old_bin == effective_override
                })
        };

        if !can_hot_reload {
            return self
                .start_proxy_with_error_handling(bundle, effective_override)
                .await;
        }

        let core_kind = bundle.runtime.active_core;
        let engine_mode = bundle.runtime.engine_mode;
        let tun_enabled = bundle.runtime.tun_enabled;
        let cores = Arc::clone(&self.cores);
        let ov_clone = effective_override.clone();
        let binary_path = tokio::task::spawn_blocking(move || {
            cores.resolve_binary(core_kind, ov_clone.as_deref())
        })
        .await
        .map_err(|e| {
            anyhow::anyhow!(coreflow_ir::trf!(
                "解析内核路径任务失败: {e}",
                "Resolving the core path failed: {e}"
            ))
        })?
        .ok_or_else(|| {
            anyhow::anyhow!(coreflow_ir::trf!(
                "未找到 {} 内核二进制文件",
                "{} core binary not found",
                core_kind.display_name()
            ))
        })?;

        let cores_for_hash = Arc::clone(&self.cores);
        let bin_for_hash = binary_path.clone();
        let bin_sha256 =
            tokio::task::spawn_blocking(move || cores_for_hash.cached_sha256(&bin_for_hash))
                .await
                .map_err(|e| {
                    anyhow::anyhow!(coreflow_ir::trf!(
                        "校验内核摘要任务失败: {e}",
                        "Verifying the core digest failed: {e}"
                    ))
                })??;

        let (((primary_iface, primary_gw), primary_gw_v6, disable_ipv6), route_key) =
            tokio::task::spawn_blocking(|| {
                (
                    detect_primary_route_and_ipv6_state(),
                    PrimaryRouteKey::detect(),
                )
            })
            .await
            .unwrap_or((((None, None), None, true), PrimaryRouteKey::default()));
        *self.last_primary_route.lock() = Some(route_key);
        let resolved_bundle_paths = self.cached_bundle_paths().await;
        let local_ruleset_paths = self.discover_local_rulesets();
        let use_dynamic = core_kind == CoreKind::Xray
            || uses_userspace_divert_tun(engine_mode, core_kind, tun_enabled)
            || engine_mode == EngineMode::NeAppProxy;
        let secret = self.active_secret.lock().clone();
        let reuse_dynamic_inbounds = self.active_dynamic_inbounds.lock().clone();
        let prev_dns_port = *self.active_dns_listen_port.lock();
        let local_dns_listen_port = resolve_local_dns_listen_port(
            engine_mode,
            core_kind,
            tun_enabled,
            bundle.runtime.mixed_port,
            bundle.runtime.control_api_port,
            prev_dns_port,
        )?;

        let compile_opts = CompileOptions {
            control_api_secret: secret,
            outbound_interface: primary_iface.clone(),
            use_dynamic_inbound_mapping: use_dynamic,
            dynamic_port_base: 24000,
            resolved_bundle_paths,
            local_ruleset_paths,
            allow_remote_sub_js: false,
            privileged_path_roots: self.privileged_policy_roots(),
            mihomo_smart_supported: self.mihomo_smart_supported(core_kind).await,
            reuse_dynamic_inbounds,
            local_dns_listen_port,
            disable_ipv6,
        };
        let bundle_for_compile = bundle.clone();
        let opts_for_compile = compile_opts.clone();
        let artifact = tokio::task::spawn_blocking(move || {
            compile_bundle(&bundle_for_compile, core_kind, &opts_for_compile)
        })
        .await
        .map_err(|e| {
            anyhow::anyhow!(coreflow_ir::trf!(
                "编译配置任务失败: {e}",
                "Compiling the configuration failed: {e}"
            ))
        })??;

        let tag_labels = build_tag_label_map(&bundle);
        if let Some(tc) = self.telemetry_client.lock().as_ref() {
            tc.set_tag_labels(tag_labels.clone());
        }

        let http_port = if core_kind == CoreKind::Xray {
            bundle.runtime.mixed_port.saturating_add(1)
        } else {
            bundle.runtime.mixed_port
        };

        let mut bypass_pids = vec![std::process::id()];
        if let Some(cur_pid) = self.sidecar.current_pid() {
            bypass_pids.push(cur_pid);
        }

        let plan = build_runtime_interception_plan(
            &bundle,
            engine_mode,
            core_kind,
            http_port,
            local_dns_listen_port,
            &artifact.dynamic_inbounds,
            &tag_labels,
            primary_iface.clone(),
            primary_gw,
            primary_gw_v6,
            bypass_pids,
        );

        // Fast path 0: sing-box zero-restart hot-switch (`PUT /proxies/{selector}` + `PATCH /configs {"mode"}`)
        let running_cfg_opt = self.running_singbox_config.lock().clone();
        let tc_hot_opt = self.telemetry_client.lock().clone();
        if core_kind == CoreKind::SingBox
            && let Some(running_cfg) = running_cfg_opt
            && let Some(tc) = tc_hot_opt
            && let Some(hot_plan) = singbox_hot_switch_plan_for_bundle(
                &running_cfg,
                &artifact.config_content,
                &bundle,
                &compile_opts,
            )
            && (hot_plan.is_empty()
                || tc
                    .apply_runtime_selections(&hot_plan, Duration::from_secs(2))
                    .await
                    .is_ok())
        {
            if !hot_plan.is_empty()
                && let Some(updated_running) =
                    apply_singbox_runtime_selections_to_json(&running_cfg, &hot_plan)
            {
                *self.running_singbox_config.lock() = Some(updated_running.clone());
                *self.active_compiled_config.lock() = Some((CoreKind::SingBox, updated_running));
            } else {
                *self.active_compiled_config.lock() =
                    Some((CoreKind::SingBox, artifact.config_content.clone()));
            }
            let cfg_dest = self.work_dir.join(&artifact.config_filename);
            let _ = write_restricted_config(&cfg_dest, &artifact.config_content);
            *self.active_dynamic_inbounds.lock() = artifact.dynamic_inbounds;
            *self.active_dns_listen_port.lock() = local_dns_listen_port;
            *self.last_bundle.lock() = Some((bundle.clone(), effective_override));
            self.apply_reload_interception_plan(
                engine_mode,
                core_kind,
                &bundle,
                plan,
                &primary_iface,
                http_port,
            )
            .await;
            let _ = self.utun_backend.close_all_connections().await;
            let _ = tc.close_all_connections().await;
            return Ok(self.record_running_status_and_emit(&bundle, primary_iface));
        }

        // Validate in an atomically created 0o600 staging file first so running proxy is NEVER disturbed
        let tmp_config = self.work_dir.join(format!(
            ".staging-{}-{}",
            Uuid::new_v4().simple(),
            artifact.config_filename
        ));
        write_restricted_config(&tmp_config, &artifact.config_content)?;
        if let Err(err) = SidecarManager::validate_config_verified(
            core_kind,
            &binary_path,
            &tmp_config,
            &self.work_dir,
            Some(&bin_sha256),
            is_privileged,
        )
        .await
        {
            let _ = fs::remove_file(&tmp_config);
            return Err(err.into());
        }

        let config_path = self.work_dir.join(&artifact.config_filename);
        fs::rename(&tmp_config, &config_path)?;

        // Fast path 1: Mihomo zero-restart in-process config reload via REST API
        let tc_opt = self.telemetry_client.lock().clone();
        if core_kind == CoreKind::Mihomo
            && let Some(tc) = tc_opt.clone()
            && tc.reload_config(&config_path).await.is_ok()
        {
            let _ = self
                .reconcile_core_runtime_selections(
                    CoreKind::Mihomo,
                    &bundle,
                    &artifact.config_content,
                    &tc,
                    Duration::from_secs(3),
                )
                .await;
            *self.active_dynamic_inbounds.lock() = artifact.dynamic_inbounds;
            *self.active_dns_listen_port.lock() = local_dns_listen_port;
            *self.last_bundle.lock() = Some((bundle.clone(), effective_override));
            self.apply_reload_interception_plan(
                engine_mode,
                core_kind,
                &bundle,
                plan,
                &primary_iface,
                http_port,
            )
            .await;
            let _ = self.utun_backend.close_all_connections().await;
            let _ = tc.close_all_connections().await;
            return Ok(self.record_running_status_and_emit(&bundle, primary_iface));
        }

        // Fast path 2: Seamlessly replace Sidecar child while preserving System Proxy & TUN.
        // If starting or waiting for the new child fails after killing the old process, execute
        // full Fail-Safe rollback so host networking is never left blackholed in a fake Running state.
        let control_api_port =
            parse_local_port(&artifact.control_api_addr).unwrap_or(bundle.runtime.control_api_port);
        let spec = SidecarSpec {
            core_kind,
            binary_path,
            config_path,
            work_dir: self.work_dir.clone(),
            pid_file: self.state_dir.join("core.pid"),
            expected_sha256: Some(bin_sha256),
            require_root_owned: is_privileged,
        };
        let pid = match self.sidecar.start(spec).await {
            Ok(pid) => pid,
            Err(err) => {
                let err_anyhow: anyhow::Error = err.into();
                tracing::error!(
                    "Sidecar restart failed during reload; rolling back host network: {err_anyhow}"
                );
                let _ = self
                    .stop_proxy_unlocked_with_error(Some(err_anyhow.to_string()))
                    .await;
                return Err(err_anyhow);
            }
        };
        if let Err(err) = self
            .wait_for_inbound_ports(bundle.runtime.mixed_port, http_port, control_api_port)
            .await
        {
            tracing::error!(
                "Sidecar inbound readiness failed during reload; rolling back host network: {err}"
            );
            let _ = self
                .stop_proxy_unlocked_with_error(Some(err.to_string()))
                .await;
            return Err(err);
        }

        let tc = match tc_opt {
            Some(existing) => existing,
            None => {
                let fresh = Arc::new(TelemetryClient::new(
                    core_kind,
                    artifact.control_api_addr.clone(),
                    artifact.control_api_secret.clone(),
                ));
                fresh.set_tag_labels(tag_labels);
                fresh.set_live_connections(self.live_conn_watchers.load(Ordering::Relaxed) > 0);
                *self.telemetry_client.lock() = Some(Arc::clone(&fresh));
                fresh
            }
        };
        let _ = self
            .reconcile_core_runtime_selections(
                core_kind,
                &bundle,
                &artifact.config_content,
                &tc,
                Duration::from_secs(3),
            )
            .await;

        *self.active_dynamic_inbounds.lock() = artifact.dynamic_inbounds;
        *self.active_dns_listen_port.lock() = local_dns_listen_port;
        *self.last_bundle.lock() = Some((bundle.clone(), effective_override));

        let mut updated_plan = plan;
        updated_plan.bypass_pids = vec![std::process::id(), pid];
        self.apply_reload_interception_plan(
            engine_mode,
            core_kind,
            &bundle,
            updated_plan,
            &primary_iface,
            http_port,
        )
        .await;
        let _ = self.utun_backend.close_all_connections().await;

        Ok(self.record_running_status_and_emit(&bundle, primary_iface))
    }

    async fn effective_sysproxy_http_port(&self, raw_http_port: u16) -> u16 {
        if let Some(proxy) = self.mitm_proxy.lock().await.as_ref() {
            proxy.listen_addr().port()
        } else {
            raw_http_port
        }
    }

    async fn apply_reload_interception_plan(
        &self,
        engine_mode: EngineMode,
        core_kind: CoreKind,
        bundle: &UnifiedIrBundle,
        mut plan: InterceptionPlan,
        primary_iface: &Option<String>,
        http_port: u16,
    ) {
        let sys_http_port = self.effective_sysproxy_http_port(http_port).await;
        match engine_mode {
            EngineMode::SystemProxy => {
                plan.http_port = Some(sys_http_port);
                let _ = self.sys_proxy_backend.reload_rules(plan).await;
            }
            EngineMode::UtunSplit | EngineMode::WinDivert => {
                if uses_userspace_divert_tun(engine_mode, core_kind, bundle.runtime.tun_enabled) {
                    let _ = self.utun_backend.reload_rules(plan).await;
                    self.sync_utun_snapshot_routes().await;
                }
                if should_enable_companion_system_proxy(engine_mode, core_kind, bundle) {
                    let sys_plan = InterceptionPlan {
                        mode: EngineMode::SystemProxy,
                        mixed_port: bundle.runtime.mixed_port,
                        http_port: Some(sys_http_port),
                        bypass_domains: bundle.runtime.system_proxy_bypass.clone(),
                        primary_interface: primary_iface.clone(),
                        ..Default::default()
                    };
                    let ok = if self.guard.status_flags().1 {
                        self.sys_proxy_backend.reload_rules(sys_plan).await.is_ok()
                    } else {
                        self.sys_proxy_backend.start(sys_plan).await.is_ok()
                    };
                    let cur_utun = self.guard.status_flags().0;
                    self.guard.set_active_flags(cur_utun, ok);
                } else if self.guard.status_flags().1 {
                    let _ = self.sys_proxy_backend.stop().await;
                    let cur_utun = self.guard.status_flags().0;
                    self.guard.set_active_flags(cur_utun, false);
                }
            }
            EngineMode::NeAppProxy => {
                let _ = self.ne_backend.reload_rules(plan).await;
            }
        }
    }

    /// Sub-millisecond policy group hot-switch via Clash REST API (`PUT /proxies/{group}`),
    /// supporting `bundle: None` via `self.last_bundle` (`IR-11`).
    pub async fn select_proxy_group(
        &self,
        group_id: GroupId,
        target: OutboundTarget,
        bundle_opt: Option<UnifiedIrBundle>,
    ) -> anyhow::Result<ServiceStatus> {
        let _guard = self.lifecycle_lock.lock().await;
        let is_running = self.status.lock().state == ProxyRunState::Running;

        let (mut bundle, diverged_from_running, prev_override) = match bundle_opt {
            Some(mut b) => {
                if let Some(g) = b.proxy_groups.iter_mut().find(|g| g.id == group_id) {
                    g.selected = Some(target.clone());
                }
                let (diverged, prev_ov) = match self.last_bundle.lock().as_ref() {
                    Some((prev_b, prev_ov)) => (
                        bundle_diverged_beyond_group_selection(prev_b, &b, group_id, &target),
                        prev_ov.clone(),
                    ),
                    None => (true, None),
                };
                (b, diverged, prev_ov)
            }
            None => {
                let (mut cached, prev_ov) = self
                    .last_bundle
                    .lock()
                    .as_ref()
                    .map(|(b, ov)| (b.clone(), ov.clone()))
                    .ok_or_else(|| {
                        anyhow::anyhow!(coreflow_ir::trf!(
                            "守护服务尚未缓存运行配置，请附带完整配置重试",
                            "The service has no cached configuration yet; retry with the full configuration"
                        ))
                    })?;
                if let Some(g) = cached.proxy_groups.iter_mut().find(|g| g.id == group_id) {
                    g.selected = Some(target.clone());
                }
                (cached, false, prev_ov)
            }
        };

        if !is_running {
            if let Some(saved) = self.last_bundle.lock().as_mut() {
                saved.0 = bundle;
            }
            return Ok(self.current_status());
        }

        if diverged_from_running {
            return self.reload_proxy_unlocked(bundle, prev_override).await;
        }

        let core_kind = bundle.runtime.active_core;
        let engine_mode = bundle.runtime.engine_mode;
        let tun_enabled = bundle.runtime.tun_enabled;
        let selector_tag = group_tag(group_id);
        let target_tag = resolve_select_group_target_tag(core_kind, &target, &bundle);

        let ((primary_iface, primary_gw), primary_gw_v6, disable_ipv6) =
            tokio::task::spawn_blocking(detect_primary_route_and_ipv6_state)
                .await
                .unwrap_or(((None, None), None, true));
        let resolved_bundle_paths = self.cached_bundle_paths().await;
        let local_ruleset_paths = self.discover_local_rulesets();
        let secret = self.active_secret.lock().clone();
        let use_dynamic = core_kind == CoreKind::Xray
            || uses_userspace_divert_tun(engine_mode, core_kind, tun_enabled)
            || engine_mode == EngineMode::NeAppProxy;
        let reuse_dynamic_inbounds = self.active_dynamic_inbounds.lock().clone();
        let local_dns_listen_port = resolve_local_dns_listen_port(
            engine_mode,
            core_kind,
            tun_enabled,
            bundle.runtime.mixed_port,
            bundle.runtime.control_api_port,
            *self.active_dns_listen_port.lock(),
        )?;
        let opts = CompileOptions {
            control_api_secret: secret,
            outbound_interface: primary_iface.clone(),
            use_dynamic_inbound_mapping: use_dynamic,
            dynamic_port_base: 24000,
            resolved_bundle_paths,
            local_ruleset_paths,
            allow_remote_sub_js: false,
            privileged_path_roots: self.privileged_policy_roots(),
            mihomo_smart_supported: self.mihomo_smart_supported(core_kind).await,
            reuse_dynamic_inbounds,
            local_dns_listen_port,
            disable_ipv6,
        };
        let bundle_for_compile = bundle.clone();
        let artifact = tokio::task::spawn_blocking(move || {
            compile_bundle(&bundle_for_compile, core_kind, &opts)
        })
        .await
        .map_err(|e| {
            anyhow::anyhow!(coreflow_ir::trf!(
                "编译配置任务失败: {e}",
                "Compiling the configuration failed: {e}"
            ))
        })??;

        let tc_opt = self.telemetry_client.lock().clone();
        if matches!(core_kind, CoreKind::SingBox | CoreKind::Mihomo)
            && let Some(tc) = tc_opt
            && tc.select_proxy(&selector_tag, &target_tag).await.is_ok()
        {
            let tag_labels = build_tag_label_map(&bundle);
            tc.set_tag_labels(tag_labels.clone());
            if core_kind == CoreKind::SingBox {
                let delta = coreflow_adapter::RuntimeSelections {
                    selections: vec![(selector_tag, target_tag)],
                    mode: None,
                };
                let updated = self
                    .running_singbox_config
                    .lock()
                    .as_deref()
                    .and_then(|cfg| apply_singbox_runtime_selections_to_json(cfg, &delta));
                if let Some(cfg) = updated {
                    *self.running_singbox_config.lock() = Some(cfg.clone());
                    *self.active_compiled_config.lock() = Some((CoreKind::SingBox, cfg));
                } else {
                    *self.active_compiled_config.lock() =
                        Some((CoreKind::SingBox, artifact.config_content.clone()));
                }
            } else {
                *self.active_compiled_config.lock() =
                    Some((core_kind, artifact.config_content.clone()));
            }

            let _ = write_restricted_config(
                &self.work_dir.join(&artifact.config_filename),
                &artifact.config_content,
            );
            *self.active_dynamic_inbounds.lock() = artifact.dynamic_inbounds.clone();
            *self.active_dns_listen_port.lock() = local_dns_listen_port;

            let http_port = if core_kind == CoreKind::Xray {
                bundle.runtime.mixed_port.saturating_add(1)
            } else {
                bundle.runtime.mixed_port
            };
            let mut bypass_pids = vec![std::process::id()];
            if let Some(cur_pid) = self.sidecar.current_pid() {
                bypass_pids.push(cur_pid);
            }
            let plan = build_runtime_interception_plan(
                &bundle,
                engine_mode,
                core_kind,
                http_port,
                local_dns_listen_port,
                &artifact.dynamic_inbounds,
                &tag_labels,
                primary_iface.clone(),
                primary_gw,
                primary_gw_v6,
                bypass_pids,
            );
            self.apply_reload_interception_plan(
                engine_mode,
                core_kind,
                &bundle,
                plan,
                &primary_iface,
                http_port,
            )
            .await;
            let _ = self.utun_backend.close_all_connections().await;
            let _ = tc.close_all_connections().await;

            let status = self.record_running_status_and_emit(&bundle, primary_iface);
            if let Some(saved) = self.last_bundle.lock().as_mut() {
                saved.0 = std::mem::take(&mut bundle);
            } else {
                *self.last_bundle.lock() = Some((bundle, prev_override));
            }
            return Ok(status);
        }

        self.reload_proxy_unlocked(bundle, prev_override).await
    }

    async fn start_proxy_unlocked(
        &self,
        bundle: UnifiedIrBundle,
        core_binary_override: Option<String>,
    ) -> anyhow::Result<ServiceStatus> {
        self.stop_proxy_unlocked().await?;

        {
            let mut st = self.status.lock();
            st.state = ProxyRunState::Starting;
            st.last_error = None;
        }

        validate_interception_configuration(&bundle)?;

        let core_kind = bundle.runtime.active_core;
        let engine_mode = bundle.runtime.engine_mode;
        let tun_enabled = bundle.runtime.tun_enabled;
        let is_privileged = is_privileged_process();

        if matches!(engine_mode, EngineMode::UtunSplit | EngineMode::WinDivert)
            && tun_enabled
            && !is_privileged
        {
            anyhow::bail!(coreflow_ir::trf!(
                "透明虚拟网卡 (TUN) 模式需要系统提权守护服务权限。请先切换为「轻量模式 · 系统代理」立即使用，或在设置中点击「一键授权启用守护服务」。",
                "TUN mode needs the privileged system service. Switch to System Proxy mode to continue now, or run the one-click service authorization in Settings."
            ));
        }

        let effective_override = if is_privileged {
            if core_binary_override.is_some() {
                tracing::warn!("Privileged mode: ignoring the client-supplied core_binary_path");
            }
            None
        } else {
            core_binary_override
        };

        let http_port = if core_kind == CoreKind::Xray {
            bundle.runtime.mixed_port.saturating_add(1)
        } else {
            bundle.runtime.mixed_port
        };

        // Pre-verify local loopback ports are free BEFORE spawning sidecar or mutating host network
        SidecarManager::ensure_local_port_available(bundle.runtime.mixed_port)?;
        if http_port != bundle.runtime.mixed_port {
            SidecarManager::ensure_local_port_available(http_port)?;
        }
        SidecarManager::ensure_local_port_available(bundle.runtime.control_api_port)?;
        let local_dns_listen_port = resolve_local_dns_listen_port(
            engine_mode,
            core_kind,
            tun_enabled,
            bundle.runtime.mixed_port,
            bundle.runtime.control_api_port,
            None,
        )?;

        let cores = Arc::clone(&self.cores);
        let ov_clone = effective_override.clone();
        let binary_path = tokio::task::spawn_blocking(move || {
            cores.resolve_binary(core_kind, ov_clone.as_deref())
        })
        .await
        .map_err(|e| {
            anyhow::anyhow!(coreflow_ir::trf!(
                "解析内核路径任务失败: {e}",
                "Resolving the core path failed: {e}"
            ))
        })?
        .ok_or_else(|| {
            anyhow::anyhow!(coreflow_ir::trf!(
                "未找到 {} 内核二进制文件，请在「内核与设置」页面下载或安装后重试",
                "{} core binary not found; download or install it on the Cores & Settings page and retry",
                core_kind.display_name()
            ))
        })?;

        let cores_for_hash = Arc::clone(&self.cores);
        let bin_for_hash = binary_path.clone();
        let bin_sha256 =
            tokio::task::spawn_blocking(move || cores_for_hash.cached_sha256(&bin_for_hash))
                .await
                .map_err(|e| {
                    anyhow::anyhow!(coreflow_ir::trf!(
                        "校验内核摘要任务失败: {e}",
                        "Verifying the core digest failed: {e}"
                    ))
                })??;

        let (((primary_iface, primary_gw), primary_gw_v6, disable_ipv6), initial_route_key) =
            tokio::task::spawn_blocking(|| {
                (
                    detect_primary_route_and_ipv6_state(),
                    PrimaryRouteKey::detect(),
                )
            })
            .await
            .unwrap_or((((None, None), None, true), PrimaryRouteKey::default()));
        *self.last_primary_route.lock() = Some(initial_route_key);
        let resolved_bundle_paths = self.cached_bundle_paths().await;
        let local_ruleset_paths = self.discover_local_rulesets();
        let use_userspace_divert = uses_userspace_divert_tun(engine_mode, core_kind, tun_enabled);
        let use_dynamic = core_kind == CoreKind::Xray
            || use_userspace_divert
            || engine_mode == EngineMode::NeAppProxy;
        let secret = format!("cf-{}", Uuid::new_v4().simple());
        *self.active_secret.lock() = secret.clone();

        let compile_opts = CompileOptions {
            control_api_secret: secret,
            outbound_interface: primary_iface.clone(),
            use_dynamic_inbound_mapping: use_dynamic,
            dynamic_port_base: 24000,
            resolved_bundle_paths,
            local_ruleset_paths,
            allow_remote_sub_js: false,
            privileged_path_roots: self.privileged_policy_roots(),
            mihomo_smart_supported: self.mihomo_smart_supported(core_kind).await,
            reuse_dynamic_inbounds: Vec::new(),
            local_dns_listen_port,
            disable_ipv6,
        };

        let bundle_for_compile = bundle.clone();
        let artifact = tokio::task::spawn_blocking(move || {
            compile_bundle(&bundle_for_compile, core_kind, &compile_opts)
        })
        .await
        .map_err(|e| {
            anyhow::anyhow!(coreflow_ir::trf!(
                "编译内核配置任务失败: {e}",
                "Compiling the core configuration failed: {e}"
            ))
        })??;

        // Write atomically with 0o600 + O_NOFOLLOW before verified preflight validation
        let staging_path = self.work_dir.join(format!(
            ".staging-{}-{}",
            Uuid::new_v4().simple(),
            artifact.config_filename
        ));
        write_restricted_config(&staging_path, &artifact.config_content)?;

        if let Err(err) = SidecarManager::validate_config_verified(
            core_kind,
            &binary_path,
            &staging_path,
            &self.work_dir,
            Some(&bin_sha256),
            is_privileged,
        )
        .await
        {
            let _ = fs::remove_file(&staging_path);
            return Err(err.into());
        }

        let config_path = self.work_dir.join(&artifact.config_filename);
        fs::rename(&staging_path, &config_path)?;

        let will_touch_dns =
            matches!(engine_mode, EngineMode::UtunSplit | EngineMode::WinDivert) && tun_enabled;
        let will_touch_proxy = engine_mode == EngineMode::SystemProxy
            || (matches!(engine_mode, EngineMode::UtunSplit | EngineMode::WinDivert)
                && bundle.runtime.system_proxy_enabled);
        let initial_utun = will_touch_dns.then(|| default_core_tun_name().to_string());

        // Fail-safe invariant: never touch routes, DNS or system proxy without a durable snapshot to
        // roll back to after a crash.
        let guard_for_snap = Arc::clone(&self.guard);
        let snapshot_res = tokio::task::spawn_blocking(move || {
            guard_for_snap.capture_snapshot_with_scope(
                initial_utun,
                will_touch_dns,
                will_touch_proxy,
            )
        })
        .await
        .map_err(|e| anyhow::anyhow!("snapshot task failed: {e}"))
        .and_then(|res| res);
        if let Err(err) = snapshot_res {
            return Err(anyhow::anyhow!(coreflow_ir::trf!(
                "写入宿主网络安全快照失败，已中止启动以免无法回滚网络设置: {err}",
                "Failed to write the host network safety snapshot; start aborted so network settings can always be rolled back: {err}"
            )));
        }

        let control_api_port =
            parse_local_port(&artifact.control_api_addr).unwrap_or(bundle.runtime.control_api_port);
        let spec = SidecarSpec {
            core_kind,
            binary_path,
            config_path,
            work_dir: self.work_dir.clone(),
            pid_file: self.state_dir.join("core.pid"),
            expected_sha256: Some(bin_sha256),
            require_root_owned: is_privileged,
        };
        let pid = match self.sidecar.start(spec).await {
            Ok(pid) => pid,
            Err(err) => {
                let guard_rb = Arc::clone(&self.guard);
                let _ = tokio::task::spawn_blocking(move || guard_rb.recover_if_dirty()).await;
                return Err(err.into());
            }
        };

        if let Err(err) = self
            .wait_for_inbound_ports(bundle.runtime.mixed_port, http_port, control_api_port)
            .await
        {
            let _ = self.sidecar.stop().await;
            let guard_rb = Arc::clone(&self.guard);
            let _ = tokio::task::spawn_blocking(move || guard_rb.recover_if_dirty()).await;
            return Err(err);
        }

        let tag_labels = build_tag_label_map(&bundle);
        let plan = build_runtime_interception_plan(
            &bundle,
            engine_mode,
            core_kind,
            http_port,
            local_dns_listen_port,
            &artifact.dynamic_inbounds,
            &tag_labels,
            primary_iface.clone(),
            primary_gw,
            primary_gw_v6,
            vec![std::process::id(), pid],
        );

        let mut sys_proxy_active = false;
        let mut active_utun = None;
        let mut backend_err: Option<anyhow::Error> = None;

        match engine_mode {
            EngineMode::SystemProxy => {
                if let Err(err) = self.sys_proxy_backend.start(plan).await {
                    backend_err = Some(err.into());
                } else {
                    sys_proxy_active = true;
                }
            }
            EngineMode::UtunSplit | EngineMode::WinDivert => {
                if use_userspace_divert {
                    if let Err(err) = self.utun_backend.start(plan).await {
                        backend_err = Some(err.into());
                    } else {
                        active_utun = Some(self.resolve_active_utun_label(true));
                        self.sync_utun_snapshot_routes().await;
                    }
                } else if tun_enabled {
                    let tun_label = default_core_tun_name().to_string();
                    active_utun = Some(tun_label.clone());
                    let guard_routes = Arc::clone(&self.guard);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = guard_routes.update_snapshot_routes(Some(tun_label), Vec::new());
                    })
                    .await;
                    // sing-box excludes private ranges from its TUN routes and macOS prefers the
                    // connected route to a LAN resolver anyway: steer system DNS into the TUN.
                    #[cfg(target_os = "macos")]
                    if core_kind == CoreKind::SingBox {
                        let _ = tokio::task::spawn_blocking(
                            coreflow_divert::macos::point_network_services_dns_at_tun_sentinel,
                        )
                        .await;
                    }
                }
                if backend_err.is_none() {
                    if should_enable_companion_system_proxy(engine_mode, core_kind, &bundle) {
                        let sys_plan = InterceptionPlan {
                            mode: EngineMode::SystemProxy,
                            mixed_port: bundle.runtime.mixed_port,
                            http_port: Some(http_port),
                            bypass_domains: bundle.runtime.system_proxy_bypass.clone(),
                            primary_interface: primary_iface.clone(),
                            ..Default::default()
                        };
                        if let Err(err) = self.sys_proxy_backend.start(sys_plan).await {
                            tracing::warn!(
                                "Enabling the system proxy alongside TUN mode failed: {err}"
                            );
                        } else {
                            sys_proxy_active = true;
                        }
                    } else {
                        if bundle.runtime.system_proxy_enabled {
                            tracing::info!(
                                "Skipping companion system proxy in userspace divert mode so per-app rules are enforced"
                            );
                        }
                        let _ = self.sys_proxy_backend.stop().await;
                    }
                }
            }
            EngineMode::NeAppProxy => {
                if let Err(err) = self.ne_backend.start(plan).await {
                    backend_err = Some(err.into());
                }
            }
        }

        if let Some(err) = backend_err {
            let _ = self.utun_backend.stop().await;
            let _ = self.sys_proxy_backend.stop().await;
            let _ = self.ne_backend.stop().await;
            let _ = self.sidecar.stop().await;
            let guard_rb = Arc::clone(&self.guard);
            let _ = tokio::task::spawn_blocking(move || guard_rb.recover_if_dirty()).await;
            return Err(err);
        }

        self.guard.set_active_flags(active_utun, sys_proxy_active);
        *self.active_mode.lock() = Some(engine_mode);
        *self.active_dynamic_inbounds.lock() = artifact.dynamic_inbounds;
        *self.active_dns_listen_port.lock() = local_dns_listen_port;
        *self.last_bundle.lock() = Some((bundle.clone(), effective_override));

        let telemetry_client = Arc::new(TelemetryClient::new(
            core_kind,
            artifact.control_api_addr,
            artifact.control_api_secret,
        ));
        telemetry_client.set_tag_labels(tag_labels);
        telemetry_client.set_live_connections(self.live_conn_watchers.load(Ordering::Relaxed) > 0);
        let _ = self
            .reconcile_core_runtime_selections(
                core_kind,
                &bundle,
                &artifact.config_content,
                &telemetry_client,
                Duration::from_secs(3),
            )
            .await;
        *self.telemetry_client.lock() = Some(Arc::clone(&telemetry_client));

        // Start unified telemetry aggregator gated on live watcher counts (`live_traffic_watchers`, `live_conn_watchers`)
        let weak_rt = self.weak_self();
        let bridge_handle = if use_userspace_divert {
            let divert_telemetry = self.utun_backend.telemetry();
            tokio::spawn(async move {
                let mut traffic_ticker = tokio::time::interval(Duration::from_secs(1));
                traffic_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut conn_ticker = tokio::time::interval(Duration::from_millis(500));
                conn_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = traffic_ticker.tick() => {
                            let Some(rt) = weak_rt.upgrade() else { break; };
                            if rt.live_traffic_watchers.load(Ordering::Relaxed) > 0 {
                                let tick = divert_telemetry.sample_traffic_tick();
                                let _ = rt.events_tx.send(IpcEvent::TrafficTick(tick));
                            }
                        }
                        _ = conn_ticker.tick() => {
                            let Some(rt) = weak_rt.upgrade() else { break; };
                            if rt.live_conn_watchers.load(Ordering::Relaxed) > 0 {
                                let conns = divert_telemetry.snapshot_connections();
                                rt.auditor.ingest_live_connections(&to_live_observations(&conns));
                                let _ = rt.events_tx.send(IpcEvent::ConnectionsSnapshot(conns));
                            }
                        }
                    }
                }
            })
        } else {
            let (tx, mut rx) = mpsc::channel(64);
            let stream_handle = telemetry_client.spawn_stream(tx);
            *self.telemetry_stream_task.lock() = Some(stream_handle);
            tokio::spawn(async move {
                while let Some(update) = rx.recv().await {
                    let Some(rt) = weak_rt.upgrade() else {
                        break;
                    };
                    match update {
                        TelemetryUpdate::Traffic(tick) => {
                            if rt.live_traffic_watchers.load(Ordering::Relaxed) > 0 {
                                let _ = rt.events_tx.send(IpcEvent::TrafficTick(tick));
                            }
                        }
                        TelemetryUpdate::Connections(conns) => {
                            rt.auditor
                                .ingest_live_connections(&to_live_observations(&conns));
                            if rt.live_conn_watchers.load(Ordering::Relaxed) > 0 {
                                let _ = rt.events_tx.send(IpcEvent::ConnectionsSnapshot(conns));
                            }
                        }
                    }
                }
            })
        };
        *self.telemetry_task.lock() = Some(bridge_handle);

        let running_status = self.record_running_status_and_emit(&bundle, primary_iface);
        self.warn_if_conflicting_proxy_processes(engine_mode, tun_enabled, Some(pid))
            .await;

        Ok(running_status)
    }

    async fn warn_if_conflicting_proxy_processes(
        &self,
        engine_mode: EngineMode,
        tun_enabled: bool,
        sidecar_pid: Option<u32>,
    ) {
        if !matches!(engine_mode, EngineMode::UtunSplit | EngineMode::WinDivert) || !tun_enabled {
            return;
        }
        let self_pid = std::process::id();
        let managed_cores_dir = self.cores.cores_dir().to_path_buf();
        let conflicts = tokio::task::spawn_blocking(move || {
            let procs = list_running_processes();
            detect_conflicting_proxy_processes(&procs, self_pid, sidecar_pid, &managed_cores_dir)
        })
        .await
        .unwrap_or_default();
        if conflicts.is_empty() {
            return;
        }
        let joined = conflicts.join(", ");
        tracing::warn!(
            conflicting_processes = %joined,
            "Detected active third-party proxy/TUN processes while starting TUN mode"
        );
        let _ = self.events_tx.send(IpcEvent::Alert {
            severity: DiagnosticSeverity::Warning,
            title: coreflow_ir::i18n::tr(
                "检测到其他代理软件正在运行",
                "Conflicting third-party proxy detected",
            )
            .to_string(),
            message: coreflow_ir::trf!(
                "检测到宿主机正在运行 {joined}，可能与 CoreFlow TUN 虚拟网卡争夺系统路由或 DNS；如遇断流或分流异常，请完全退出该代理软件。",
                "Detected {joined} running on this host, which may compete with CoreFlow TUN for system routes or DNS. Quit the other proxy tool if you experience routing conflicts."
            ),
            recent_logs: Vec::new(),
        });
    }

    fn weak_self(&self) -> Weak<Self> {
        self.self_weak.clone()
    }

    pub async fn stop_proxy_internal(&self) -> anyhow::Result<ServiceStatus> {
        let _guard = self.lifecycle_lock.lock().await;
        self.stop_proxy_unlocked().await
    }

    async fn stop_proxy_unlocked(&self) -> anyhow::Result<ServiceStatus> {
        self.stop_proxy_unlocked_with_error(None).await
    }

    async fn stop_proxy_unlocked_with_error(
        &self,
        last_error: Option<String>,
    ) -> anyhow::Result<ServiceStatus> {
        if let Some(task) = self.telemetry_task.lock().take() {
            task.abort();
        }
        if let Some(stream_task) = self.telemetry_stream_task.lock().take() {
            stream_task.abort();
        }
        *self.telemetry_client.lock() = None;

        if let Some(proxy) = self.mitm_proxy.lock().await.take() {
            proxy.stop();
        }

        let _ = self.utun_backend.stop().await;
        let _ = self.sys_proxy_backend.stop().await;
        let _ = self.ne_backend.stop().await;
        let _ = self.sidecar.stop().await;
        let guard_rb = Arc::clone(&self.guard);
        let _ = tokio::task::spawn_blocking(move || guard_rb.recover_if_dirty()).await;
        self.auditor.mark_all_closed();
        self.active_dynamic_inbounds.lock().clear();
        *self.active_dns_listen_port.lock() = None;
        *self.active_mode.lock() = None;
        *self.last_primary_route.lock() = None;
        *self.last_bundle.lock() = None;
        *self.running_singbox_config.lock() = None;
        *self.active_compiled_config.lock() = None;
        self.needs_post_wake_restart.store(false, Ordering::SeqCst);
        *self.suppressed_circuit_break.lock() = None;

        let snap = {
            let mut st = self.status.lock();
            st.state = ProxyRunState::Stopped;
            st.active_core = None;
            st.engine_mode = None;
            st.routing_mode = None;
            st.default_outbound = None;
            st.core_pid = None;
            st.uptime_secs = 0;
            st.config_revision = self.current_config_revision();
            if let Some(err) = last_error {
                st.last_error = Some(err);
            }
            st.clone()
        };
        let _ = self.events_tx.send(IpcEvent::StateChanged(snap.clone()));
        Ok(snap)
    }

    /// Builds capture status. Key material is only generated when `generate` is `Some` (an
    /// explicit user request); status queries never create a root CA.
    async fn build_mitm_ca_info(&self, generate: Option<bool>) -> Result<MitmCaInfo, String> {
        let mitm_parent = self.mitm_parent_dir();
        let ca = tokio::task::spawn_blocking(move || match generate {
            Some(regenerate) => ensure_or_generate_mitm_ca(&mitm_parent, regenerate).map(Some),
            None => Ok(inspect_existing_mitm_ca(&mitm_parent)),
        })
        .await
        .map_err(|e| format!("MITM CA task failed: {e}"))??;

        let capture_enabled = self.mitm_proxy.lock().await.is_some();
        let captured_requests: Vec<CapturedHttpEntry> = self
            .http_capture
            .recent(100)
            .into_iter()
            .map(|item| {
                let mut request_headers = Vec::new();
                if !item.host.is_empty() {
                    request_headers.push(("Host".to_string(), item.host.clone()));
                }
                if let Some(app) = item.client_app {
                    request_headers.push(("X-Client-App".to_string(), app));
                }
                let mut response_headers = Vec::new();
                if let Some(ref ct) = item.content_type {
                    response_headers.push(("Content-Type".to_string(), ct.clone()));
                }
                CapturedHttpEntry {
                    id: item.id,
                    method: item.method,
                    url: item.url,
                    host: item.host,
                    status_code: item.status_code,
                    content_type: item.content_type,
                    request_headers,
                    response_headers,
                    // MitmCaptureProxy inspects request/response headers without buffering cleartext
                    // bodies in RAM; leave previews empty rather than fabricating "<N> B" strings.
                    request_body_preview: String::new(),
                    response_body_preview: String::new(),
                    duration_ms: item.latency_ms,
                    timestamp: item.timestamp,
                }
            })
            .collect();

        let ca = ca.unwrap_or_default();
        Ok(MitmCaInfo {
            cert_pem_path: ca.cert_pem_path.to_string_lossy().into_owned(),
            cert_fingerprint: ca.cert_fingerprint_sha256,
            trust_command: ca.trust_command,
            untrust_command: ca.untrust_command,
            system_trusted: ca.system_trusted,
            capture_enabled,
            captured_requests,
        })
    }

    async fn toggle_mitm_capture(&self, enabled: bool) -> Result<MitmCaInfo, String> {
        let (is_running, mixed_port, active_core, active_iface) = {
            let st = self.status.lock();
            (
                st.state == ProxyRunState::Running,
                st.mixed_port,
                st.active_core,
                st.active_interface.clone(),
            )
        };
        let raw_http_port = if active_core == Some(CoreKind::Xray) {
            mixed_port.saturating_add(1)
        } else {
            mixed_port
        };

        if enabled {
            if !is_running || mixed_port == 0 {
                return Err(coreflow_ir::i18n::tr(
                    "请先启动代理后再开启 HTTP 抓包监听",
                    "Start the proxy before enabling HTTP capture",
                )
                .to_string());
            }
            let capture_port = {
                let mut guard = self.mitm_proxy.lock().await;
                if let Some(existing) = guard.as_ref() {
                    existing.listen_addr().port()
                } else {
                    let proxy =
                        MitmCaptureProxy::start(0, raw_http_port, Arc::clone(&self.http_capture))
                            .await?;
                    let p = proxy.listen_addr().port();
                    *guard = Some(proxy);
                    p
                }
            };

            if self.guard.status_flags().1 {
                let bypass_domains = self
                    .last_bundle
                    .lock()
                    .as_ref()
                    .map(|(b, _)| b.runtime.system_proxy_bypass.clone())
                    .unwrap_or_default();
                let sys_plan = InterceptionPlan {
                    mode: EngineMode::SystemProxy,
                    mixed_port,
                    http_port: Some(capture_port),
                    bypass_domains,
                    primary_interface: active_iface,
                    ..Default::default()
                };
                let _ = self.sys_proxy_backend.reload_rules(sys_plan).await;
            }
        } else {
            let had_proxy = {
                let mut guard = self.mitm_proxy.lock().await;
                if let Some(proxy) = guard.take() {
                    proxy.stop();
                    true
                } else {
                    false
                }
            };
            if had_proxy && is_running && self.guard.status_flags().1 {
                let bypass_domains = self
                    .last_bundle
                    .lock()
                    .as_ref()
                    .map(|(b, _)| b.runtime.system_proxy_bypass.clone())
                    .unwrap_or_default();
                let sys_plan = InterceptionPlan {
                    mode: EngineMode::SystemProxy,
                    mixed_port,
                    http_port: Some(raw_http_port),
                    bypass_domains,
                    primary_interface: active_iface,
                    ..Default::default()
                };
                let _ = self.sys_proxy_backend.reload_rules(sys_plan).await;
            }
        }

        self.build_mitm_ca_info(None).await
    }

    pub async fn handle_request(&self, req: IpcRequest) -> IpcResult {
        self.handle_request_with_privilege(req, is_privileged_process())
            .await
    }

    pub(crate) async fn handle_request_with_privilege(
        &self,
        req: IpcRequest,
        is_privileged: bool,
    ) -> IpcResult {
        #[cfg(test)]
        {
            let delay = self
                .request_test_delay_hook
                .lock()
                .as_ref()
                .and_then(|hook| hook(&req));
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
        }

        // Network fetches and parsing of remote content need no privileges: a root / LocalSystem
        // daemon leaves them to the desktop client process to keep its own attack surface small.
        if req.is_client_only() && is_privileged {
            return IpcResult::Err {
                code: HANDLED_BY_CLIENT_CODE.to_string(),
                message: coreflow_ir::i18n::tr(
                    "系统提权守护服务不执行订阅拉取、规则集下载、WebDAV、出口检测、更新检查与任意目标测速，这些操作由桌面客户端直接完成",
                    "The privileged service does not run subscription fetches, rule-set downloads, WebDAV, exit-IP checks, update checks or arbitrary-target probes; the desktop client performs them itself",
                )
                .to_string(),
            };
        }
        match req {
            IpcRequest::AuthHello {
                protocol_version,
                dev_token,
                ui_language,
                ..
            } => {
                if let Some(code) = ui_language.as_deref() {
                    coreflow_ir::i18n::set_message_lang_code(code);
                }
                if protocol_version != IPC_PROTOCOL_VERSION {
                    return IpcResult::Err {
                        code: "PROTOCOL_MISMATCH".to_string(),
                        message: coreflow_ir::trf!(
                            "守护服务 IPC 协议版本 ({IPC_PROTOCOL_VERSION}) 与客户端 ({protocol_version}) 不兼容，请重新执行一键授权以升级守护服务",
                            "The service IPC protocol ({IPC_PROTOCOL_VERSION}) is incompatible with this client ({protocol_version}); re-run the one-click authorization to upgrade the service"
                        ),
                    };
                }
                if let Some(expected) = self.ipc_token.lock().clone()
                    && dev_token.as_deref() != Some(expected.as_str())
                {
                    return IpcResult::Err {
                        code: "UNAUTHORIZED".to_string(),
                        message: coreflow_ir::i18n::tr(
                            "IPC 鉴权令牌无效",
                            "Invalid IPC authentication token",
                        )
                        .to_string(),
                    };
                }
                IpcResult::Ok {
                    data: IpcResponseData::Hello(self.capabilities()),
                }
            }
            IpcRequest::SetMessageLanguage { code } => {
                coreflow_ir::i18n::set_message_lang_code(&code);
                IpcResult::Ok {
                    data: IpcResponseData::Ack,
                }
            }
            IpcRequest::ProxyStart {
                bundle,
                core_binary_path,
            } => match self.start_proxy(bundle, core_binary_path).await {
                Ok(status) => IpcResult::Ok {
                    data: IpcResponseData::Status(status),
                },
                Err(err) => IpcResult::Err {
                    code: "PROXY_START_FAILED".to_string(),
                    message: err.to_string(),
                },
            },
            IpcRequest::ProxyReload {
                bundle,
                core_binary_path,
            } => match self.reload_proxy(bundle, core_binary_path).await {
                Ok(status) => IpcResult::Ok {
                    data: IpcResponseData::Status(status),
                },
                Err(err) => IpcResult::Err {
                    code: "PROXY_RELOAD_FAILED".to_string(),
                    message: err.to_string(),
                },
            },
            IpcRequest::SelectProxyGroup {
                group_id,
                target,
                bundle,
            } => match self.select_proxy_group(group_id, target, bundle).await {
                Ok(status) => IpcResult::Ok {
                    data: IpcResponseData::Status(status),
                },
                Err(err) => IpcResult::Err {
                    code: "PROXY_SELECT_FAILED".to_string(),
                    message: err.to_string(),
                },
            },
            IpcRequest::ProxyStop => match self.stop_proxy_internal().await {
                Ok(status) => IpcResult::Ok {
                    data: IpcResponseData::Status(status),
                },
                Err(err) => IpcResult::Err {
                    code: "PROXY_STOP_FAILED".to_string(),
                    message: err.to_string(),
                },
            },
            IpcRequest::ProxyStatus => IpcResult::Ok {
                data: IpcResponseData::Status(self.current_status()),
            },
            IpcRequest::DaemonShutdown => {
                if is_privileged {
                    return IpcResult::Err {
                        code: "PRIVILEGED_DAEMON_PROTECTED".to_string(),
                        message: coreflow_ir::i18n::tr(
                            "系统级守护进程由系统服务管理器托管，不随图形界面退出而关闭",
                            "The system service is managed by the OS service manager and does not exit with the GUI",
                        )
                        .to_string(),
                    };
                }
                let _ = self.stop_proxy_internal().await;
                let notify = Arc::clone(&self.shutdown_notify);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    notify.notify_waiters();
                });
                IpcResult::Ok {
                    data: IpcResponseData::Ack,
                }
            }
            IpcRequest::CompatCheck {
                bundle,
                target_core,
            } => IpcResult::Ok {
                data: IpcResponseData::Compat(check_compatibility(&bundle, target_core)),
            },
            IpcRequest::ProbeTcping { targets, .. } => {
                let res = probe_tcping_batch(targets, 16, Duration::from_secs(3)).await;
                IpcResult::Ok {
                    data: IpcResponseData::ProbeResults(res),
                }
            }
            IpcRequest::ProbeUrlTest {
                bundle,
                node_ids,
                chain_ids,
                test_url,
            } => {
                let (is_running, active_core, mixed_port) = {
                    let st = self.status.lock();
                    (
                        st.state == ProxyRunState::Running,
                        st.active_core,
                        st.mixed_port,
                    )
                };
                if is_privileged && !is_running {
                    return IpcResult::Err {
                        code: HANDLED_BY_CLIENT_CODE.to_string(),
                        message: coreflow_ir::i18n::tr(
                            "代理未启动时，系统提权守护服务不直接发起外部测速，由桌面客户端在用户态执行",
                            "When the proxy is stopped, the privileged service does not probe external targets directly; the desktop client runs the probe in user space",
                        )
                        .to_string(),
                    };
                }

                let effective_bundle = match bundle {
                    Some(b) => Some(b),
                    None => self.last_bundle.lock().as_ref().map(|(b, _)| b.clone()),
                };
                let Some(bundle) = effective_bundle else {
                    let _now = chrono::Utc::now();
                    let msg = coreflow_ir::i18n::tr(
                        "守护服务尚未缓存运行配置，请先启动代理或附带完整配置重试",
                        "The service has no cached configuration yet; start the proxy first or retry with the full configuration",
                    )
                    .to_string();
                    let mut results = Vec::with_capacity(node_ids.len() + chain_ids.len());
                    for nid in node_ids {
                        results.push(ProbeResult::failure(Some(nid), None, msg.clone()));
                    }
                    for cid in chain_ids {
                        results.push(ProbeResult::failure(None, Some(cid), msg.clone()));
                    }
                    return IpcResult::Ok {
                        data: IpcResponseData::ProbeResults(results),
                    };
                };

                let tc_opt = self.telemetry_client.lock().clone();
                let dyn_socks_map: HashMap<OutboundTarget, String> = self
                    .active_dynamic_inbounds
                    .lock()
                    .iter()
                    .map(|d| (d.target.clone(), format_dynamic_socks5_url(d)))
                    .collect();

                let default_target = bundle.runtime.default_outbound.clone();
                let routing_mode = bundle.runtime.routing_mode;
                let has_clash_delay_api = is_running
                    && matches!(active_core, Some(CoreKind::SingBox | CoreKind::Mihomo))
                    && tc_opt.is_some();

                if is_privileged && !has_clash_delay_api {
                    let any_unproxied_node = node_ids.iter().any(|nid| {
                        let has_dyn = dyn_socks_map.contains_key(&OutboundTarget::Node(*nid));
                        let is_def = is_running
                            && mixed_port > 0
                            && routing_mode != RoutingMode::Direct
                            && default_target == OutboundTarget::Node(*nid);
                        !has_dyn && !is_def
                    });
                    let any_unproxied_chain = chain_ids.iter().any(|cid| {
                        let has_dyn = dyn_socks_map.contains_key(&OutboundTarget::Chain(*cid));
                        let is_def = is_running
                            && mixed_port > 0
                            && routing_mode != RoutingMode::Direct
                            && default_target == OutboundTarget::Chain(*cid);
                        !has_dyn && !is_def
                    });
                    if any_unproxied_node || any_unproxied_chain {
                        return IpcResult::Err {
                            code: HANDLED_BY_CLIENT_CODE.to_string(),
                            message: coreflow_ir::i18n::tr(
                                "系统提权守护服务不直接向外部目标发起直连 TCP 探测，该测速由桌面客户端在用户态完成",
                                "The privileged service does not run direct outbound TCP probes; the desktop client performs this probe in user space",
                            )
                            .to_string(),
                        };
                    }
                }

                let node_map: HashMap<NodeId, StandaloneNode> =
                    bundle.nodes.iter().cloned().map(|n| (n.id, n)).collect();
                let group_map: HashMap<GroupId, ProxyGroup> = bundle
                    .proxy_groups
                    .iter()
                    .cloned()
                    .map(|g| (g.id, g))
                    .collect();
                let chain_map: HashMap<ChainId, ProxyChain> =
                    bundle.chains.iter().cloned().map(|c| (c.id, c)).collect();

                let sem = Arc::new(Semaphore::new(8));

                let node_tasks = node_ids.into_iter().map(|node_id| {
                    let sem = Arc::clone(&sem);
                    let tc = tc_opt.clone();
                    let dyn_socks = dyn_socks_map.get(&OutboundTarget::Node(node_id)).cloned();
                    let node_opt = node_map.get(&node_id).cloned();
                    let test_url = test_url.clone();
                    let is_active_default = is_running
                        && mixed_port > 0
                        && routing_mode != RoutingMode::Direct
                        && default_target == OutboundTarget::Node(node_id);

                    async move {
                        let _permit = sem.acquire_owned().await.ok();
                        let tag = node_tag(node_id);

                        if is_running
                            && matches!(active_core, Some(CoreKind::SingBox | CoreKind::Mihomo))
                            && let Some(client) = tc
                        {
                            return ProbeResult::http204(
                                Some(node_id),
                                None,
                                (client.probe_proxy_delay(&tag, &test_url, 5000).await)
                                    .map_err(|e| e.to_string()),
                            );
                        }

                        if is_running && let Some(socks_url) = dyn_socks {
                            return ProbeResult::http204(
                                Some(node_id),
                                None,
                                probe_http204_via_socks5(
                                    &socks_url,
                                    &test_url,
                                    Duration::from_secs(5),
                                )
                                .await,
                            );
                        }

                        // Strictly NEVER probe mixed_port for a non-default target! Only allow mixed_port
                        // when this exact node is the active default outbound.
                        if is_active_default {
                            let mixed_url = format!("socks5h://127.0.0.1:{mixed_port}");
                            return ProbeResult::http204(
                                Some(node_id),
                                None,
                                probe_http204_via_socks5(
                                    &mixed_url,
                                    &test_url,
                                    Duration::from_secs(5),
                                )
                                .await,
                            );
                        }

                        if is_privileged {
                            return ProbeResult::failure(
                                Some(node_id),
                                None,
                                coreflow_ir::i18n::tr(
                                    "系统提权守护服务不执行直连 TCP 探测",
                                    "The privileged service does not perform direct TCP probes",
                                ),
                            );
                        }

                        // Honest offline / unmapped Xray fallback: TCPing if supported, never fake mixed_port!
                        match node_opt {
                            Some(n) if node_supports_tcping(&n) => {
                                probe_tcping_batch(
                                    vec![(node_id, n.server, n.port)],
                                    1,
                                    Duration::from_secs(3),
                                )
                                .await
                                .into_iter()
                                .next()
                                .unwrap_or_else(|| {
                                    ProbeResult::failure(
                                        Some(node_id),
                                        None,
                                        coreflow_ir::i18n::tr("TCPing 探测失败", "TCPing failed"),
                                    )
                                })
                            }
                            Some(_) => ProbeResult::failure(
                                Some(node_id),
                                None,
                                coreflow_ir::i18n::tr(
                                    "纯 UDP/QUIC 协议不支持 TCP 握手测速，请启动 sing-box 或 Mihomo 后执行真连接 HTTP-204 测速",
                                    "UDP/QUIC-only protocols cannot be tested with a TCP handshake; start sing-box or Mihomo and run a real HTTP-204 test",
                                )
                                .to_string(),
                            ),
                            None => ProbeResult::failure(
                                Some(node_id),
                                None,
                                coreflow_ir::i18n::tr("未找到对应节点配置", "Node configuration not found"),
                            ),
                        }
                    }
                });

                let chain_tasks = chain_ids.into_iter().map(|chain_id| {
                    let sem = Arc::clone(&sem);
                    let tc = tc_opt.clone();
                    let dyn_socks = dyn_socks_map.get(&OutboundTarget::Chain(chain_id)).cloned();
                    let chain_opt = chain_map.get(&chain_id).cloned();
                    let entry_node = chain_opt.as_ref().and_then(|c| {
                        match c.effective_hop_targets().into_iter().next()? {
                            OutboundTarget::Node(nid) => node_map.get(&nid).cloned(),
                            OutboundTarget::Group(gid) => {
                                let grp = group_map.get(&gid)?;
                                if let Some(OutboundTarget::Node(nid)) = &grp.selected {
                                    return node_map.get(nid).cloned();
                                }
                                grp.effective_ordered_entries()
                                    .into_iter()
                                    .find_map(|e| match e {
                                        OutboundTarget::Node(nid) => node_map.get(&nid).cloned(),
                                        _ => None,
                                    })
                            }
                            _ => None,
                        }
                    });
                    let test_url = test_url.clone();
                    let is_active_default = is_running
                        && mixed_port > 0
                        && routing_mode != RoutingMode::Direct
                        && default_target == OutboundTarget::Chain(chain_id);

                    async move {
                        let _permit = sem.acquire_owned().await.ok();
                        let Some(chain) = chain_opt else {
                            return ProbeResult::failure(
                                None,
                                Some(chain_id),
                                coreflow_ir::i18n::tr(
                                    "未找到对应链式代理配置",
                                    "Proxy chain configuration not found",
                                ),
                            );
                        };
                        let hop_len = chain.hop_len();
                        if hop_len == 0 {
                            return ProbeResult::failure(
                                None,
                                Some(chain_id),
                                coreflow_ir::i18n::tr("链式代理跳数为空", "The proxy chain has no hops"),
                            );
                        }
                        let exit_tag = chain_hop_tag(chain_id, hop_len - 1);

                        if is_running
                            && matches!(active_core, Some(CoreKind::SingBox | CoreKind::Mihomo))
                            && let Some(client) = tc
                        {
                            return ProbeResult::http204(
                                None,
                                Some(chain_id),
                                (client.probe_proxy_delay(&exit_tag, &test_url, 6000).await)
                                    .map_err(|e| e.to_string()),
                            );
                        }

                        if is_running && let Some(socks_url) = dyn_socks {
                            return ProbeResult::http204(
                                None,
                                Some(chain_id),
                                probe_http204_via_socks5(
                                    &socks_url,
                                    &test_url,
                                    Duration::from_secs(6),
                                )
                                .await,
                            );
                        }

                        if is_active_default {
                            let mixed_url = format!("socks5h://127.0.0.1:{mixed_port}");
                            return ProbeResult::http204(
                                None,
                                Some(chain_id),
                                probe_http204_via_socks5(
                                    &mixed_url,
                                    &test_url,
                                    Duration::from_secs(6),
                                )
                                .await,
                            );
                        }

                        if is_privileged {
                            return ProbeResult::failure(
                                None,
                                Some(chain_id),
                                coreflow_ir::i18n::tr(
                                    "系统提权守护服务不执行直连 TCP 探测",
                                    "The privileged service does not perform direct TCP probes",
                                ),
                            );
                        }

                        match entry_node {
                            Some(n) if node_supports_tcping(&n) => {
                                let r = probe_tcping_batch(
                                    vec![(n.id, n.server, n.port)],
                                    1,
                                    Duration::from_secs(3),
                                )
                                .await
                                .into_iter()
                                .next();
                                match r {
                                    Some(pr) => ProbeResult {
                                        node_id: None,
                                        chain_id: Some(chain_id),
                                        tcping_ms: pr.tcping_ms,
                                        http204_ms: None,
                                        error: pr.error,
                                        checked_at: pr.checked_at,
                                    },
                                    None => ProbeResult::failure(None, Some(chain_id), coreflow_ir::i18n::tr("入口节点 TCPing 测速失败", "TCPing to the entry hop failed")),
                                }
                            }
                            _ => ProbeResult::failure(None, Some(chain_id), coreflow_ir::i18n::tr("请先启动代理后再对链式拓扑执行端到端 HTTP-204 测速", "Start the proxy before running an end-to-end HTTP-204 test on a chain").to_string(),),
                        }
                    }
                });

                let (mut node_results, chain_results) = tokio::join!(
                    futures::future::join_all(node_tasks),
                    futures::future::join_all(chain_tasks),
                );
                node_results.extend(chain_results);
                IpcResult::Ok {
                    data: IpcResponseData::ProbeResults(node_results),
                }
            }
            IpcRequest::CoreList => {
                let cores = Arc::clone(&self.cores);
                let list = tokio::task::spawn_blocking(move || cores.discover_binaries())
                    .await
                    .unwrap_or_default();
                IpcResult::Ok {
                    data: IpcResponseData::Cores(list),
                }
            }
            IpcRequest::CoreVerify {
                binary_path,
                expected_sha256,
            } => {
                let cores = Arc::clone(&self.cores);
                let path_buf = PathBuf::from(&binary_path);
                let verify_res = tokio::task::spawn_blocking(move || {
                    if !cores.is_within_managed_dirs(&path_buf) {
                        anyhow::bail!(coreflow_ir::trf!("安全拒绝：仅允许校验受管内核目录内的二进制文件",
"Refused: only binaries inside the managed cores directory can be verified"));
                    }
                    CoreBinaryManager::compute_sha256(&path_buf)
                })
                .await;
                match verify_res {
                    Ok(Ok(sha256)) => {
                        let matched = expected_sha256
                            .map(|exp| exp.eq_ignore_ascii_case(&sha256))
                            .unwrap_or(true);
                        IpcResult::Ok {
                            data: IpcResponseData::VerifiedHash { sha256, matched },
                        }
                    }
                    Ok(Err(err)) => IpcResult::Err {
                        code: "CORE_VERIFY_FAILED".to_string(),
                        message: err.to_string(),
                    },
                    Err(err) => IpcResult::Err {
                        code: "CORE_VERIFY_FAILED".to_string(),
                        message: coreflow_ir::trf!(
                            "内核校验任务失败: {err}",
                            "Core verification failed: {err}"
                        ),
                    },
                }
            }
            IpcRequest::CoreDownload {
                kind,
                version,
                mirror_prefix,
            } => {
                let proxy_port = {
                    let st = self.status.lock();
                    (st.state == ProxyRunState::Running && st.mixed_port > 0)
                        .then_some(st.mixed_port)
                };
                match self
                    .cores
                    .download_official_core(kind, version, mirror_prefix.as_deref(), proxy_port)
                    .await
                {
                    Ok(bin) => IpcResult::Ok {
                        data: IpcResponseData::InstalledCore(bin),
                    },
                    Err(err) => IpcResult::Err {
                        code: "CORE_DOWNLOAD_FAILED".to_string(),
                        message: err.to_string(),
                    },
                }
            }
            IpcRequest::SystemListApps => {
                let apps = tokio::task::spawn_blocking(scan_installed_apps)
                    .await
                    .unwrap_or_default();
                IpcResult::Ok {
                    data: IpcResponseData::Apps(apps),
                }
            }
            IpcRequest::SystemListProcesses => {
                let procs = tokio::task::spawn_blocking(list_running_processes)
                    .await
                    .unwrap_or_default();
                IpcResult::Ok {
                    data: IpcResponseData::Processes(procs),
                }
            }
            IpcRequest::ConnClose { connection_id } => {
                let _ = self.utun_backend.close_connection(&connection_id).await;
                let client = self.telemetry_client.lock().clone();
                if let Some(c) = client {
                    let _ = c.close_connection(&connection_id).await;
                }
                IpcResult::Ok {
                    data: IpcResponseData::Ack,
                }
            }
            IpcRequest::ConnCloseAll => {
                let _ = self.utun_backend.close_all_connections().await;
                let client = self.telemetry_client.lock().clone();
                if let Some(c) = client {
                    let _ = c.close_all_connections().await;
                }
                IpcResult::Ok {
                    data: IpcResponseData::Ack,
                }
            }
            IpcRequest::NetworkStatus => {
                let guard = Arc::clone(&self.guard);
                let status = tokio::task::spawn_blocking(move || guard.status())
                    .await
                    .unwrap_or_else(|_| self.guard.status());
                IpcResult::Ok {
                    data: IpcResponseData::NetworkGuard(status),
                }
            }
            IpcRequest::NetworkRecover => match self.stop_proxy_internal().await {
                Ok(_) => {
                    let guard = Arc::clone(&self.guard);
                    let status = tokio::task::spawn_blocking(move || {
                        let _ = guard.recover_from_snapshot();
                        guard.status()
                    })
                    .await
                    .unwrap_or_else(|_| self.guard.status());
                    IpcResult::Ok {
                        data: IpcResponseData::NetworkGuard(status),
                    }
                }
                Err(err) => IpcResult::Err {
                    code: "NETWORK_RECOVER_FAILED".to_string(),
                    message: err.to_string(),
                },
            },
            IpcRequest::SubscribeTelemetry { .. } => IpcResult::Ok {
                data: IpcResponseData::Ack,
            },
            IpcRequest::IpIntelCheck { mixed_port } => {
                let intel_res = if mixed_port == 0 {
                    probe_ip_intel_direct().await
                } else {
                    probe_ip_intel(mixed_port).await
                };
                match intel_res {
                    Ok(raw) => {
                        let intranet_ips = if raw.intranet_ips.is_empty() {
                            tokio::task::spawn_blocking(|| {
                                detect_network_environment().intranet_ips()
                            })
                            .await
                            .unwrap_or_default()
                        } else {
                            raw.intranet_ips
                        };
                        let services = raw
                            .services
                            .into_iter()
                            .map(|s| ServiceUnlockItem {
                                name: s.name,
                                status: match s.status {
                                    RawUnlockStatus::Unlocked => ServiceUnlockStatus::Unlocked,
                                    RawUnlockStatus::Restricted => ServiceUnlockStatus::Restricted,
                                    RawUnlockStatus::Failed => ServiceUnlockStatus::Failed,
                                },
                                region: s.region,
                                latency_ms: s.latency_ms,
                            })
                            .collect();
                        IpcResult::Ok {
                            data: IpcResponseData::IpIntelReport(IpIntelReport {
                                exit_ipv4: raw.exit_ipv4,
                                exit_ipv6: raw.exit_ipv6,
                                country: raw.country,
                                region: raw.region,
                                city: raw.city,
                                asn: raw.asn,
                                isp: raw.isp,
                                is_hosting: raw.is_hosting,
                                risk_hint: raw.risk_hint,
                                intranet_ips,
                                services,
                            }),
                        }
                    }
                    Err(err) => IpcResult::Err {
                        code: "IP_INTEL_FAILED".to_string(),
                        message: err,
                    },
                }
            }
            IpcRequest::SubscriptionFetch {
                url,
                user_agent,
                group_name,
                import_mode,
                pipeline,
            } => {
                let proxy_port = {
                    let st = self.status.lock();
                    (st.state == ProxyRunState::Running && st.mixed_port > 0)
                        .then_some(st.mixed_port)
                };
                match fetch_remote_subscription(&url, &user_agent, proxy_port).await {
                    Ok(raw) => match import_mode {
                        SubscriptionImportMode::FullTopology => {
                            match parse_subscription_full(&raw.body, &group_name, Some(&pipeline)) {
                                Ok(parsed) => IpcResult::Ok {
                                    data: IpcResponseData::FetchedSubscription(
                                        FetchedSubscription {
                                            nodes: parsed.nodes,
                                            proxy_groups: parsed.proxy_groups,
                                            traffic_rules: parsed.traffic_rules,
                                            rule_providers: parsed.rule_providers,
                                            default_target: parsed.default_target,
                                            chains: parsed.chains,
                                            upload_bytes: raw.upload_bytes,
                                            download_bytes: raw.download_bytes,
                                            total_bytes: raw.total_bytes,
                                            expire_unix: raw.expire_unix,
                                        },
                                    ),
                                },
                                Err(err) => IpcResult::Err {
                                    code: "SUBSCRIPTION_PARSE_FAILED".to_string(),
                                    message: err.to_string(),
                                },
                            }
                        }
                        SubscriptionImportMode::NodesOnly => {
                            match parse_subscription_payload(&raw.body, &group_name) {
                                Ok(mut nodes) => {
                                    if pipeline.enabled {
                                        nodes = apply_substore_pipeline(nodes, &pipeline);
                                    }
                                    let default_target =
                                        nodes.first().map(|n| OutboundTarget::Node(n.id));
                                    IpcResult::Ok {
                                        data: IpcResponseData::FetchedSubscription(
                                            FetchedSubscription {
                                                nodes,
                                                default_target,
                                                upload_bytes: raw.upload_bytes,
                                                download_bytes: raw.download_bytes,
                                                total_bytes: raw.total_bytes,
                                                expire_unix: raw.expire_unix,
                                                ..Default::default()
                                            },
                                        ),
                                    }
                                }
                                Err(err) => IpcResult::Err {
                                    code: "SUBSCRIPTION_PARSE_FAILED".to_string(),
                                    message: err.to_string(),
                                },
                            }
                        }
                    },
                    Err(err) => IpcResult::Err {
                        code: "SUBSCRIPTION_FETCH_FAILED".to_string(),
                        message: err,
                    },
                }
            }
            IpcRequest::WebDavSync {
                direction,
                config,
                payload_json,
            } => match direction {
                WebDavSyncDirection::Upload => {
                    let body = payload_json.unwrap_or_default();
                    if body.trim().is_empty() {
                        return IpcResult::Err {
                            code: "WEBDAV_EMPTY_PAYLOAD".to_string(),
                            message: coreflow_ir::i18n::tr(
                                "待上传的加密备份内容为空",
                                "The encrypted backup to upload is empty",
                            )
                            .to_string(),
                        };
                    }
                    match webdav_upload(
                        &config.url,
                        &config.username,
                        &config.password,
                        &config.remote_path,
                        body.as_bytes(),
                    )
                    .await
                    {
                        Ok(target_url) => IpcResult::Ok {
                            data: IpcResponseData::WebDavSyncResult(WebDavSyncResult {
                                payload_json: None,
                                message: coreflow_ir::trf!(
                                    "已上传加密备份至 {target_url}",
                                    "Uploaded the encrypted backup to {target_url}"
                                ),
                            }),
                        },
                        Err(err) => IpcResult::Err {
                            code: "WEBDAV_UPLOAD_FAILED".to_string(),
                            message: err,
                        },
                    }
                }
                WebDavSyncDirection::Download => {
                    match webdav_download(
                        &config.url,
                        &config.username,
                        &config.password,
                        &config.remote_path,
                    )
                    .await
                    {
                        Ok(bytes) => {
                            let len = bytes.len();
                            match String::from_utf8(bytes) {
                                Ok(text) => IpcResult::Ok {
                                    data: IpcResponseData::WebDavSyncResult(WebDavSyncResult {
                                        payload_json: Some(text),
                                        message: coreflow_ir::trf!(
                                            "已从云端拉取备份 ({len} 字节)",
                                            "Downloaded the cloud backup ({len} bytes)"
                                        ),
                                    }),
                                },
                                Err(err) => IpcResult::Err {
                                    code: "WEBDAV_DECODE_FAILED".to_string(),
                                    message: coreflow_ir::trf!(
                                        "远端备份内容不是有效 UTF-8 JSON: {err}",
                                        "The remote backup is not valid UTF-8 JSON: {err}"
                                    ),
                                },
                            }
                        }
                        Err(err) => IpcResult::Err {
                            code: "WEBDAV_DOWNLOAD_FAILED".to_string(),
                            message: err,
                        },
                    }
                }
            },
            IpcRequest::PreviewCompiledConfig {
                bundle,
                target_core,
            } => {
                let ((primary_iface, _), _, disable_ipv6) =
                    tokio::task::spawn_blocking(detect_primary_route_and_ipv6_state)
                        .await
                        .unwrap_or(((None, None), None, true));
                let resolved_bundle_paths = self.cached_bundle_paths().await;
                let local_ruleset_paths = self.discover_local_rulesets();
                let use_dynamic = target_core == CoreKind::Xray
                    || uses_userspace_divert_tun(
                        bundle.runtime.engine_mode,
                        target_core,
                        bundle.runtime.tun_enabled,
                    )
                    || bundle.runtime.engine_mode == EngineMode::NeAppProxy;
                let preview_dns_port = (uses_userspace_divert_tun(
                    bundle.runtime.engine_mode,
                    target_core,
                    bundle.runtime.tun_enabled,
                ) && target_core != CoreKind::Xray)
                    .then(|| self.active_dns_listen_port.lock().unwrap_or(23953));
                let opts = CompileOptions {
                    outbound_interface: primary_iface,
                    use_dynamic_inbound_mapping: use_dynamic,
                    dynamic_port_base: 24000,
                    resolved_bundle_paths,
                    local_ruleset_paths,
                    allow_remote_sub_js: false,
                    privileged_path_roots: self.privileged_policy_roots(),
                    mihomo_smart_supported: self.mihomo_smart_supported(target_core).await,
                    reuse_dynamic_inbounds: self.active_dynamic_inbounds.lock().clone(),
                    local_dns_listen_port: preview_dns_port,
                    disable_ipv6,
                    ..Default::default()
                };
                let compile_res = tokio::task::spawn_blocking(move || {
                    compile_bundle(&bundle, target_core, &opts)
                })
                .await;
                match compile_res {
                    Ok(Ok(artifact)) => IpcResult::Ok {
                        data: IpcResponseData::CompiledConfigPreview(CompiledConfigPreview {
                            filename: artifact.config_filename,
                            content: artifact.config_content,
                        }),
                    },
                    Ok(Err(err)) => IpcResult::Err {
                        code: "PREVIEW_COMPILE_FAILED".to_string(),
                        message: err.to_string(),
                    },
                    Err(err) => IpcResult::Err {
                        code: "PREVIEW_COMPILE_FAILED".to_string(),
                        message: coreflow_ir::trf!(
                            "预览编译任务失败: {err}",
                            "Preview compilation failed: {err}"
                        ),
                    },
                }
            }
            IpcRequest::RequestAuditSnapshot => {
                // Ensure userspace smoltcp connections are ingested on-demand even when live connection
                // push streaming is paused (`live_conn_watchers == 0`).
                let should_ingest_divert = {
                    let st = self.status.lock();
                    st.state == ProxyRunState::Running
                        && st.engine_mode.is_some_and(|m| {
                            st.active_core.is_some_and(|c| {
                                let tun_en = self
                                    .last_bundle
                                    .lock()
                                    .as_ref()
                                    .is_none_or(|(b, _)| b.runtime.tun_enabled);
                                uses_userspace_divert_tun(m, c, tun_en)
                            })
                        })
                };
                if should_ingest_divert {
                    let conns = self.utun_backend.telemetry().snapshot_connections();
                    self.auditor
                        .ingest_live_connections(&to_live_observations(&conns));
                }

                let history: Vec<RequestAuditEntry> = self
                    .auditor
                    .recent_requests(200)
                    .into_iter()
                    .map(|r| {
                        let status = match &r.status {
                            AuditRequestStatus::Active => "Active".to_string(),
                            AuditRequestStatus::Closed => "Closed".to_string(),
                            AuditRequestStatus::Failed(reason) => {
                                if reason.is_empty() {
                                    "Failed".to_string()
                                } else {
                                    format!("Failed: {reason}")
                                }
                            }
                        };
                        RequestAuditEntry {
                            id: r.id,
                            app_name: r.app_name,
                            network: r.network,
                            target_host: r.target_host,
                            target_port: r.target_port,
                            matched_rule: r.rule_hit,
                            outbound_label: r.outbound_label,
                            up_bytes: r.up_bytes,
                            down_bytes: r.down_bytes,
                            status,
                            started_at: r.started_at,
                            ended_at: r.ended_at,
                            duration_ms: Some(r.duration_ms),
                        }
                    })
                    .collect();

                let dns_queries: Vec<DnsAuditEntry> = self
                    .auditor
                    .recent_dns_queries(150)
                    .into_iter()
                    .map(|d| {
                        let resolved_ips: Vec<String> = d
                            .result
                            .trim_matches(|c| c == '[' || c == ']')
                            .split([',', ' '])
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string)
                            .collect();
                        let fake_ip = resolved_ips
                            .iter()
                            .find(|ip| {
                                ip.starts_with("198.18.")
                                    || ip.starts_with("198.19.")
                                    || ip.to_ascii_lowercase().starts_with("fc00:")
                            })
                            .cloned();
                        DnsAuditEntry {
                            domain: d.domain,
                            query_type: d.query_type,
                            resolved_ips,
                            upstream: d.upstream.unwrap_or(d.source),
                            latency_ms: d.latency_ms,
                            fake_ip,
                            timestamp: d.timestamp,
                        }
                    })
                    .collect();

                let core_pid = self.sidecar.current_pid();
                let core_memory_bytes = match core_pid {
                    Some(pid) => tokio::task::spawn_blocking(move || sample_process_rss_bytes(pid))
                        .await
                        .unwrap_or(0),
                    None => 0,
                };
                let env = self.cached_network_environment().await;

                IpcResult::Ok {
                    data: IpcResponseData::AuditSnapshot(AuditSnapshot {
                        history,
                        dns_queries,
                        core_memory_bytes,
                        current_ssid: env.ssid.clone(),
                        is_wifi: env.is_wifi,
                        is_ethernet: env.is_ethernet,
                        intranet_ips: env.intranet_ips(),
                    }),
                }
            }
            IpcRequest::MitmCaptureStatus => match self.build_mitm_ca_info(None).await {
                Ok(info) => IpcResult::Ok {
                    data: IpcResponseData::MitmCaInfo(info),
                },
                Err(err) => IpcResult::Err {
                    code: "MITM_STATUS_FAILED".to_string(),
                    message: err,
                },
            },
            IpcRequest::MitmStatusOrGenerateCa { regenerate } => {
                match self.build_mitm_ca_info(Some(regenerate)).await {
                    Ok(info) => IpcResult::Ok {
                        data: IpcResponseData::MitmCaInfo(info),
                    },
                    Err(err) => IpcResult::Err {
                        code: "MITM_CA_FAILED".to_string(),
                        message: err,
                    },
                }
            }
            IpcRequest::MitmCaptureToggle { enabled } => {
                match self.toggle_mitm_capture(enabled).await {
                    Ok(info) => IpcResult::Ok {
                        data: IpcResponseData::MitmCaInfo(info),
                    },
                    Err(err) => IpcResult::Err {
                        code: "MITM_CAPTURE_TOGGLE_FAILED".to_string(),
                        message: err,
                    },
                }
            }
            IpcRequest::RefreshRuleProviders {
                mut providers,
                mirror_prefix,
            } => {
                let rulesets_dir = self.primary_rulesets_dir();
                if let Err(err) = fs::create_dir_all(&rulesets_dir) {
                    return IpcResult::Err {
                        code: "RULESET_DIR_FAILED".to_string(),
                        message: coreflow_ir::trf!(
                            "创建规则集缓存目录失败: {err}",
                            "Failed to create the rule-set cache directory: {err}"
                        ),
                    };
                }
                let canon_rulesets_dir = match fs::canonicalize(&rulesets_dir) {
                    Ok(p) => p,
                    Err(err) => {
                        return IpcResult::Err {
                            code: "RULESET_DIR_FAILED".to_string(),
                            message: coreflow_ir::trf!(
                                "解析规则集缓存目录失败: {err}",
                                "Failed to resolve the rule-set cache directory: {err}"
                            ),
                        };
                    }
                };
                let proxy_port = {
                    let st = self.status.lock();
                    (st.state == ProxyRunState::Running && st.mixed_port > 0)
                        .then_some(st.mixed_port)
                };

                for provider in &mut providers {
                    if !provider.enabled || provider.url.trim().is_empty() {
                        continue;
                    }
                    let Some(ext) = normalize_ruleset_format(&provider.format, &provider.url)
                    else {
                        return IpcResult::Err {
                            code: "RULE_PROVIDER_REFRESH_FAILED".to_string(),
                            message: coreflow_ir::trf!(
                                "规则集「{}」包含不受支持的格式「{}」",
                                "Rule set \"{}\" uses unsupported format \"{}\"",
                                provider.name,
                                provider.format
                            ),
                        };
                    };
                    let stem = sanitize_ruleset_stem(&provider.name);
                    let dest = canon_rulesets_dir.join(format!("{stem}.{ext}"));
                    if dest.parent() != Some(canon_rulesets_dir.as_path()) {
                        return IpcResult::Err {
                            code: "RULE_PROVIDER_REFRESH_FAILED".to_string(),
                            message: coreflow_ir::trf!(
                                "安全拒绝：规则集「{}」目标路径越界",
                                "Refused: the target path of rule set \"{}\" escapes the cache directory",
                                provider.name
                            ),
                        };
                    }
                    match download_rule_or_geo_asset_with_mirror(
                        &provider.url,
                        &dest,
                        proxy_port,
                        mirror_prefix.as_deref(),
                    )
                    .await
                    {
                        Ok(_) => {
                            provider.updated_at = Some(chrono::Utc::now());
                        }
                        Err(err) => {
                            return IpcResult::Err {
                                code: "RULE_PROVIDER_REFRESH_FAILED".to_string(),
                                message: coreflow_ir::trf!(
                                    "更新规则集「{}」失败: {err}",
                                    "Updating rule set \"{}\" failed: {err}",
                                    provider.name
                                ),
                            };
                        }
                    }
                }

                // Trigger live hot-reload if proxy is currently running so refreshed `.srs` / rule-sets
                // take effect immediately without manual restart (`XCRATE-02`).
                if self.status.lock().state == ProxyRunState::Running {
                    let saved = self.last_bundle.lock().clone();
                    if let Some((mut b, bin_ov)) = saved {
                        b.rule_providers = providers.clone();
                        let _ = self.reload_proxy(b, bin_ov).await;
                    }
                }

                IpcResult::Ok {
                    data: IpcResponseData::UpdatedProviders(providers),
                }
            }
            IpcRequest::CheckAppUpdate {
                current_version,
                mirror_prefix,
            } => {
                let proxy_port = {
                    let st = self.status.lock();
                    (st.state == ProxyRunState::Running && st.mixed_port > 0)
                        .then_some(st.mixed_port)
                };
                match coreflow_adapter::check_app_update(
                    &current_version,
                    mirror_prefix.as_deref(),
                    proxy_port,
                )
                .await
                {
                    Ok(info) => IpcResult::Ok {
                        data: IpcResponseData::AppUpdateInfo(info),
                    },
                    Err(err) => IpcResult::Err {
                        code: "APP_UPDATE_CHECK_FAILED".to_string(),
                        message: err.to_string(),
                    },
                }
            }
        }
    }
}

fn percent_encode_userinfo(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn format_dynamic_socks5_url(d: &DynamicInboundEntry) -> String {
    if !d.socks_user.is_empty() || !d.socks_pass.is_empty() {
        format!(
            "socks5h://{}:{}@{}:{}",
            percent_encode_userinfo(&d.socks_user),
            percent_encode_userinfo(&d.socks_pass),
            d.listen_addr,
            d.listen_port
        )
    } else {
        format!("socks5h://{}:{}", d.listen_addr, d.listen_port)
    }
}

fn accept_vps_host(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("localhost") {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return is_routable_public_vps_ip(ip).then(|| ip.to_string());
    }
    let valid_hostname = trimmed.contains('.')
        && trimmed.len() <= 253
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    valid_hostname.then(|| trimmed.to_ascii_lowercase())
}

fn group_effective_entries_in_order(
    group: &ProxyGroup,
    nodes: &[StandaloneNode],
    name_index: &HashMap<NodeId, &str>,
) -> Vec<OutboundTarget> {
    let mut base = group.effective_ordered_entries();
    let matched = group.resolve_matching_nodes_with_index(nodes, name_index);
    if matched.is_empty() {
        return base;
    }
    let mut existing_nodes: HashSet<NodeId> = base
        .iter()
        .filter_map(|t| match t {
            OutboundTarget::Node(nid) => Some(*nid),
            _ => None,
        })
        .collect();
    let mut extra: Vec<OutboundTarget> = Vec::new();
    for mid in matched {
        if existing_nodes.insert(mid) {
            extra.push(OutboundTarget::Node(mid));
        }
    }
    if extra.is_empty() {
        return base;
    }
    if group.ordered_entries.is_empty() {
        let insert_pos = base
            .iter()
            .position(|t| matches!(t, OutboundTarget::Direct | OutboundTarget::Block))
            .unwrap_or(base.len());
        base.splice(insert_pos..insert_pos, extra);
    } else {
        base.extend(extra);
    }
    base
}

/// Extracts `(vps_server_ips, primary_vps_ips)` strictly scoped to actively referenced nodes
/// (following `node.dial_opts.dialer` to the outermost physical entry hop), policy groups, and the
/// entry hop (`effective_hop_targets()[0]`) of referenced proxy chains, rejecting bogon/loopback/FakeIP
/// literal addresses via `is_routable_public_vps_ip` (`DIV-SVC-03`).
fn collect_active_vps_hosts(raw_bundle: &UnifiedIrBundle) -> (Vec<String>, Vec<String>) {
    if raw_bundle.runtime.routing_mode == RoutingMode::Direct {
        return (Vec::new(), Vec::new());
    }

    let active = raw_bundle.without_disabled_subscriptions();
    let bundle = &active;

    const MAX_BYPASS_HOSTS: usize = 64;
    const MAX_PRIMARY_HOSTS: usize = 16;

    let node_map: HashMap<NodeId, &StandaloneNode> =
        bundle.nodes.iter().map(|n| (n.id, n)).collect();
    let name_index: HashMap<NodeId, &str> = bundle
        .nodes
        .iter()
        .map(|n| (n.id, n.name.as_str()))
        .collect();
    let group_map: HashMap<GroupId, &ProxyGroup> =
        bundle.proxy_groups.iter().map(|g| (g.id, g)).collect();
    let chain_map: HashMap<ChainId, &ProxyChain> =
        bundle.chains.iter().map(|c| (c.id, c)).collect();

    let resolve_targets = |seeds: Vec<OutboundTarget>, cap: usize| -> Vec<String> {
        let mut queue = seeds;
        let mut visited_nodes: HashSet<NodeId> = HashSet::new();
        let mut visited_groups: HashSet<GroupId> = HashSet::new();
        let mut visited_chains: HashSet<ChainId> = HashSet::new();
        let mut visited_default = false;
        let mut seen_hosts: HashSet<String> = HashSet::new();
        let mut out: Vec<String> = Vec::new();

        while let Some(target) = queue.pop() {
            if out.len() >= cap {
                break;
            }
            match target {
                OutboundTarget::Direct | OutboundTarget::Block => {}
                OutboundTarget::DefaultOutbound => {
                    if !visited_default {
                        visited_default = true;
                        if bundle.runtime.default_outbound != OutboundTarget::DefaultOutbound {
                            queue.push(bundle.runtime.default_outbound.clone());
                        } else if let Some(first_g) = bundle.proxy_groups.first() {
                            queue.push(OutboundTarget::Group(first_g.id));
                        } else if let Some(first_n) = bundle.nodes.first() {
                            queue.push(OutboundTarget::Node(first_n.id));
                        }
                    }
                }
                OutboundTarget::Node(nid) => {
                    if !visited_nodes.insert(nid) {
                        continue;
                    }
                    let Some(node) = node_map.get(&nid) else {
                        continue;
                    };
                    // When `dialer-proxy` (`node.dial_opts.dialer`) is set, only the outermost
                    // entry proxy dials directly from the physical NIC; `node` itself is tunneled.
                    match &node.dial_opts.dialer {
                        Some(OutboundTarget::Direct) | None => {
                            if let Some(host) = accept_vps_host(&node.server)
                                && seen_hosts.insert(host.clone())
                            {
                                out.push(host);
                            }
                        }
                        Some(OutboundTarget::Block) => {}
                        Some(dialer_target) => {
                            queue.push(dialer_target.clone());
                        }
                    }
                }
                OutboundTarget::Chain(cid) => {
                    if !visited_chains.insert(cid) {
                        continue;
                    }
                    // Only the entry relay (`effective_hop_targets()[0]`) dials directly from the
                    // physical NIC; subsequent hops are tunneled inside the entry proxy connection.
                    if let Some(chain) = chain_map.get(&cid)
                        && let Some(first_hop_target) =
                            chain.effective_hop_targets().into_iter().next()
                    {
                        queue.push(first_hop_target);
                    }
                }
                OutboundTarget::Group(gid) => {
                    if !visited_groups.insert(gid) {
                        continue;
                    }
                    let Some(group) = group_map.get(&gid) else {
                        continue;
                    };
                    let entries =
                        group_effective_entries_in_order(group, &bundle.nodes, &name_index);
                    if group.kind == ProxyGroupKind::Select {
                        if let Some(sel) = &group.selected {
                            queue.push(sel.clone());
                        } else if let Some(first_entry) = entries.into_iter().next() {
                            queue.push(first_entry);
                        }
                    } else {
                        for entry in entries.into_iter().rev() {
                            queue.push(entry);
                        }
                    }
                }
            }
        }
        out
    };

    let primary_vps_ips = resolve_targets(
        vec![bundle.runtime.default_outbound.clone()],
        MAX_PRIMARY_HOSTS,
    );

    let mut seeds = Vec::new();
    if bundle.runtime.routing_mode == RoutingMode::Rule {
        for r in &bundle.app_rules {
            if r.enabled {
                seeds.push(r.target.clone());
            }
        }
        for r in &bundle.traffic_rules {
            if r.enabled {
                seeds.push(r.target.clone());
            }
        }
    }
    // Push default_outbound last so `queue.pop()` LIFO visits it first!
    seeds.push(bundle.runtime.default_outbound.clone());
    let vps_server_ips = resolve_targets(seeds, MAX_BYPASS_HOSTS);

    (vps_server_ips, primary_vps_ips)
}

fn to_live_observations(conns: &[ConnectionSnapshot]) -> Vec<LiveConnectionObservation> {
    conns
        .iter()
        .map(|c| LiveConnectionObservation {
            id: c.id.clone(),
            app_name: c.app_name.clone(),
            network: c.network.clone(),
            target_host: c.target_host.clone(),
            target_port: c.target_port,
            rule_hit: c.matched_rule.clone(),
            outbound_label: c.outbound_label.clone(),
            up_bytes: c.up_bytes,
            down_bytes: c.down_bytes,
        })
        .collect()
}

pub async fn run_ipc_server(endpoint: &Path, runtime: Arc<ServiceRuntime>) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        run_uds_server(endpoint, runtime).await
    }
    #[cfg(windows)]
    {
        run_windows_named_pipe_server(endpoint, runtime).await
    }
}

/// Maximum number of peer verifications (code-signature / binary hashing) running at once.
#[cfg(unix)]
const MAX_PENDING_PEER_VERIFICATIONS: usize = 4;

#[cfg(unix)]
pub async fn run_uds_server(
    socket_path: &Path,
    runtime: Arc<ServiceRuntime>,
) -> anyhow::Result<()> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(smeta) = fs::symlink_metadata(socket_path) {
        if smeta.file_type().is_symlink() {
            anyhow::bail!(
                "Refusing to remove or bind the IPC socket path because it is a symlink ({})",
                socket_path.display()
            );
        }
        let _ = fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        // Connectable by local desktop session users when privileged while enforcing strict
        // kernel peer credential + binary trust / CDHash verification on accept.
        let mode = if is_privileged_process() {
            0o666
        } else {
            0o600
        };
        let _ = fs::set_permissions(socket_path, fs::Permissions::from_mode(mode));
    }

    tracing::info!("CoreFlow IPC server listening on {}", socket_path.display());

    let conn_sem = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));
    let verify_sem = Arc::new(Semaphore::new(MAX_PENDING_PEER_VERIFICATIONS));

    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(verify_permit) = Arc::clone(&verify_sem).try_acquire_owned() else {
            tracing::warn!("Rejected IPC connection: too many pending peer verifications");
            continue;
        };
        let peer = match collect_unix_peer_identity(&stream) {
            Ok(peer) => peer,
            Err(reason) => {
                tracing::warn!("Rejected unauthorized IPC connection: {reason}");
                drop(verify_permit);
                tokio::spawn(reject_ipc_client(stream));
                continue;
            }
        };
        let rt = Arc::clone(&runtime);
        let conn_sem = Arc::clone(&conn_sem);
        tokio::spawn(async move {
            // Code-signature and binary-hash checks block; run them off the accept loop.
            let verdict = tokio::task::spawn_blocking(move || verify_unix_peer(&peer))
                .await
                .unwrap_or_else(|e| Err(format!("peer verification task failed: {e}")));
            drop(verify_permit);
            if let Err(reason) = verdict {
                tracing::warn!("Rejected unauthorized IPC connection: {reason}");
                reject_ipc_client(stream).await;
                return;
            }
            let Ok(permit) = conn_sem.try_acquire_owned() else {
                tracing::warn!(
                    "Rejected IPC connection: concurrent client limit ({MAX_IPC_CONNECTIONS}) reached"
                );
                return;
            };
            let _conn_permit = permit;
            if let Err(err) = handle_client_connection(stream, rt).await {
                tracing::debug!("IPC client disconnected: {err}");
            }
        });
    }
}

#[cfg(windows)]
async fn run_windows_named_pipe_server(
    pipe_path: &Path,
    runtime: Arc<ServiceRuntime>,
) -> anyhow::Result<()> {
    use std::os::windows::io::AsRawHandle;

    let pipe_name = pipe_path.to_string_lossy().into_owned();
    let privileged = is_privileged_process();
    let authorized_sids = if privileged {
        crate::platform::harden_windows_service_dirs(&runtime.base_dir)?;
        let sids = crate::platform::load_windows_authorized_sids(&runtime.base_dir);
        if sids.is_empty() {
            tracing::warn!(
                "No authorized desktop user SIDs in authorized_clients.json; only processes running as the service account can connect. Re-run --install-service from the desktop client."
            );
        }
        sids
    } else {
        Vec::new()
    };
    let own_sid = coreflow_ir::winsec::current_process_user_sid();

    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    *runtime.ipc_token.lock() = Some(token.clone());
    let token_path = write_file_atomic_0600(&runtime.run_dir, "ipc.token", token.as_bytes())?;
    crate::platform::harden_windows_ipc_token_acl(&token_path, &authorized_sids)?;

    let mut server = crate::platform::create_named_pipe_with_sddl(
        &pipe_name,
        true,
        privileged,
        &authorized_sids,
    )?;

    tracing::info!("CoreFlow Windows Named Pipe IPC listening on {pipe_name}");
    let conn_sem = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));

    loop {
        server.connect().await?;
        let connected = server;
        server = crate::platform::create_named_pipe_with_sddl(
            &pipe_name,
            false,
            privileged,
            &authorized_sids,
        )?;

        let client_sid = coreflow_ir::winsec::named_pipe_client_pid(connected.as_raw_handle())
            .and_then(coreflow_ir::winsec::process_user_sid);
        // The service's own account (LocalSystem for the installed service) gains nothing by
        // connecting; everyone else must be an installing user recorded in the manifest.
        let allowed = match client_sid.as_deref() {
            Some(sid) if own_sid.as_deref() == Some(sid) => true,
            Some(sid) if privileged => authorized_sids.iter().any(|a| a == sid),
            _ => false,
        };
        if !allowed {
            tracing::warn!(
                "Rejected Windows IPC client (sid={})",
                client_sid.as_deref().unwrap_or("unknown")
            );
            tokio::spawn(reject_ipc_client(connected));
            continue;
        }

        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            tracing::warn!(
                "Rejected Windows IPC connection: concurrent client limit ({MAX_IPC_CONNECTIONS}) reached"
            );
            continue;
        };
        let rt = Arc::clone(&runtime);
        tokio::spawn(async move {
            let _conn_permit = permit;
            if let Err(err) = handle_client_connection(connected, rt).await {
                tracing::debug!("Windows IPC client disconnected: {err}");
            }
        });
    }
}

struct ClientTelemetryState {
    active: bool,
    logs: bool,
    conns: bool,
    traffic: bool,
}

/// RAII per-client telemetry filter & reference-counted watcher guard.
struct ClientTelemetrySubscription {
    runtime: Arc<ServiceRuntime>,
    wants_logs: AtomicBool,
    wants_conns: AtomicBool,
    wants_traffic: AtomicBool,
    state: Mutex<ClientTelemetryState>,
}

impl ClientTelemetrySubscription {
    fn new(runtime: Arc<ServiceRuntime>, active_immediately: bool) -> Arc<Self> {
        let sub = Arc::new(Self {
            runtime,
            wants_logs: AtomicBool::new(true),
            wants_conns: AtomicBool::new(true),
            wants_traffic: AtomicBool::new(true),
            state: Mutex::new(ClientTelemetryState {
                active: false,
                logs: true,
                conns: true,
                traffic: true,
            }),
        });
        if active_immediately {
            sub.activate();
        }
        sub
    }

    fn activate(&self) {
        let mut st = self.state.lock();
        if st.active {
            return;
        }
        st.active = true;
        if st.logs {
            self.runtime
                .live_log_watchers
                .fetch_add(1, Ordering::Relaxed);
        }
        if st.conns {
            self.runtime
                .live_conn_watchers
                .fetch_add(1, Ordering::Relaxed);
            self.runtime.sync_live_connections_flag();
        }
        if st.traffic {
            self.runtime
                .live_traffic_watchers
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn update(&self, enable_logs: bool, enable_connections: bool, enable_traffic: bool) {
        let mut st = self.state.lock();
        self.wants_logs.store(enable_logs, Ordering::Relaxed);
        self.wants_conns
            .store(enable_connections, Ordering::Relaxed);
        self.wants_traffic.store(enable_traffic, Ordering::Relaxed);

        if st.active {
            if st.logs != enable_logs {
                if enable_logs {
                    self.runtime
                        .live_log_watchers
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.runtime
                        .live_log_watchers
                        .fetch_sub(1, Ordering::Relaxed);
                }
            }
            if st.conns != enable_connections {
                if enable_connections {
                    self.runtime
                        .live_conn_watchers
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.runtime
                        .live_conn_watchers
                        .fetch_sub(1, Ordering::Relaxed);
                }
                self.runtime.sync_live_connections_flag();
            }
            if st.traffic != enable_traffic {
                if enable_traffic {
                    self.runtime
                        .live_traffic_watchers
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.runtime
                        .live_traffic_watchers
                        .fetch_sub(1, Ordering::Relaxed);
                }
            }
        }

        st.logs = enable_logs;
        st.conns = enable_connections;
        st.traffic = enable_traffic;
    }

    fn allows_event(&self, ev: &IpcEvent) -> bool {
        match ev {
            IpcEvent::LogBatch(_) => self.wants_logs.load(Ordering::Relaxed),
            IpcEvent::ConnectionsSnapshot(_) => self.wants_conns.load(Ordering::Relaxed),
            IpcEvent::TrafficTick(_) => self.wants_traffic.load(Ordering::Relaxed),
            IpcEvent::StateChanged(_) | IpcEvent::Alert { .. } => true,
        }
    }
}

impl Drop for ClientTelemetrySubscription {
    fn drop(&mut self) {
        let st = self.state.get_mut();
        if !st.active {
            return;
        }
        st.active = false;
        if st.logs {
            self.runtime
                .live_log_watchers
                .fetch_sub(1, Ordering::Relaxed);
        }
        if st.conns {
            self.runtime
                .live_conn_watchers
                .fetch_sub(1, Ordering::Relaxed);
            self.runtime.sync_live_connections_flag();
        }
        if st.traffic {
            self.runtime
                .live_traffic_watchers
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
}

async fn handle_client_connection<S>(stream: S, runtime: Arc<ServiceRuntime>) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let initial_authed = runtime.ipc_token.lock().is_none();
    let initial_max_frame = if initial_authed {
        MAX_IPC_FRAME_BYTES
    } else {
        MAX_PREAUTH_FRAME_BYTES
    };
    let codec = LengthDelimitedCodec::builder()
        .max_frame_length(initial_max_frame)
        .new_codec();
    let mut framed = Framed::new(stream, codec);

    let (out_tx, mut out_rx) = mpsc::channel::<IpcFrame>(128);
    let mut events_rx = runtime.events_tx.subscribe();
    let authed = Arc::new(AtomicBool::new(initial_authed));
    let telemetry_sub = ClientTelemetrySubscription::new(Arc::clone(&runtime), initial_authed);

    // Forward broadcast telemetry/state events to authenticated clients honoring per-client filters
    let ev_tx = out_tx.clone();
    let ev_authed = Arc::clone(&authed);
    let ev_sub = Arc::clone(&telemetry_sub);
    let event_pusher = tokio::spawn(async move {
        loop {
            match events_rx.recv().await {
                Ok(ev) => {
                    if !ev_authed.load(Ordering::Acquire) || !ev_sub.allows_event(&ev) {
                        continue;
                    }
                    if ev_tx.send(IpcFrame::Event { event: ev }).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::debug!(
                        "IPC client event stream lagged by {skipped} events; continuing"
                    );
                    continue;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    let req_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_REQUESTS_PER_CONN));

    struct QueuedMutatingRequest {
        request_id: Uuid,
        payload: IpcRequest,
        _req_permit: tokio::sync::OwnedSemaphorePermit,
        _byte_permit: tokio::sync::OwnedSemaphorePermit,
    }
    let (mut_tx, mut mut_rx) =
        mpsc::channel::<QueuedMutatingRequest>(MAX_INFLIGHT_REQUESTS_PER_CONN);
    let rt_mut = Arc::clone(&runtime);
    let out_tx_mut = out_tx.clone();
    tokio::spawn(async move {
        while let Some(job) = mut_rx.recv().await {
            let QueuedMutatingRequest {
                request_id,
                payload,
                _req_permit,
                _byte_permit,
            } = job;
            let result = rt_mut.handle_request(payload).await;
            if out_tx_mut
                .send(IpcFrame::Response { request_id, result })
                .await
                .is_err()
            {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            Some(out_frame) = out_rx.recv() => {
                if let Ok(bytes) = serde_json::to_vec(&out_frame)
                    && framed.send(tokio_util::bytes::Bytes::from(bytes)).await.is_err()
                {
                    break;
                }
            }
            incoming = framed.next() => {
                let Some(item) = incoming else {
                    break;
                };
                let bytes = match item {
                    Ok(b) => b,
                    Err(err) => {
                        tracing::debug!("IPC frame decode rejected/closed: {err}");
                        break;
                    }
                };

                if !authed.load(Ordering::Acquire) && bytes.len() > MAX_PREAUTH_FRAME_BYTES {
                    break;
                }

                let frame: IpcFrame = match serde_json::from_slice(&bytes) {
                    Ok(f) => f,
                    Err(err) => {
                        if !authed.load(Ordering::Acquire) {
                            break;
                        }
                        let resp = IpcFrame::Response {
                            request_id: Uuid::nil(),
                            result: IpcResult::Err {
                                code: "BAD_FRAME".to_string(),
                                message: coreflow_ir::trf!("无效 IPC 帧: {err}",
        "Invalid IPC frame: {err}"),
                            },
                        };
                        let _ = out_tx.send(resp).await;
                        continue;
                    }
                };

                if let IpcFrame::Request {
                    request_id,
                    payload,
                } = frame
                {
                    let is_hello = matches!(payload, IpcRequest::AuthHello { .. });
                    if !authed.load(Ordering::Acquire) && !is_hello {
                        let resp = IpcFrame::Response {
                            request_id,
                            result: IpcResult::Err {
                                code: "UNAUTHORIZED".to_string(),
                                message: coreflow_ir::i18n::tr("请先完成 IPC AuthHello 鉴权握手", "Complete the IPC AuthHello handshake first").to_string(),
                            },
                        };
                        if let Ok(raw) = serde_json::to_vec(&resp) {
                            let _ = framed.send(tokio_util::bytes::Bytes::from(raw)).await;
                        }
                        continue;
                    }

                    if is_hello {
                        let result = runtime.handle_request(payload).await;
                        if matches!(result, IpcResult::Ok { .. }) {
                            authed.store(true, Ordering::Release);
                            telemetry_sub.activate();
                            framed.codec_mut().set_max_frame_length(MAX_IPC_FRAME_BYTES);
                        }
                        let resp = IpcFrame::Response { request_id, result };
                        if let Ok(raw) = serde_json::to_vec(&resp)
                            && framed.send(tokio_util::bytes::Bytes::from(raw)).await.is_err()
                        {
                            break;
                        }
                        continue;
                    }

                    if let IpcRequest::SubscribeTelemetry {
                        enable_logs,
                        enable_connections,
                        enable_traffic,
                    } = payload
                    {
                        telemetry_sub.update(enable_logs, enable_connections, enable_traffic);
                        let _ = out_tx
                            .send(IpcFrame::Response {
                                request_id,
                                result: IpcResult::Ok {
                                    data: IpcResponseData::Ack,
                                },
                            })
                            .await;
                        continue;
                    }

                    let Ok(permit) = Arc::clone(&req_sem).acquire_owned().await else {
                        break;
                    };
                    let permit_bytes = bytes.len().clamp(1, MAX_IPC_FRAME_BYTES) as u32;
                    let Ok(byte_permit) = Arc::clone(&runtime.inflight_bytes_sem)
                        .acquire_many_owned(permit_bytes)
                        .await
                    else {
                        break;
                    };
                    if is_mutating_ipc_request(&payload) {
                        if mut_tx
                            .send(QueuedMutatingRequest {
                                request_id,
                                payload,
                                _req_permit: permit,
                                _byte_permit: byte_permit,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    } else {
                        let rt = Arc::clone(&runtime);
                        let tx = out_tx.clone();
                        tokio::spawn(async move {
                            let _req_permit = permit;
                            let _byte_permit = byte_permit;
                            let result = rt.handle_request(payload).await;
                            let _ = tx
                                .send(IpcFrame::Response { request_id, result })
                                .await;
                        });
                    }
                }
            }
        }
    }

    event_pusher.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use coreflow_ir::{CoreKind, TrafficTick, UnifiedIrBundle, parse_share_link};
    use tempfile::tempdir;

    #[cfg(unix)]
    #[tokio::test]
    async fn test_uds_ipc_roundtrip_and_peer_auth() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("service.sock");
        let rt = ServiceRuntime::new(dir.path().to_path_buf());

        let srv_sock = sock_path.clone();
        let srv_rt = rt.clone();
        let server = tokio::spawn(async move {
            let _ = run_uds_server(&srv_sock, srv_rt).await;
        });

        for _ in 0..30 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let codec = LengthDelimitedCodec::builder()
            .max_frame_length(MAX_IPC_FRAME_BYTES)
            .new_codec();
        let framed = Framed::new(stream, codec);
        let (mut sink, mut source) = framed.split::<tokio_util::bytes::Bytes>();

        // 1. AuthHello
        let req_id = Uuid::now_v7();
        let hello = IpcFrame::Request {
            request_id: req_id,
            payload: IpcRequest::AuthHello {
                protocol_version: IPC_PROTOCOL_VERSION,
                client_version: "0.1.0".to_string(),
                dev_token: None,

                ui_language: None,
            },
        };
        sink.send(tokio_util::bytes::Bytes::from(
            serde_json::to_vec(&hello).unwrap(),
        ))
        .await
        .unwrap();

        let raw = source.next().await.unwrap().unwrap();
        let resp: IpcFrame = serde_json::from_slice(&raw).unwrap();
        match resp {
            IpcFrame::Response {
                request_id,
                result:
                    IpcResult::Ok {
                        data: IpcResponseData::Hello(caps),
                    },
            } => {
                assert_eq!(request_id, req_id);
                assert_eq!(caps.protocol_version, IPC_PROTOCOL_VERSION);
                assert_eq!(caps.platform, std::env::consts::OS);
                assert!(caps.supports_telemetry_filter);
            }
            other => panic!("unexpected hello response: {other:?}"),
        }

        // 2. CompatCheck over live UDS
        let hy2 =
            parse_share_link("hysteria2://pw@vps.example.com:443?sni=vps.example.com#HY2").unwrap();
        let mut bundle = UnifiedIrBundle::default();
        bundle.nodes.push(hy2);
        let req2 = IpcFrame::Request {
            request_id: Uuid::now_v7(),
            payload: IpcRequest::CompatCheck {
                bundle,
                target_core: CoreKind::Xray,
            },
        };
        sink.send(tokio_util::bytes::Bytes::from(
            serde_json::to_vec(&req2).unwrap(),
        ))
        .await
        .unwrap();

        let raw2 = source.next().await.unwrap().unwrap();
        let resp2: IpcFrame = serde_json::from_slice(&raw2).unwrap();
        match resp2 {
            IpcFrame::Response {
                result:
                    IpcResult::Ok {
                        data: IpcResponseData::Compat(diags),
                    },
                ..
            } => {
                assert!(diags.iter().any(|d| d.code == "XRAY_NO_HYSTERIA2"));
            }
            other => panic!("unexpected compat response: {other:?}"),
        }

        server.abort();
    }

    #[tokio::test]
    async fn test_new_ipc_handlers_preview_audit_mitm_sub_and_rulesets() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempdir().unwrap();
        let rt = ServiceRuntime::new(dir.path().to_path_buf());

        // 1. PreviewCompiledConfig
        let mut bundle = UnifiedIrBundle::default();
        let vless = parse_share_link(
            "vless://11111111-2222-3333-4444-555555555555@hk.example.com:443?security=tls&sni=hk.example.com#HK",
        )
        .unwrap();
        bundle.nodes.push(vless);
        match rt
            .handle_request(IpcRequest::PreviewCompiledConfig {
                bundle,
                target_core: CoreKind::SingBox,
            })
            .await
        {
            IpcResult::Ok {
                data: IpcResponseData::CompiledConfigPreview(preview),
            } => {
                assert_eq!(preview.filename, "sing-box.json");
                assert!(preview.content.contains("\"type\": \"vless\""));
            }
            other => panic!("unexpected preview result: {other:?}"),
        }

        // 2. RequestAuditSnapshot (verify connection + DNS + FakeIP + close on stop)
        rt.auditor
            .ingest_live_connections(&[LiveConnectionObservation {
                id: "conn-1".to_string(),
                app_name: "Safari".to_string(),
                network: "tcp".to_string(),
                target_host: "claude.ai".to_string(),
                target_port: 443,
                rule_hit: "DOMAIN-SUFFIX,claude.ai".to_string(),
                outbound_label: "US-01".to_string(),
                up_bytes: 512,
                down_bytes: 4096,
            }]);
        rt.auditor.ingest_log_for_dns_and_failures(
            "sing-box",
            "INFO dns: exchanged claude.ai NOERROR 198.18.0.42 (15ms) https://1.1.1.1/dns-query",
        );
        rt.auditor.mark_all_closed();

        match rt.handle_request(IpcRequest::RequestAuditSnapshot).await {
            IpcResult::Ok {
                data: IpcResponseData::AuditSnapshot(snap),
            } => {
                assert_eq!(snap.history.len(), 1);
                assert_eq!(snap.history[0].status, "Closed");
                assert_eq!(snap.history[0].matched_rule, "DOMAIN-SUFFIX,claude.ai");
                assert_eq!(snap.dns_queries.len(), 1);
                assert_eq!(snap.dns_queries[0].domain, "claude.ai");
                assert_eq!(snap.dns_queries[0].fake_ip.as_deref(), Some("198.18.0.42"));
            }
            other => panic!("unexpected audit snapshot: {other:?}"),
        }

        // 3. MitmStatusOrGenerateCa (real headers + empty body previews, never "<N> B")
        rt.http_capture.record_wire_request(
            "GET /v1/models HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
            Some(200),
            Some("application/json".to_string()),
            128,
            1024,
            Some(42),
            Some("curl".to_string()),
        );
        // A status query must never mint root CA key material on its own.
        match rt.handle_request(IpcRequest::MitmCaptureStatus).await {
            IpcResult::Ok {
                data: IpcResponseData::MitmCaInfo(info),
            } => {
                assert!(info.cert_pem_path.is_empty());
                assert!(
                    !rt.mitm_parent_dir()
                        .join("mitm")
                        .join("coreflow-ca.key")
                        .exists()
                );
                assert_eq!(info.captured_requests.len(), 1);
            }
            other => panic!("unexpected capture status: {other:?}"),
        }
        match rt
            .handle_request(IpcRequest::MitmStatusOrGenerateCa { regenerate: false })
            .await
        {
            IpcResult::Ok {
                data: IpcResponseData::MitmCaInfo(info),
            } => {
                assert!(Path::new(&info.cert_pem_path).exists());
                assert!(!info.cert_fingerprint.is_empty());
                assert!(!info.untrust_command.is_empty());
                assert!(!info.capture_enabled);
                #[cfg(target_os = "macos")]
                assert!(info.trust_command.contains("security add-trusted-cert"));
                #[cfg(target_os = "windows")]
                assert!(info.trust_command.contains("certutil -addstore"));
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                assert!(!info.trust_command.is_empty());
                assert_eq!(info.captured_requests.len(), 1);
                assert_eq!(info.captured_requests[0].host, "api.openai.com");
                assert!(info.captured_requests[0].request_body_preview.is_empty());
                assert!(info.captured_requests[0].response_body_preview.is_empty());
                assert!(
                    info.captured_requests[0]
                        .request_headers
                        .iter()
                        .any(|(k, v)| k == "Host" && v == "api.openai.com")
                );
                assert!(
                    info.captured_requests[0]
                        .response_headers
                        .iter()
                        .any(|(k, v)| k == "Content-Type" && v == "application/json")
                );
            }
            other => panic!("unexpected mitm ca info: {other:?}"),
        }

        // 4. SubscriptionFetch & RefreshRuleProviders via local HTTP mock listener
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let mock_http = tokio::spawn(async move {
            for idx in 0..2 {
                if let Ok((mut sock, _)) = http_listener.accept().await {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let resp = if idx == 0 {
                        let body = "socks5://u:p@127.0.0.1:1080#LocalSocks\n";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nSubscription-Userinfo: upload=100; download=200; total=1000; expire=1893456000\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else {
                        let body = "payload:\n  - '+.apple.com'\n";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        match rt
            .handle_request(IpcRequest::SubscriptionFetch {
                url: format!("http://127.0.0.1:{http_port}/sub"),
                user_agent: String::new(),
                group_name: "TestSub".to_string(),
                import_mode: SubscriptionImportMode::FullTopology,
                pipeline: coreflow_ir::SubStorePipeline::default(),
            })
            .await
        {
            IpcResult::Ok {
                data: IpcResponseData::FetchedSubscription(sub),
            } if !is_privileged_process() => {
                assert_eq!(sub.nodes.len(), 1);
                assert_eq!(sub.nodes[0].group, "TestSub");
                assert_eq!(sub.upload_bytes, 100);
                assert_eq!(sub.download_bytes, 200);
                assert_eq!(sub.total_bytes, Some(1000));
            }
            // Elevated test runs (e.g. Windows CI) take the privileged path: client work is refused.
            IpcResult::Err { code, .. } if is_privileged_process() => {
                assert_eq!(code, "HANDLED_BY_CLIENT");
            }
            other => panic!("unexpected subscription fetch result: {other:?}"),
        }

        let provider = coreflow_ir::RuleProvider::new(
            "apple-direct",
            format!("http://127.0.0.1:{http_port}/apple.yaml"),
            "domain",
            "yaml",
        );
        match rt
            .handle_request(IpcRequest::RefreshRuleProviders {
                providers: vec![provider],
                mirror_prefix: None,
            })
            .await
        {
            IpcResult::Ok {
                data: IpcResponseData::UpdatedProviders(updated),
            } if !is_privileged_process() => {
                assert_eq!(updated.len(), 1);
                assert!(updated[0].updated_at.is_some());
                assert!(rt.work_dir.join("rulesets/apple-direct.yaml").exists());
            }
            IpcResult::Err { code, .. } if is_privileged_process() => {
                assert_eq!(code, HANDLED_BY_CLIENT_CODE);
            }
            other => panic!("unexpected rule provider refresh: {other:?}"),
        }

        mock_http.abort();
    }

    #[tokio::test]
    async fn test_service_security_remediations_protocol_core_verify_and_ruleset_traversal() {
        let dir = tempdir().unwrap();
        let rt = ServiceRuntime::new(dir.path().to_path_buf());

        // 1. AuthHello must reject incompatible protocol version
        match rt
            .handle_request(IpcRequest::AuthHello {
                protocol_version: IPC_PROTOCOL_VERSION + 99,
                client_version: "9.9.9".to_string(),
                dev_token: None,

                ui_language: None,
            })
            .await
        {
            IpcResult::Err { code, .. } => assert_eq!(code, "PROTOCOL_MISMATCH"),
            other => panic!("expected PROTOCOL_MISMATCH, got {other:?}"),
        }

        // 2. CoreVerify must refuse files outside managed core directories
        match rt
            .handle_request(IpcRequest::CoreVerify {
                binary_path: "/etc/hosts".to_string(),
                expected_sha256: None,
            })
            .await
        {
            IpcResult::Err { code, .. } => assert_eq!(code, "CORE_VERIFY_FAILED"),
            other => panic!("expected CORE_VERIFY_FAILED for /etc/hosts, got {other:?}"),
        }

        // 3. RefreshRuleProviders must reject traversal/unsupported formats like "../../etc/evil"
        let bad_provider = coreflow_ir::RuleProvider::new(
            "evil",
            "https://example.com/rules.yaml",
            "domain",
            "../../etc/evil",
        );
        match rt
            .handle_request_with_privilege(
                IpcRequest::RefreshRuleProviders {
                    providers: vec![bad_provider],
                    mirror_prefix: None,
                },
                false,
            )
            .await
        {
            IpcResult::Err { code, .. } => assert_eq!(code, "RULE_PROVIDER_REFRESH_FAILED"),
            other => panic!("expected RULE_PROVIDER_REFRESH_FAILED, got {other:?}"),
        }
    }

    #[test]
    fn test_collect_active_vps_hosts_filters_unreferenced_bogons_and_chain_exit_hops() {
        let mut bundle = UnifiedIrBundle::default();
        let active_relay = parse_share_link("socks5://u:p@1.1.1.1:1080#Relay").unwrap();
        let exit_hop = parse_share_link("socks5://u:p@8.8.8.8:1080#Exit").unwrap();
        let unreferenced = parse_share_link("socks5://u:p@9.9.9.9:1080#Unused").unwrap();
        let bogon_fakeip = parse_share_link("socks5://u:p@198.18.0.55:1080#FakeIpNode").unwrap();
        let loopback_node = parse_share_link("socks5://u:p@127.0.0.1:1080#Loopback").unwrap();

        let chain = ProxyChain::new("RelayToExit", vec![active_relay.id, exit_hop.id]);
        let chain_id = chain.id;

        let mut select_group = ProxyGroup::new(
            "ManualGroup",
            ProxyGroupKind::Select,
            vec![unreferenced.id, bogon_fakeip.id, loopback_node.id],
        );
        select_group.selected = Some(OutboundTarget::Node(bogon_fakeip.id));
        let group_id = select_group.id;

        bundle.nodes = vec![
            active_relay.clone(),
            exit_hop,
            unreferenced,
            bogon_fakeip,
            loopback_node,
        ];
        bundle.chains.push(chain);
        bundle.proxy_groups.push(select_group);
        bundle.runtime.routing_mode = RoutingMode::Rule;
        bundle.runtime.default_outbound = OutboundTarget::Chain(chain_id);
        bundle.traffic_rules.push(coreflow_ir::TrafficRule::new(
            coreflow_ir::TrafficRuleKind::DomainSuffix,
            "example.com",
            OutboundTarget::Group(group_id),
        ));

        let (vps_ips, primary_ips) = collect_active_vps_hosts(&bundle);
        assert_eq!(primary_ips, vec!["1.1.1.1".to_string()]);
        // Must ONLY contain entry relay 1.1.1.1; exit hop 8.8.8.8, unreferenced 9.9.9.9,
        // FakeIP 198.18.0.55, and loopback 127.0.0.1 must all be excluded!
        assert_eq!(vps_ips, vec!["1.1.1.1".to_string()]);
    }

    #[tokio::test]
    async fn test_preauth_frame_cap_and_telemetry_traffic_filter() {
        let dir = tempdir().unwrap();
        let rt = ServiceRuntime::new(dir.path().to_path_buf());
        *rt.ipc_token.lock() = Some("secret-token-123".to_string());

        // 1. Oversized (> 4 KiB) pre-auth frame is rejected immediately before AuthHello
        let (c1, s1) = tokio::io::duplex(64 * 1024);
        let rt1 = Arc::clone(&rt);
        let conn1 = tokio::spawn(async move { handle_client_connection(s1, rt1).await });
        let mut framed1 = Framed::new(
            c1,
            LengthDelimitedCodec::builder()
                .max_frame_length(MAX_IPC_FRAME_BYTES)
                .new_codec(),
        );
        let giant_unauth = vec![b'a'; MAX_PREAUTH_FRAME_BYTES + 512];
        let _ = framed1
            .send(tokio_util::bytes::Bytes::from(giant_unauth))
            .await;
        assert!(
            framed1.next().await.is_none(),
            "connection must close immediately on >4 KiB pre-auth frame"
        );
        let _ = conn1.await;

        // 2. Valid AuthHello upgrades max frame size and enables SubscribeTelemetry traffic gating
        let (c2, s2) = tokio::io::duplex(128 * 1024);
        let rt2 = Arc::clone(&rt);
        let conn2 = tokio::spawn(async move { handle_client_connection(s2, rt2).await });
        let mut framed2 = Framed::new(
            c2,
            LengthDelimitedCodec::builder()
                .max_frame_length(MAX_IPC_FRAME_BYTES)
                .new_codec(),
        );

        let hello = IpcFrame::Request {
            request_id: Uuid::now_v7(),
            payload: IpcRequest::AuthHello {
                protocol_version: IPC_PROTOCOL_VERSION,
                client_version: "0.1.0".to_string(),
                dev_token: Some("secret-token-123".to_string()),

                ui_language: None,
            },
        };
        framed2
            .send(tokio_util::bytes::Bytes::from(
                serde_json::to_vec(&hello).unwrap(),
            ))
            .await
            .unwrap();
        let _ = framed2.next().await.unwrap().unwrap();
        assert_eq!(rt.live_traffic_watchers.load(Ordering::Relaxed), 1);
        assert_eq!(rt.live_conn_watchers.load(Ordering::Relaxed), 1);

        // Disable traffic & connection events while keeping StateChanged active
        let sub_req = IpcFrame::Request {
            request_id: Uuid::now_v7(),
            payload: IpcRequest::SubscribeTelemetry {
                enable_logs: false,
                enable_connections: false,
                enable_traffic: false,
            },
        };
        framed2
            .send(tokio_util::bytes::Bytes::from(
                serde_json::to_vec(&sub_req).unwrap(),
            ))
            .await
            .unwrap();
        let _ = framed2.next().await.unwrap().unwrap();
        assert_eq!(rt.live_traffic_watchers.load(Ordering::Relaxed), 0);
        assert_eq!(rt.live_conn_watchers.load(Ordering::Relaxed), 0);
        assert_eq!(rt.live_log_watchers.load(Ordering::Relaxed), 0);

        // Broadcast TrafficTick (must be suppressed) followed by StateChanged (must arrive)
        let _ = rt.events_tx.send(IpcEvent::TrafficTick(TrafficTick {
            up_bytes_per_sec: 100,
            down_bytes_per_sec: 200,
            total_up_bytes: 100,
            total_down_bytes: 200,
            active_connections: 1,
            timestamp: chrono::Utc::now(),
        }));
        let _ = rt
            .events_tx
            .send(IpcEvent::StateChanged(ServiceStatus::default()));

        let next_raw = tokio::time::timeout(Duration::from_secs(1), framed2.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let next_frame: IpcFrame = serde_json::from_slice(&next_raw).unwrap();
        assert!(
            matches!(
                next_frame,
                IpcFrame::Event {
                    event: IpcEvent::StateChanged(_)
                }
            ),
            "TrafficTick should have been filtered out, got {next_frame:?}"
        );

        drop(framed2);
        let _ = conn2.await;
    }

    #[tokio::test]
    async fn test_mitm_capture_toggle_live_proxy_and_runtime_drop_no_arc_leak() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let dir = tempdir().unwrap();
        let rt = ServiceRuntime::new(dir.path().to_path_buf());
        let weak = rt.weak_self();

        // Mock upstream HTTP proxy listener
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let upstream_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = "{\"ok\":true}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        {
            let mut st = rt.status.lock();
            st.state = ProxyRunState::Running;
            st.active_core = Some(CoreKind::SingBox);
            st.engine_mode = Some(EngineMode::SystemProxy);
            st.mixed_port = upstream_port;
        }

        // Enable MITM capture
        let info_on = match rt
            .handle_request(IpcRequest::MitmCaptureToggle { enabled: true })
            .await
        {
            IpcResult::Ok {
                data: IpcResponseData::MitmCaInfo(info),
            } => info,
            other => panic!("expected MitmCaInfo on enable, got {other:?}"),
        };
        assert!(info_on.capture_enabled);

        let capture_addr = rt.mitm_proxy.lock().await.as_ref().unwrap().listen_addr();
        let mut client = TcpStream::connect(capture_addr).await.unwrap();
        client
            .write_all(
                b"GET http://api.example.com/v1/ping?api_key=secret123 HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await.unwrap();
        drop(client);
        assert!(String::from_utf8_lossy(&resp_buf).contains("200 OK"));
        let _ = upstream_srv.await;
        for _ in 0..25 {
            if !rt.http_capture.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Disable MITM capture and verify captured request is present with redacted query & empty body preview
        let info_off = match rt
            .handle_request(IpcRequest::MitmCaptureToggle { enabled: false })
            .await
        {
            IpcResult::Ok {
                data: IpcResponseData::MitmCaInfo(info),
            } => info,
            other => panic!("expected MitmCaInfo on disable, got {other:?}"),
        };
        assert!(!info_off.capture_enabled);
        assert_eq!(info_off.captured_requests.len(), 1);
        assert_eq!(
            info_off.captured_requests[0].url,
            "http://api.example.com/v1/ping?api_key=***"
        );
        assert!(
            info_off.captured_requests[0]
                .request_body_preview
                .is_empty()
        );

        // Verify DaemonShutdown notifies waiters in non-privileged mode
        if !is_privileged_process() {
            let notify = rt.shutdown_notify();
            let waiter = tokio::spawn(async move { notify.notified().await });
            tokio::task::yield_now().await;
            let sd_res = rt.handle_request(IpcRequest::DaemonShutdown).await;
            assert!(matches!(
                sd_res,
                IpcResult::Ok {
                    data: IpcResponseData::Ack
                }
            ));
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("DaemonShutdown should trigger shutdown_notify")
                .unwrap();
        }

        // Dropping the final Arc<ServiceRuntime> must immediately drop refcount to 0 (`DIV-SVC-07`)
        drop(rt);
        assert!(
            weak.upgrade().is_none(),
            "ServiceRuntime leaked via strong Arc cycle in background task!"
        );
    }

    #[tokio::test]
    async fn test_probe_url_test_cached_bundle_chains_and_no_xray_mixed_port_spoof() {
        let dir = tempdir().unwrap();
        let rt = ServiceRuntime::new(dir.path().to_path_buf());

        // Start a local TCP listener so TCPing succeeds on entry relay, plus a dead port for non-default node
        let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay_listener.local_addr().unwrap().port();

        let default_node =
            parse_share_link(&format!("socks5://u:p@127.0.0.1:{relay_port}#Default")).unwrap();
        let dead_quic_node =
            parse_share_link("hysteria2://pw@127.0.0.1:9?sni=example.com#DeadQuic").unwrap();
        let chain = ProxyChain::new("TestChain", vec![default_node.id, dead_quic_node.id]);
        let chain_id = chain.id;
        let dead_id = dead_quic_node.id;

        let mut bundle = UnifiedIrBundle::default();
        bundle.runtime.active_core = CoreKind::Xray;
        bundle.runtime.default_outbound = OutboundTarget::Node(default_node.id);
        bundle.nodes = vec![default_node, dead_quic_node];
        bundle.chains.push(chain);

        *rt.last_bundle.lock() = Some((bundle, None));
        {
            let mut st = rt.status.lock();
            st.state = ProxyRunState::Running;
            st.active_core = Some(CoreKind::Xray);
            st.mixed_port = relay_port;
        }

        // Probe with `bundle: None` (`IR-11`), testing both `dead_quic_node` and `chain_id` (`XCRATE-01`)
        // Force `is_privileged = false` so user-mode probe fallback is tested deterministically
        // even when CI runs `cargo test` elevated as Administrator (`test_handled_by_client_guards_in_privileged_mode`
        // covers `is_privileged = true`).
        match rt
            .handle_request_with_privilege(
                IpcRequest::ProbeUrlTest {
                    bundle: None,
                    node_ids: vec![dead_id],
                    chain_ids: vec![chain_id],
                    test_url: "http://www.gstatic.com/generate_204".to_string(),
                },
                false,
            )
            .await
        {
            IpcResult::Ok {
                data: IpcResponseData::ProbeResults(results),
            } => {
                assert_eq!(results.len(), 2);
                let node_res = results
                    .iter()
                    .find(|r| r.node_id == Some(dead_id))
                    .expect("missing node probe result");
                // Must NOT spoof http204_ms via mixed_port, and must report explicit QUIC error!
                assert!(node_res.http204_ms.is_none());
                assert!(node_res.tcping_ms.is_none());
                assert!(node_res.error.is_some());

                let chain_res = results
                    .iter()
                    .find(|r| r.chain_id == Some(chain_id))
                    .expect("missing chain probe result");
                assert!(chain_res.tcping_ms.is_some());
                assert!(chain_res.error.is_none());
            }
            other => panic!("unexpected ProbeUrlTest response: {other:?}"),
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn test_windows_named_pipe_ipc_roundtrip_and_token_auth() {
        use tokio::net::windows::named_pipe::ClientOptions;

        let dir = tempdir().unwrap();
        let pipe_name = format!(r"\\.\pipe\coreflow-test-{}", Uuid::new_v4().simple());
        let pipe_path = PathBuf::from(&pipe_name);
        let rt = ServiceRuntime::new(dir.path().to_path_buf());

        let srv_pipe = pipe_path.clone();
        let srv_rt = rt.clone();
        let server = tokio::spawn(async move {
            let _ = run_ipc_server(&srv_pipe, srv_rt).await;
        });

        let token_path = rt.run_dir.join("ipc.token");
        for _ in 0..50 {
            if token_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let token = fs::read_to_string(&token_path).unwrap().trim().to_string();
        assert!(!token.is_empty());

        let client = {
            let mut opened = None;
            for _ in 0..50 {
                if let Ok(c) = ClientOptions::new().open(&pipe_name) {
                    opened = Some(c);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            opened.expect("failed to open test Windows named pipe")
        };
        let codec = LengthDelimitedCodec::builder()
            .max_frame_length(MAX_IPC_FRAME_BYTES)
            .new_codec();
        let framed = Framed::new(client, codec);
        let (mut sink, mut source) = framed.split::<tokio_util::bytes::Bytes>();

        let unauth_req = IpcFrame::Request {
            request_id: Uuid::now_v7(),
            payload: IpcRequest::ProxyStatus,
        };
        sink.send(tokio_util::bytes::Bytes::from(
            serde_json::to_vec(&unauth_req).unwrap(),
        ))
        .await
        .unwrap();
        let raw_unauth = source.next().await.unwrap().unwrap();
        let resp_unauth: IpcFrame = serde_json::from_slice(&raw_unauth).unwrap();
        assert!(matches!(
            resp_unauth,
            IpcFrame::Response {
                result: IpcResult::Err { ref code, .. },
                ..
            } if code == "UNAUTHORIZED"
        ));

        let hello = IpcFrame::Request {
            request_id: Uuid::now_v7(),
            payload: IpcRequest::AuthHello {
                protocol_version: IPC_PROTOCOL_VERSION,
                client_version: "0.1.0".to_string(),
                dev_token: Some(token),

                ui_language: None,
            },
        };
        sink.send(tokio_util::bytes::Bytes::from(
            serde_json::to_vec(&hello).unwrap(),
        ))
        .await
        .unwrap();
        let raw_ok = source.next().await.unwrap().unwrap();
        let resp_ok: IpcFrame = serde_json::from_slice(&raw_ok).unwrap();
        assert!(matches!(
            resp_ok,
            IpcFrame::Response {
                result: IpcResult::Ok {
                    data: IpcResponseData::Hello(_)
                },
                ..
            }
        ));

        server.abort();
    }

    async fn spawn_mock_clash_controller(
        fail_first_n_puts: usize,
    ) -> (
        u16,
        Arc<Mutex<Vec<(String, String, String)>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let log: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&log);

        let handle = tokio::spawn(async move {
            let mut put_count = 0usize;
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let mut header_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = sock.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let end = pos + 4;
                        header_end = Some(end);
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_len
                    {
                        break;
                    }
                }

                let text = String::from_utf8_lossy(&buf);
                let first_line = text.lines().next().unwrap_or_default();
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let body = header_end
                    .map(|end| String::from_utf8_lossy(&buf[end..]).into_owned())
                    .unwrap_or_default();

                log_clone
                    .lock()
                    .push((method.clone(), path.clone(), body.clone()));

                let status = if method == "PUT" && path.starts_with("/proxies/") {
                    put_count += 1;
                    if put_count <= fail_first_n_puts {
                        "500 Internal Server Error"
                    } else {
                        "204 No Content"
                    }
                } else {
                    "204 No Content"
                };
                let resp =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        (port, log, handle)
    }

    #[tokio::test]
    async fn test_mutating_ipc_requests_execute_strictly_fifo_without_blocking_readonly_queries() {
        let dir = tempdir().unwrap();
        let rt = ServiceRuntime::new(dir.path().to_path_buf());
        *rt.bundle_paths_cache.lock() = Some((Instant::now(), HashMap::new()));
        #[cfg(target_os = "windows")]
        let _ = rt.guard.capture_snapshot_with_scope(None, false, true);

        let (ctrl_port, api_log, ctrl_srv) = spawn_mock_clash_controller(0).await;
        let node_a = parse_share_link("socks5://u:p@1.1.1.1:1080#NodeA").unwrap();
        let node_b = parse_share_link("socks5://u:p@1.0.0.1:1080#NodeB").unwrap();
        let mut group =
            ProxyGroup::new("Manual", ProxyGroupKind::Select, vec![node_a.id, node_b.id]);
        group.selected = Some(OutboundTarget::Node(node_a.id));
        let group_id = group.id;

        let mut bundle = UnifiedIrBundle::default();
        bundle.runtime.active_core = CoreKind::SingBox;
        bundle.runtime.engine_mode = EngineMode::SystemProxy;
        bundle.runtime.routing_mode = RoutingMode::Rule;
        bundle.runtime.control_api_port = ctrl_port;
        bundle.runtime.default_outbound = OutboundTarget::Group(group_id);
        bundle.nodes = vec![node_a.clone(), node_b.clone()];
        bundle.proxy_groups.push(group);

        let tc = Arc::new(TelemetryClient::new(
            CoreKind::SingBox,
            format!("127.0.0.1:{ctrl_port}"),
            "test-secret".to_string(),
        ));
        *rt.active_secret.lock() = "test-secret".to_string();
        *rt.telemetry_client.lock() = Some(tc);
        *rt.last_bundle.lock() = Some((bundle.clone(), None));
        {
            let mut st = rt.status.lock();
            st.state = ProxyRunState::Running;
            st.active_core = Some(CoreKind::SingBox);
            st.engine_mode = Some(EngineMode::SystemProxy);
            st.routing_mode = Some(RoutingMode::Rule);
            st.default_outbound = Some(OutboundTarget::Group(group_id));
            st.mixed_port = bundle.runtime.mixed_port;
            st.control_api_port = ctrl_port;
        }

        // Delay ONLY the first mutating SelectProxyGroup(Node A) by 180ms; SelectProxyGroup(Node B)
        // and read-only ProxyStatus have 0ms delay. Without strict FIFO ordering, Node B would run
        // first and Node A would finish second and overwrite Node B back to Node A!
        let target_a = OutboundTarget::Node(node_a.id);
        let target_a_for_hook = target_a.clone();
        *rt.request_test_delay_hook.lock() = Some(Arc::new(move |req| match req {
            IpcRequest::SelectProxyGroup { target, .. } if *target == target_a_for_hook => {
                Some(Duration::from_millis(180))
            }
            _ => None,
        }));

        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let rt_conn = Arc::clone(&rt);
        let conn_task =
            tokio::spawn(async move { handle_client_connection(server_io, rt_conn).await });
        let mut framed = Framed::new(
            client_io,
            LengthDelimitedCodec::builder()
                .max_frame_length(MAX_IPC_FRAME_BYTES)
                .new_codec(),
        );

        let maybe_token = rt.ipc_token.lock().clone();
        if let Some(token) = maybe_token {
            let hello = IpcFrame::Request {
                request_id: Uuid::now_v7(),
                payload: IpcRequest::AuthHello {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    client_version: "0.1.0".to_string(),
                    dev_token: Some(token),
                    ui_language: None,
                },
            };
            framed
                .send(tokio_util::bytes::Bytes::from(
                    serde_json::to_vec(&hello).unwrap(),
                ))
                .await
                .unwrap();
            let raw_hello = framed.next().await.unwrap().unwrap();
            let resp_hello: IpcFrame = serde_json::from_slice(&raw_hello).unwrap();
            assert!(matches!(
                resp_hello,
                IpcFrame::Response {
                    result: IpcResult::Ok {
                        data: IpcResponseData::Hello(_)
                    },
                    ..
                }
            ));
        }

        // Disable broadcast events so we deterministic-read exact RPC responses in arrival order.
        let sub_off = IpcFrame::Request {
            request_id: Uuid::now_v7(),
            payload: IpcRequest::SubscribeTelemetry {
                enable_logs: false,
                enable_connections: false,
                enable_traffic: false,
            },
        };
        framed
            .send(tokio_util::bytes::Bytes::from(
                serde_json::to_vec(&sub_off).unwrap(),
            ))
            .await
            .unwrap();
        let _ = framed.next().await.unwrap().unwrap();

        let id_mut_1 = Uuid::now_v7();
        let id_mut_2 = Uuid::now_v7();
        let id_ro = Uuid::now_v7();

        for (req_id, payload) in [
            (
                id_mut_1,
                IpcRequest::SelectProxyGroup {
                    group_id,
                    target: OutboundTarget::Node(node_a.id),
                    bundle: None,
                },
            ),
            (
                id_mut_2,
                IpcRequest::SelectProxyGroup {
                    group_id,
                    target: OutboundTarget::Node(node_b.id),
                    bundle: None,
                },
            ),
            (id_ro, IpcRequest::ProxyStatus),
        ] {
            let frame = IpcFrame::Request {
                request_id: req_id,
                payload,
            };
            framed
                .send(tokio_util::bytes::Bytes::from(
                    serde_json::to_vec(&frame).unwrap(),
                ))
                .await
                .unwrap();
        }

        let mut response_order: Vec<(Uuid, IpcResult)> = Vec::new();
        while response_order.len() < 3 {
            let raw = tokio::time::timeout(Duration::from_secs(15), framed.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let frame: IpcFrame = serde_json::from_slice(&raw).unwrap();
            if let IpcFrame::Response { request_id, result } = frame {
                response_order.push((request_id, result));
            }
        }

        // Read-only ProxyStatus must complete FIRST while mut_1 is sleeping 180ms!
        assert_eq!(
            response_order[0].0, id_ro,
            "Read-only ProxyStatus should not be blocked behind 180ms mutating request"
        );

        let mut_ids: Vec<Uuid> = response_order
            .iter()
            .filter(|(id, _)| *id != id_ro)
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(
            mut_ids,
            vec![id_mut_1, id_mut_2],
            "Mutating IPC requests must execute and respond in strict FIFO order!"
        );

        let rev1 = match &response_order[1].1 {
            IpcResult::Ok {
                data: IpcResponseData::Status(st),
            } => st.config_revision,
            other => panic!("expected Status for mut_1, got {other:?}"),
        };
        let rev2 = match &response_order[2].1 {
            IpcResult::Ok {
                data: IpcResponseData::Status(st),
            } => {
                assert_eq!(st.routing_mode, Some(RoutingMode::Rule));
                assert_eq!(st.default_outbound, Some(OutboundTarget::Group(group_id)));
                st.config_revision
            }
            other => panic!("expected Status for mut_2, got {other:?}"),
        };
        assert_eq!(rev1, 1);
        assert_eq!(rev2, 2);

        // Final selected member in last_bundle and last PUT /proxies call MUST be Node B!
        let saved_sel = rt
            .last_bundle
            .lock()
            .as_ref()
            .and_then(|(b, _)| b.proxy_groups.iter().find(|g| g.id == group_id))
            .and_then(|g| g.selected.clone());
        assert_eq!(saved_sel, Some(OutboundTarget::Node(node_b.id)));

        let calls = api_log.lock().clone();
        let puts: Vec<&(String, String, String)> = calls
            .iter()
            .filter(|(m, p, _)| m == "PUT" && p.starts_with("/proxies/"))
            .collect();
        assert_eq!(puts.len(), 2);
        assert!(puts[0].2.contains(&node_tag(node_a.id)));
        assert!(puts[1].2.contains(&node_tag(node_b.id)));
        // Active connections must also be closed on each live group switch (A6)!
        let deletes = calls
            .iter()
            .filter(|(m, p, _)| m == "DELETE" && p == "/connections")
            .count();
        assert_eq!(deletes, 2);

        drop(framed);
        let _ = conn_task.await;
        let _ = rt.stop_proxy_internal().await;
        ctrl_srv.abort();
    }

    #[tokio::test]
    async fn test_singbox_and_mihomo_runtime_selection_reconciliation_and_crash_respawn() {
        let dir = tempdir().unwrap();
        let rt = ServiceRuntime::new(dir.path().to_path_buf());

        let node_a = parse_share_link("socks5://u:p@1.1.1.1:1080#NodeA").unwrap();
        let node_b = parse_share_link("socks5://u:p@1.0.0.1:1080#NodeB").unwrap();
        let grp_unsel = ProxyGroup::new(
            "AutoFirst",
            ProxyGroupKind::Select,
            vec![node_a.id, node_b.id],
        );
        let mut grp_sel = ProxyGroup::new(
            "ExplicitSecond",
            ProxyGroupKind::Select,
            vec![node_a.id, node_b.id],
        );
        grp_sel.selected = Some(OutboundTarget::Node(node_b.id));

        let mut bundle = UnifiedIrBundle::default();
        bundle.runtime.routing_mode = RoutingMode::Rule;
        bundle.runtime.default_outbound = OutboundTarget::Node(node_b.id);
        bundle.nodes = vec![node_a.clone(), node_b.clone()];
        bundle.proxy_groups = vec![grp_unsel.clone(), grp_sel.clone()];

        // 1. SingBox: failing reconciliation MUST clear `running_singbox_config` so future reloads
        //    do not short-circuit on an empty diff; succeeding reconciliation commits it!
        let sb_art =
            compile_bundle(&bundle, CoreKind::SingBox, &CompileOptions::default()).unwrap();
        let (fail_port, _, fail_srv) = spawn_mock_clash_controller(99).await;
        let tc_fail = TelemetryClient::new(
            CoreKind::SingBox,
            format!("127.0.0.1:{fail_port}"),
            "sec".to_string(),
        );
        *rt.running_singbox_config.lock() = Some("{\"stale\":true}".to_string());
        let err = rt
            .reconcile_core_runtime_selections(
                CoreKind::SingBox,
                &bundle,
                &sb_art.config_content,
                &tc_fail,
                Duration::from_millis(120),
            )
            .await;
        assert!(err.is_err());
        assert!(
            rt.running_singbox_config.lock().is_none(),
            "running_singbox_config must be cleared when apply_runtime_selections fails!"
        );
        fail_srv.abort();

        let (ok_port, ok_log, ok_srv) = spawn_mock_clash_controller(0).await;
        let tc_sb = Arc::new(TelemetryClient::new(
            CoreKind::SingBox,
            format!("127.0.0.1:{ok_port}"),
            "sec".to_string(),
        ));
        rt.reconcile_core_runtime_selections(
            CoreKind::SingBox,
            &bundle,
            &sb_art.config_content,
            &tc_sb,
            Duration::from_secs(2),
        )
        .await
        .expect("SingBox reconciliation should succeed against healthy controller");
        assert_eq!(
            rt.running_singbox_config.lock().as_deref(),
            Some(sb_art.config_content.as_str())
        );
        ok_log.lock().clear();

        // 2. Mihomo: reconciles GLOBAL + unselected select group (`proxies[0]`) + selected group + mode,
        //    and re-applies cleanly on crash-recovery respawn (`reconcile_after_crash_respawn`)!
        bundle.runtime.active_core = CoreKind::Mihomo;
        bundle.runtime.control_api_port = ok_port;
        let mh_art = compile_bundle(&bundle, CoreKind::Mihomo, &CompileOptions::default()).unwrap();
        let tc_mh = Arc::new(TelemetryClient::new(
            CoreKind::Mihomo,
            format!("127.0.0.1:{ok_port}"),
            "sec".to_string(),
        ));
        rt.reconcile_core_runtime_selections(
            CoreKind::Mihomo,
            &bundle,
            &mh_art.config_content,
            &tc_mh,
            Duration::from_secs(2),
        )
        .await
        .expect("Mihomo reconciliation should succeed");
        assert!(rt.running_singbox_config.lock().is_none());

        let mh_calls = ok_log.lock().clone();
        assert!(mh_calls.iter().any(|(m, p, b)| {
            m == "PUT" && p == "/proxies/GLOBAL" && b.contains(&node_tag(node_b.id))
        }));
        assert!(mh_calls.iter().any(|(m, p, b)| {
            m == "PUT"
                && p == &format!("/proxies/{}", group_tag(grp_unsel.id))
                && b.contains(&node_tag(node_a.id))
        }));
        assert!(mh_calls.iter().any(|(m, p, b)| {
            m == "PUT"
                && p == &format!("/proxies/{}", group_tag(grp_sel.id))
                && b.contains(&node_tag(node_b.id))
        }));
        assert!(mh_calls.iter().any(|(m, p, b)| {
            m == "PATCH" && p == "/configs" && b.contains("\"mode\":\"rule\"")
        }));

        // Verify crash-respawn reconciliation re-applies selections from cached state!
        ok_log.lock().clear();
        *rt.last_bundle.lock() = Some((bundle.clone(), None));
        *rt.telemetry_client.lock() = Some(tc_mh);
        rt.status.lock().control_api_port = ok_port;
        rt.reconcile_after_crash_respawn(99999, CoreKind::Mihomo)
            .await;
        assert!(
            ok_log.lock().iter().any(|(m, p, b)| m == "PUT"
                && p == "/proxies/GLOBAL"
                && b.contains(&node_tag(node_b.id))),
            "Crash-respawn must re-apply Mihomo runtime selections!"
        );

        ok_srv.abort();
    }

    #[tokio::test]
    async fn test_handled_by_client_guards_in_privileged_mode() {
        let dir = tempdir().unwrap();
        let rt = ServiceRuntime::new(dir.path().to_path_buf());

        let node_a = parse_share_link("socks5://u:p@1.1.1.1:1080#NodeA").unwrap();
        let node_b = parse_share_link("socks5://u:p@8.8.8.8:1080#NodeB").unwrap();
        let mut bundle = UnifiedIrBundle::default();
        bundle.runtime.active_core = CoreKind::Xray;
        bundle.runtime.default_outbound = OutboundTarget::Node(node_a.id);
        bundle.nodes = vec![node_a.clone(), node_b.clone()];

        // 1. RefreshRuleProviders must return HANDLED_BY_CLIENT when privileged
        let provider = coreflow_ir::RuleProvider::new(
            "cn-rules",
            "https://example.com/cn.yaml",
            "domain",
            "yaml",
        );
        match rt
            .handle_request_with_privilege(
                IpcRequest::RefreshRuleProviders {
                    providers: vec![provider],
                    mirror_prefix: None,
                },
                true,
            )
            .await
        {
            IpcResult::Err { code, .. } => assert_eq!(code, HANDLED_BY_CLIENT_CODE),
            other => panic!("expected HANDLED_BY_CLIENT for RefreshRuleProviders, got {other:?}"),
        }

        // 2. ProbeUrlTest when proxy is Stopped must return HANDLED_BY_CLIENT when privileged
        match rt
            .handle_request_with_privilege(
                IpcRequest::ProbeUrlTest {
                    bundle: Some(bundle.clone()),
                    node_ids: vec![node_a.id],
                    chain_ids: Vec::new(),
                    test_url: "http://www.gstatic.com/generate_204".to_string(),
                },
                true,
            )
            .await
        {
            IpcResult::Err { code, .. } => assert_eq!(code, HANDLED_BY_CLIENT_CODE),
            other => panic!("expected HANDLED_BY_CLIENT for stopped ProbeUrlTest, got {other:?}"),
        }

        // 3. ProbeUrlTest when Running on Xray for unmapped non-default node (which would fall back
        //    to direct root/LocalSystem `probe_tcping_batch`) must return HANDLED_BY_CLIENT!
        *rt.last_bundle.lock() = Some((bundle.clone(), None));
        {
            let mut st = rt.status.lock();
            st.state = ProxyRunState::Running;
            st.active_core = Some(CoreKind::Xray);
            st.mixed_port = 17890;
        }
        match rt
            .handle_request_with_privilege(
                IpcRequest::ProbeUrlTest {
                    bundle: None,
                    node_ids: vec![node_b.id],
                    chain_ids: Vec::new(),
                    test_url: "http://www.gstatic.com/generate_204".to_string(),
                },
                true,
            )
            .await
        {
            IpcResult::Err { code, .. } => assert_eq!(code, HANDLED_BY_CLIENT_CODE),
            other => panic!(
                "expected HANDLED_BY_CLIENT when Xray ProbeUrlTest would fall back to direct TCPing, got {other:?}"
            ),
        }
    }

    #[tokio::test]
    async fn test_select_proxy_group_special_tags_dynamic_inbound_reuse_and_status_stop_reset() {
        let dir = tempdir().unwrap();
        let rt = ServiceRuntime::new(dir.path().to_path_buf());
        *rt.bundle_paths_cache.lock() = Some((Instant::now(), HashMap::new()));
        #[cfg(target_os = "windows")]
        let _ = rt.guard.capture_snapshot_with_scope(None, false, true);

        let node_a = parse_share_link("socks5://u:p@1.1.1.1:1080#NodeA").unwrap();
        let node_b = parse_share_link("socks5://u:p@8.8.8.8:1080#NodeB").unwrap();
        let mut group =
            ProxyGroup::new("Group1", ProxyGroupKind::Select, vec![node_a.id, node_b.id]);
        group.include_direct = true;
        group.include_reject = true;
        let group_id = group.id;

        let mut bundle = UnifiedIrBundle::default();
        bundle.runtime.active_core = CoreKind::SingBox;
        bundle.runtime.engine_mode = EngineMode::WinDivert;
        bundle.runtime.tun_enabled = true;
        bundle.runtime.routing_mode = RoutingMode::Rule;
        bundle.runtime.default_outbound = OutboundTarget::Group(group_id);
        bundle.nodes = vec![node_a.clone(), node_b.clone()];
        bundle.proxy_groups.push(group);

        // 1. Verify SingBox special tag mapping in `select_proxy_group`
        assert_eq!(
            resolve_select_group_target_tag(CoreKind::SingBox, &OutboundTarget::Block, &bundle),
            "cf-block-group"
        );
        assert_eq!(
            resolve_select_group_target_tag(
                CoreKind::SingBox,
                &OutboundTarget::DefaultOutbound,
                &bundle
            ),
            "cf-default"
        );
        assert_eq!(
            resolve_select_group_target_tag(CoreKind::Mihomo, &OutboundTarget::Block, &bundle),
            "REJECT"
        );

        // 2. Verify dynamic inbound `(port, socks_user, socks_pass)` reuse & status revision updates
        let (ctrl_port, _, ctrl_srv) = spawn_mock_clash_controller(0).await;
        bundle.runtime.control_api_port = ctrl_port;
        let initial_dns_port = resolve_local_dns_listen_port(
            EngineMode::WinDivert,
            CoreKind::SingBox,
            true,
            bundle.runtime.mixed_port,
            ctrl_port,
            None,
        )
        .unwrap();
        assert!(initial_dns_port.is_some());

        let init_opts = CompileOptions {
            control_api_secret: "sec".to_string(),
            use_dynamic_inbound_mapping: true,
            dynamic_port_base: 24100,
            local_dns_listen_port: initial_dns_port,
            ..Default::default()
        };
        let init_art = compile_bundle(&bundle, CoreKind::SingBox, &init_opts).unwrap();
        assert_eq!(init_art.dynamic_inbounds.len(), 1);
        let orig_dyn = init_art.dynamic_inbounds[0].clone();

        *rt.active_secret.lock() = "sec".to_string();
        *rt.active_dynamic_inbounds.lock() = init_art.dynamic_inbounds;
        *rt.active_dns_listen_port.lock() = initial_dns_port;
        *rt.last_bundle.lock() = Some((bundle.clone(), None));
        *rt.telemetry_client.lock() = Some(Arc::new(TelemetryClient::new(
            CoreKind::SingBox,
            format!("127.0.0.1:{ctrl_port}"),
            "sec".to_string(),
        )));
        {
            let mut st = rt.status.lock();
            st.state = ProxyRunState::Running;
            st.active_core = Some(CoreKind::SingBox);
            st.engine_mode = Some(EngineMode::WinDivert);
            st.routing_mode = Some(RoutingMode::Rule);
            st.default_outbound = Some(OutboundTarget::Group(group_id));
            st.mixed_port = bundle.runtime.mixed_port;
            st.control_api_port = ctrl_port;
        }

        let st_after = rt
            .select_proxy_group(group_id, OutboundTarget::Node(node_b.id), None)
            .await
            .unwrap();
        assert_eq!(st_after.config_revision, 1);
        assert_eq!(st_after.routing_mode, Some(RoutingMode::Rule));
        assert_eq!(
            st_after.default_outbound,
            Some(OutboundTarget::Group(group_id))
        );

        let reused = rt.active_dynamic_inbounds.lock().clone();
        assert_eq!(reused.len(), 1);
        assert_eq!(reused[0].listen_port, orig_dyn.listen_port);
        assert_eq!(reused[0].socks_user, orig_dyn.socks_user);
        assert_eq!(reused[0].socks_pass, orig_dyn.socks_pass);
        assert_eq!(*rt.active_dns_listen_port.lock(), initial_dns_port);

        // 3. Diverged `req.bundle` (`default_outbound` changed + zero-interception invalid TUN flags)
        //    must delegate to `reload_proxy_unlocked` rather than taking the group-only shortcut!
        let mut invalid_diverged = bundle.clone();
        invalid_diverged.runtime.default_outbound = OutboundTarget::Direct;
        invalid_diverged.runtime.tun_enabled = false;
        invalid_diverged.runtime.system_proxy_enabled = false;
        let div_err = rt
            .select_proxy_group(
                group_id,
                OutboundTarget::Node(node_a.id),
                Some(invalid_diverged),
            )
            .await;
        assert!(div_err.is_err());
        assert_eq!(
            rt.last_bundle
                .lock()
                .as_ref()
                .map(|(b, _)| b.runtime.default_outbound.clone()),
            Some(OutboundTarget::Group(group_id)),
            "Failed diverged reload must not overwrite last_bundle!"
        );

        // 4. Valid diverged `req.bundle` (`default_outbound` changed from Group -> Node A in SystemProxy mode)
        //    delegates to `reload_proxy_unlocked` Fast Path 0 and applies BOTH `cf-default` and group selection!
        fs::create_dir_all(rt.cores.cores_dir()).unwrap();
        let staged_singbox = rt.cores.cores_dir().join(if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        });
        fs::copy(std::env::current_exe().unwrap(), &staged_singbox).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&staged_singbox, fs::Permissions::from_mode(0o755)).unwrap();
        }
        rt.cores.allow_test_cores_dir();

        let mut sp_bundle = bundle.clone();
        sp_bundle.runtime.engine_mode = EngineMode::SystemProxy;
        sp_bundle.runtime.tun_enabled = false;
        sp_bundle.runtime.system_proxy_enabled = false;
        let ((sp_iface, _), _, sp_disable_ipv6) = detect_primary_route_and_ipv6_state();
        let sp_opts = CompileOptions {
            control_api_secret: "sec".to_string(),
            outbound_interface: sp_iface,
            local_ruleset_paths: rt.discover_local_rulesets(),
            privileged_path_roots: rt.privileged_policy_roots(),
            disable_ipv6: sp_disable_ipv6,
            ..Default::default()
        };
        let sp_art = compile_bundle(&sp_bundle, CoreKind::SingBox, &sp_opts).unwrap();
        *rt.running_singbox_config.lock() = Some(sp_art.config_content);
        *rt.last_bundle.lock() = Some((sp_bundle.clone(), None));
        {
            let mut st = rt.status.lock();
            st.engine_mode = Some(EngineMode::SystemProxy);
        }

        let mut valid_diverged = sp_bundle.clone();
        valid_diverged.runtime.default_outbound = OutboundTarget::Node(node_a.id);
        let st_reloaded = rt
            .select_proxy_group(
                group_id,
                OutboundTarget::Node(node_a.id),
                Some(valid_diverged),
            )
            .await
            .expect("diverged bundle should hot-reload cleanly via Fast Path 0");
        assert_eq!(st_reloaded.config_revision, 2);
        assert_eq!(
            st_reloaded.default_outbound,
            Some(OutboundTarget::Node(node_a.id))
        );

        // 5. Full-bundle divergence check (#24 item 3a): changes to `subscriptions` (`enabled`),
        //    other `proxy_groups`, `nodes`, or `runtime.dns` must also trigger `reload_proxy_unlocked`
        //    rather than taking the single-group shortcut and silently overwriting `last_bundle`!
        let base_saved = rt.last_bundle.lock().as_ref().unwrap().0.clone();
        let mut same_except_sel = base_saved.clone();
        same_except_sel.proxy_groups[0].selected = Some(OutboundTarget::Node(node_b.id));
        assert!(
            !bundle_diverged_beyond_group_selection(
                &base_saved,
                &same_except_sel,
                group_id,
                &OutboundTarget::Node(node_b.id),
            ),
            "Changing only group_id.selected must stay on the fast group-select path"
        );

        let mut sub_disabled = same_except_sel.clone();
        let mut sub_prof =
            coreflow_ir::SubscriptionProfile::new("Sub1", "https://example.com/sub.yaml");
        sub_prof.enabled = false;
        sub_disabled.subscriptions.push(sub_prof);
        assert!(bundle_diverged_beyond_group_selection(
            &base_saved,
            &sub_disabled,
            group_id,
            &OutboundTarget::Node(node_b.id),
        ));

        let mut dns_changed = same_except_sel.clone();
        dns_changed.runtime.dns.remote_dns = "https://9.9.9.9/dns-query".to_string();
        assert!(bundle_diverged_beyond_group_selection(
            &base_saved,
            &dns_changed,
            group_id,
            &OutboundTarget::Node(node_b.id),
        ));

        // Verify live `select_proxy_group` with another `ProxyGroup` modified in `req.bundle`
        // delegates to `reload_proxy_unlocked` and hot-switches BOTH groups!
        let mut group2 =
            ProxyGroup::new("Group2", ProxyGroupKind::Select, vec![node_a.id, node_b.id]);
        group2.selected = Some(OutboundTarget::Node(node_a.id));
        let group2_id = group2.id;
        let mut two_group_base = base_saved.clone();
        two_group_base.proxy_groups.push(group2);
        let two_group_art = compile_bundle(&two_group_base, CoreKind::SingBox, &sp_opts).unwrap();
        *rt.running_singbox_config.lock() = Some(two_group_art.config_content);
        *rt.last_bundle.lock() = Some((two_group_base.clone(), None));

        let mut other_grp_diverged = two_group_base.clone();
        other_grp_diverged
            .proxy_groups
            .iter_mut()
            .find(|g| g.id == group2_id)
            .unwrap()
            .selected = Some(OutboundTarget::Node(node_b.id));
        let st_both = rt
            .select_proxy_group(
                group_id,
                OutboundTarget::Node(node_b.id),
                Some(other_grp_diverged),
            )
            .await
            .expect("other-group divergence should hot-reload both groups via Fast Path 0");
        assert_eq!(st_both.config_revision, 3);
        let running_after_both = rt.running_singbox_config.lock().clone().unwrap();
        let sels_after = singbox_runtime_selections(&running_after_both);
        assert!(
            sels_after
                .selections
                .contains(&(group_tag(group2_id), node_tag(node_b.id))),
            "Other group's modified selection in req.bundle must be applied to running core!"
        );

        // 6. Stopping proxy clears `routing_mode` & `default_outbound` to `None` while keeping monotonic `config_revision`
        let stopped = rt.stop_proxy_internal().await.unwrap();
        assert_eq!(stopped.state, ProxyRunState::Stopped);
        assert_eq!(stopped.routing_mode, None);
        assert_eq!(stopped.default_outbound, None);
        assert_eq!(stopped.config_revision, 3);

        ctrl_srv.abort();
    }

    #[test]
    fn test_collect_active_vps_hosts_dialer_effective_hops_and_divert_guards() {
        let mut bundle = UnifiedIrBundle::default();
        let entry_relay = parse_share_link("socks5://u:p@1.1.1.1:1080#EntryRelay").unwrap();
        let mut detoured_exit = parse_share_link("socks5://u:p@8.8.8.8:1080#DetouredExit").unwrap();
        detoured_exit.dial_opts.dialer = Some(OutboundTarget::Node(entry_relay.id));

        let group_entry_node = parse_share_link("socks5://u:p@9.9.9.9:1080#GroupEntry").unwrap();
        let chain_exit_node =
            parse_share_link("socks5://u:p@208.67.222.222:1080#ChainExit").unwrap();
        let mut entry_grp = ProxyGroup::new(
            "EntryGroup",
            ProxyGroupKind::Select,
            vec![group_entry_node.id],
        );
        entry_grp.selected = Some(OutboundTarget::Node(group_entry_node.id));
        let group_chain = ProxyChain::new_with_targets(
            "GroupRelayChain",
            vec![
                OutboundTarget::Group(entry_grp.id),
                OutboundTarget::Node(chain_exit_node.id),
            ],
        );
        let group_chain_id = group_chain.id;

        bundle.nodes = vec![
            entry_relay.clone(),
            detoured_exit.clone(),
            group_entry_node.clone(),
            chain_exit_node,
        ];
        bundle.proxy_groups.push(entry_grp);
        bundle.chains.push(group_chain);
        bundle.runtime.routing_mode = RoutingMode::Rule;
        bundle.runtime.default_outbound = OutboundTarget::Node(detoured_exit.id);
        bundle.traffic_rules.push(coreflow_ir::TrafficRule::new(
            coreflow_ir::TrafficRuleKind::DomainSuffix,
            "openai.com",
            OutboundTarget::Chain(group_chain_id),
        ));

        let (vps_ips, primary_ips) = collect_active_vps_hosts(&bundle);
        // `detoured_exit` (8.8.8.8) dials via `entry_relay` (1.1.1.1), and `group_chain` dials via
        // `EntryGroup` -> `group_entry_node` (9.9.9.9); neither exit hop may leak into bypass routes!
        assert_eq!(primary_ips, vec!["1.1.1.1".to_string()]);
        assert_eq!(vps_ips, vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()]);

        // Zero-interception guard (#11)
        bundle.runtime.engine_mode = EngineMode::UtunSplit;
        bundle.runtime.tun_enabled = false;
        bundle.runtime.system_proxy_enabled = false;
        assert!(validate_interception_configuration(&bundle).is_err());
        bundle.runtime.system_proxy_enabled = true;
        assert!(validate_interception_configuration(&bundle).is_ok());

        // Companion system proxy suppression when userspace divert has AppRules or app_whitelist_only (#11)
        bundle.runtime.engine_mode = EngineMode::WinDivert;
        bundle.runtime.tun_enabled = true;
        bundle.runtime.system_proxy_enabled = true;
        assert!(should_enable_companion_system_proxy(
            EngineMode::WinDivert,
            CoreKind::SingBox,
            &bundle
        ));
        bundle.runtime.app_whitelist_only = true;
        assert!(!should_enable_companion_system_proxy(
            EngineMode::WinDivert,
            CoreKind::SingBox,
            &bundle
        ));
        // Native TUN (`UtunSplit` + `SingBox`) evaluates `app_rules` inside the core, so companion sys_proxy is allowed.
        assert!(should_enable_companion_system_proxy(
            EngineMode::UtunSplit,
            CoreKind::SingBox,
            &bundle
        ));

        // WinDivert loopback DNS hijack address (#7)
        assert_eq!(
            compute_dns_hijack_addr(CoreKind::SingBox, Some(23955)),
            "127.0.0.1:23955"
        );
        assert_eq!(
            compute_dns_hijack_addr(CoreKind::SingBox, None),
            "198.18.0.1:53"
        );
        assert_eq!(
            compute_dns_hijack_addr(CoreKind::Xray, None),
            "127.0.0.1:23953"
        );
    }

    #[tokio::test]
    async fn test_preview_disable_ipv6_wiring_sc_event_filtering_and_conflicting_proxy_detection() {
        let dir = tempdir().unwrap();
        let rt = ServiceRuntime::new(dir.path().to_path_buf());
        *rt.bundle_paths_cache.lock() = Some((Instant::now(), HashMap::new()));

        let node = parse_share_link("socks5://u:p@1.1.1.1:1080#PreviewNode").unwrap();
        let mut bundle = UnifiedIrBundle::default();
        bundle.runtime.engine_mode = EngineMode::UtunSplit;
        bundle.runtime.tun_enabled = true;
        bundle.runtime.default_outbound = OutboundTarget::Node(node.id);
        bundle.nodes.push(node);

        let ((iface, _), _, expected_disable_ipv6) = detect_primary_route_and_ipv6_state();
        assert_eq!(
            expected_disable_ipv6,
            !coreflow_divert::host_has_usable_ipv6(iface.as_deref())
        );

        // 1. Verify PreviewCompiledConfig wires `disable_ipv6` across SingBox, Mihomo, and Xray
        let sb_preview = match rt
            .handle_request_with_privilege(
                IpcRequest::PreviewCompiledConfig {
                    bundle: bundle.clone(),
                    target_core: CoreKind::SingBox,
                },
                false,
            )
            .await
        {
            IpcResult::Ok {
                data: IpcResponseData::CompiledConfigPreview(p),
            } => p.content,
            other => panic!("expected SingBox preview, got {other:?}"),
        };
        let sb_json: serde_json::Value = serde_json::from_str(&sb_preview).unwrap();
        let tun_inbound = sb_json["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .expect("SingBox UtunSplit preview must contain tun inbound");
        if expected_disable_ipv6 {
            assert_eq!(sb_json["dns"]["strategy"], "ipv4_only");
            let tun_addrs = tun_inbound["address"].as_array().unwrap();
            assert_eq!(tun_addrs, &[serde_json::json!("172.19.0.1/30")]);
        } else {
            assert_ne!(sb_json["dns"]["strategy"], "ipv4_only");
        }

        let mh_preview = match rt
            .handle_request_with_privilege(
                IpcRequest::PreviewCompiledConfig {
                    bundle: bundle.clone(),
                    target_core: CoreKind::Mihomo,
                },
                false,
            )
            .await
        {
            IpcResult::Ok {
                data: IpcResponseData::CompiledConfigPreview(p),
            } => p.content,
            other => panic!("expected Mihomo preview, got {other:?}"),
        };
        let expected_mh_ipv6 = format!("ipv6: {}", !expected_disable_ipv6);
        assert!(
            mh_preview.contains(&expected_mh_ipv6),
            "Mihomo preview must reflect host IPv6 state ({expected_mh_ipv6})"
        );

        // 2. Verify SCDynamicStore DNS/Proxies-only suppression & IPv6-change reload decision
        assert!(is_dns_or_proxies_only_sc_event(&[
            "State:/Network/Global/DNS".to_string(),
            "State:/Network/Global/Proxies".to_string(),
        ]));
        assert!(!is_dns_or_proxies_only_sc_event(&[
            "State:/Network/Global/DNS".to_string(),
            "State:/Network/Global/IPv4".to_string(),
        ]));
        assert!(!is_dns_or_proxies_only_sc_event(&[]));

        assert!(
            should_reload_proxy_on_route_change(Some(CoreKind::SingBox), false, true),
            "SingBox must reload when physical IPv6 availability changes"
        );
        assert!(
            !should_reload_proxy_on_route_change(Some(CoreKind::SingBox), true, false),
            "SingBox uses auto_detect_interface when IPv6 availability is unchanged"
        );
        assert!(should_reload_proxy_on_route_change(
            Some(CoreKind::Mihomo),
            true,
            false
        ));

        // 3. Verify conflicting third-party proxy daemon detection (and exclusion of CoreFlow's own PIDs/binaries)
        let procs = vec![
            coreflow_ir::RunningProcessInfo {
                pid: 42,
                name: "coreflow-service".to_string(),
                executable_path: "/Library/Application Support/CoreFlow/bin/coreflow-service"
                    .to_string(),
                bundle_id: None,
            },
            coreflow_ir::RunningProcessInfo {
                pid: 99,
                name: "sing-box".to_string(),
                executable_path: rt
                    .cores
                    .cores_dir()
                    .join("sing-box")
                    .to_string_lossy()
                    .into_owned(),
                bundle_id: None,
            },
            coreflow_ir::RunningProcessInfo {
                pid: 501,
                name: "FlClashCore".to_string(),
                executable_path: "/Applications/FlClash.app/Contents/MacOS/FlClashCore".to_string(),
                bundle_id: Some("com.follow.clash".to_string()),
            },
            coreflow_ir::RunningProcessInfo {
                pid: 502,
                name: "verge-mihomo.exe".to_string(),
                executable_path: r"C:\Program Files\Clash Verge\verge-mihomo.exe".to_string(),
                bundle_id: None,
            },
            coreflow_ir::RunningProcessInfo {
                pid: 503,
                name: "ClashX Pro".to_string(),
                executable_path: "/Applications/ClashX Pro.app/Contents/MacOS/ClashX Pro"
                    .to_string(),
                bundle_id: Some("com.west2online.ClashXPro".to_string()),
            },
            coreflow_ir::RunningProcessInfo {
                pid: 504,
                name: "com.nssurge.surge-mac.helper".to_string(),
                executable_path: "/Library/PrivilegedHelperTools/com.nssurge.surge-mac.helper"
                    .to_string(),
                bundle_id: None,
            },
            coreflow_ir::RunningProcessInfo {
                pid: 505,
                name: "insurgency_server".to_string(),
                executable_path: "/usr/local/bin/insurgency_server".to_string(),
                bundle_id: None,
            },
        ];
        let detected =
            detect_conflicting_proxy_processes(&procs, 42, Some(99), rt.cores.cores_dir());
        assert_eq!(
            detected,
            vec![
                "FlClashCore".to_string(),
                "verge-mihomo".to_string(),
                "ClashX".to_string(),
                "Surge".to_string(),
            ]
        );
    }
}
