use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use coreflow_adapter::audit::{
    AuditRequestStatus, LiveConnectionObservation, RequestAuditor, sample_process_rss_bytes,
};
use coreflow_adapter::compiler::{
    DynamicInboundEntry, apply_singbox_runtime_selections_to_json, build_tag_label_map,
    chain_hop_tag, group_tag, node_tag, resolve_outbound_tag, singbox_hot_switch_plan_for_bundle,
    singbox_runtime_selections,
};
use coreflow_adapter::ip_intel::{RawUnlockStatus, probe_ip_intel, probe_ip_intel_direct};
use coreflow_adapter::mitm_ca::{
    HttpCaptureRing, MitmCaptureProxy, ensure_or_generate_mitm_ca,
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
use coreflow_divert::macos::{
    MacNeAppProxyBackend, NetworkEnvironment, build_bundle_path_map, detect_network_environment,
    list_running_processes, scan_installed_apps,
};
#[cfg(target_os = "macos")]
use coreflow_divert::macos::{MacSystemProxyBackend, MacUtunSplitBackend, detect_primary_ipv6_gateway};
#[cfg(target_os = "linux")]
use coreflow_divert::linux::{
    LinuxSystemProxyBackend, LinuxTunSplitBackend, detect_linux_primary_ipv6_gateway,
};
#[cfg(target_os = "windows")]
use coreflow_divert::windows::{
    WinSystemProxyBackend, WinTunSplitBackend, detect_windows_primary_ipv6_gateway,
};
use coreflow_divert::{
    InterceptionPlan, NetworkChangeEvent, TargetPortEntry, TrafficInterceptor,
    is_routable_public_vps_ip,
};
use coreflow_ir::{
    AuditSnapshot, CapturedHttpEntry, ChainId, CompiledConfigPreview, ConnectionSnapshot,
    CoreBinary, CoreKind, DiagnosticSeverity, DnsAuditEntry, EngineMode, FetchedSubscription,
    GroupId, IPC_PROTOCOL_VERSION, IpIntelReport, IpcEvent, IpcFrame, IpcRequest, IpcResponseData,
    IpcResult, LogEntry, MAX_IPC_FRAME_BYTES, MitmCaInfo, NodeId, OutboundTarget, ProbeResult,
    ProxyChain, ProxyGroup, ProxyGroupKind, ProxyRunState, RequestAuditEntry, RoutingMode,
    ServiceCapabilities, ServiceStatus, ServiceUnlockItem, ServiceUnlockStatus, StandaloneNode,
    SubscriptionImportMode, UnifiedIrBundle, WebDavSyncDirection, WebDavSyncResult,
    apply_substore_pipeline, normalize_ruleset_format, parse_subscription_full,
    parse_subscription_payload, sanitize_ruleset_stem,
};
use futures::{SinkExt, StreamExt};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, broadcast, mpsc};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

use crate::core_manager::{CoreBinaryManager, check_app_update};
#[cfg(unix)]
use crate::core_manager::is_trusted_binary_path;
#[cfg(unix)]
use crate::launchd::AuthorizedClientsManifest;
#[cfg(target_os = "macos")]
use crate::launchd::{AUTHORIZED_CLIENTS_PATH, extract_cdhash_from_sec_code};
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
/// Maximum allowed IPC frame payload before `AuthHello` completes (4 KiB), preventing unauthenticated
/// memory exhaustion prior to token validation.
const MAX_PREAUTH_FRAME_BYTES: usize = 4 * 1024;
/// Global server-wide byte budget across all concurrent in-flight IPC requests (64 MiB).
const GLOBAL_INFLIGHT_IPC_BYTES: usize = 64 * 1024 * 1024;

fn detect_any_primary_ipv6_gateway() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        detect_primary_ipv6_gateway()
    }
    #[cfg(target_os = "linux")]
    {
        detect_linux_primary_ipv6_gateway()
    }
    #[cfg(target_os = "windows")]
    {
        detect_windows_primary_ipv6_gateway()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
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
    last_bundle: Mutex<Option<(UnifiedIrBundle, Option<String>)>>,
    running_singbox_config: Mutex<Option<String>>,
    live_log_watchers: AtomicUsize,
    live_conn_watchers: AtomicUsize,
    live_traffic_watchers: AtomicUsize,
    bundle_paths_cache: Mutex<BundlePathsCache>,
    env_cache: Arc<Mutex<Option<(Instant, NetworkEnvironment)>>>,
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
            last_bundle: Mutex::new(None),
            running_singbox_config: Mutex::new(None),
            live_log_watchers: AtomicUsize::new(0),
            live_conn_watchers: AtomicUsize::new(0),
            live_traffic_watchers: AtomicUsize::new(0),
            bundle_paths_cache: Mutex::new(None),
            env_cache: Arc::new(Mutex::new(None)),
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
        let weak_rt: Weak<Self> = Arc::downgrade(self);
        let handle = tokio::spawn(async move {
            let mut log_batch: Vec<LogEntry> = Vec::new();
            let flush = tokio::time::sleep(Duration::from_secs(3600));
            tokio::pin!(flush);
            let mut flush_armed = false;
            loop {
                tokio::select! {
                    recv_res = rx.recv() => {
                        let ev = match recv_res {
                            Ok(ev) => ev,
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                tracing::debug!("sidecar event bridge lagged by {skipped} events");
                                continue;
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        };
                        let Some(rt) = weak_rt.upgrade() else {
                            break;
                        };
                        match ev {
                            SidecarEvent::Log(entry) => {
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
                            SidecarEvent::Started { pid, core_kind } => {
                                // Guard against delayed broadcast events overwriting an intentional Stop!
                                if rt.sidecar.current_pid() != Some(pid) {
                                    continue;
                                }
                                let snap_opt = {
                                    let mut st = rt.status.lock();
                                    if matches!(st.state, ProxyRunState::Stopped | ProxyRunState::Stopping) {
                                        None
                                    } else {
                                        st.state = ProxyRunState::Running;
                                        st.core_pid = Some(pid);
                                        st.active_core = Some(core_kind);
                                        st.restart_count = rt.sidecar.restart_count();
                                        Some(st.clone())
                                    }
                                };
                                if let Some(snap) = snap_opt {
                                    let _ = rt.events_tx.send(IpcEvent::StateChanged(snap));
                                }
                            }
                            SidecarEvent::Restarting { attempt, backoff_secs, reason } => {
                                let _ = rt.events_tx.send(IpcEvent::Alert {
                                    severity: DiagnosticSeverity::Warning,
                                    title: format!("代理内核异常重启中（第 {attempt} 次）"),
                                    message: format!("{reason}，将在 {backoff_secs} 秒后自动恢复。"),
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
                                    title: "内核连续崩溃，已自动触发断网保护".to_string(),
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
            let mut last_route = tokio::task::spawn_blocking(PrimaryRouteKey::detect)
                .await
                .unwrap_or_default();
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
                                    Some(format!("SCDynamicStore ({})", changed_keys.join(", ")))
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
                                "休眠期间内核异常退出，唤醒后自动重启失败".to_string(),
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
                            title: "唤醒恢复失败，已自动触发断网保护".to_string(),
                            message: reason_msg,
                            recent_logs: logs,
                        });
                    }
                    last_route = current;
                    continue;
                }

                if (current != last_route || woke_up) && current.interface.is_some() {
                    let iface_changed = current.interface != last_route.interface;
                    tracing::info!(
                        "Reconciling host primary route ({reason}): {:?} -> {:?}",
                        last_route,
                        current
                    );
                    last_route = current.clone();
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
                                let _ = rt.sys_proxy_backend.on_network_change(ev).await;
                                rt.sync_utun_snapshot_routes().await;
                            }
                            EngineMode::SystemProxy => {
                                let _ = rt.sys_proxy_backend.on_network_change(ev).await;
                            }
                            EngineMode::NeAppProxy => {
                                let _ = rt.ne_backend.on_network_change(ev).await;
                            }
                            EngineMode::WinDivert => {
                                let _ = rt.utun_backend.on_network_change(ev.clone()).await;
                                let _ = rt.sys_proxy_backend.on_network_change(ev).await;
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
                        if iface_changed && active_core != Some(CoreKind::SingBox) {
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

    async fn sync_utun_snapshot_routes(&self) {
        let installed = self.utun_backend.installed_routes_snapshot();
        if installed.is_empty() {
            return;
        }
        #[cfg(target_os = "macos")]
        let active_utun = self.utun_backend.active_utun_name();
        #[cfg(target_os = "linux")]
        let active_utun = Some("cftun0".to_string());
        #[cfg(target_os = "windows")]
        let active_utun = Some("CoreFlowTun".to_string());
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        let active_utun: Option<String> = None;

        if let Some(tun_name) = active_utun {
            let guard_routes = Arc::clone(&self.guard);
            let snaps: Vec<RouteSnapshot> = installed.into_iter().map(RouteSnapshot::from).collect();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = guard_routes.update_snapshot_routes(Some(tun_name), snaps);
            })
            .await;
        }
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
                    title: "系统代理已被其他程序修改".to_string(),
                    message: "CoreFlow 已自动恢复系统代理设置，避免流量绕过代理。".to_string(),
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

    pub fn current_status(&self) -> ServiceStatus {
        let mut st = self.status.lock().clone();
        st.core_pid = self.sidecar.current_pid();
        st.uptime_secs = self.sidecar.uptime_secs();
        st.restart_count = self.sidecar.restart_count();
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
            guard.as_ref().and_then(|(ts, env)| {
                (ts.elapsed() < Duration::from_secs(15)).then(|| env.clone())
            })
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

    async fn wait_for_inbound_ports(&self, mixed_port: u16, http_port: u16) -> anyhow::Result<()> {
        self.sidecar
            .wait_until_ready(mixed_port, Duration::from_secs(8))
            .await?;
        if http_port != mixed_port {
            self.sidecar
                .wait_until_ready(http_port, Duration::from_secs(5))
                .await?;
        }
        Ok(())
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
                st.core_pid = None;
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
        let is_privileged = is_privileged_process();
        let effective_override = if is_privileged {
            if core_binary_override.is_some() {
                tracing::warn!("系统提权模式下已忽略客户端传入的 core_binary_path");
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
        .map_err(|e| anyhow::anyhow!("解析内核路径任务失败: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("未找到 {} 内核二进制文件", core_kind.display_name()))?;

        let cores_for_hash = Arc::clone(&self.cores);
        let bin_for_hash = binary_path.clone();
        let bin_sha256 = tokio::task::spawn_blocking(move || {
            cores_for_hash.cached_sha256(&bin_for_hash)
        })
        .await
        .map_err(|e| anyhow::anyhow!("校验内核摘要任务失败: {e}"))??;

        let ((primary_iface, primary_gw), primary_gw_v6) = tokio::task::spawn_blocking(|| {
            (
                NetworkGuard::detect_primary_route(),
                detect_any_primary_ipv6_gateway(),
            )
        })
        .await
        .unwrap_or(((None, None), None));
        let resolved_bundle_paths = self.cached_bundle_paths().await;
        let local_ruleset_paths = self.discover_local_rulesets();
        let use_dynamic = core_kind == CoreKind::Xray
            || uses_userspace_divert_tun(engine_mode, core_kind, tun_enabled)
            || engine_mode == EngineMode::NeAppProxy;
        let secret = self.active_secret.lock().clone();

        let compile_opts = CompileOptions {
            control_api_secret: secret,
            outbound_interface: primary_iface.clone(),
            use_dynamic_inbound_mapping: use_dynamic,
            dynamic_port_base: 24000,
            resolved_bundle_paths,
            local_ruleset_paths,
            allow_remote_sub_js: false,
        };
        let bundle_for_compile = bundle.clone();
        let opts_for_compile = compile_opts.clone();
        let artifact = tokio::task::spawn_blocking(move || {
            compile_bundle(&bundle_for_compile, core_kind, &opts_for_compile)
        })
        .await
        .map_err(|e| anyhow::anyhow!("编译配置任务失败: {e}"))??;

        let tag_labels = build_tag_label_map(&bundle);
        if let Some(tc) = self.telemetry_client.lock().as_ref() {
            tc.set_tag_labels(tag_labels.clone());
        }

        let http_port = if core_kind == CoreKind::Xray {
            bundle.runtime.mixed_port.saturating_add(1)
        } else {
            bundle.runtime.mixed_port
        };

        let target_ports: Vec<TargetPortEntry> = artifact
            .dynamic_inbounds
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

        let mut bypass_pids = vec![std::process::id()];
        if let Some(cur_pid) = self.sidecar.current_pid() {
            bypass_pids.push(cur_pid);
        }
        let (vps_server_ips, primary_vps_ips) = collect_active_vps_hosts(&bundle);

        let plan = InterceptionPlan {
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
            dns_hijack_addr: if core_kind == CoreKind::Xray {
                "127.0.0.1:23953".to_string()
            } else {
                "198.18.0.1:53".to_string()
            },
            bypass_domains: bundle.runtime.system_proxy_bypass.clone(),
            primary_interface: primary_iface.clone(),
            primary_gateway: primary_gw,
            primary_gateway_v6: primary_gw_v6,
            vps_server_ips,
            primary_vps_ips,
            bypass_pids,
        };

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
                *self.running_singbox_config.lock() = Some(updated_running);
            }
            let cfg_dest = self.work_dir.join(&artifact.config_filename);
            let _ = write_restricted_config(&cfg_dest, &artifact.config_content);
            *self.active_dynamic_inbounds.lock() = artifact.dynamic_inbounds;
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
            let snap = {
                let mut st = self.status.lock();
                st.active_interface = primary_iface;
                st.last_error = None;
                st.clone()
            };
            let _ = self.events_tx.send(IpcEvent::StateChanged(snap.clone()));
            return Ok(snap);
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
        *self.active_dynamic_inbounds.lock() = artifact.dynamic_inbounds;
        *self.last_bundle.lock() = Some((bundle.clone(), effective_override));

        // Fast path 1: Mihomo zero-restart in-process config reload via REST API
        let tc_opt = self.telemetry_client.lock().clone();
        if core_kind == CoreKind::Mihomo
            && let Some(tc) = tc_opt.clone()
            && tc.reload_config(&config_path).await.is_ok()
        {
            self.apply_reload_interception_plan(
                engine_mode,
                core_kind,
                &bundle,
                plan,
                &primary_iface,
                http_port,
            )
            .await;
            let snap = {
                let mut st = self.status.lock();
                st.active_interface = primary_iface;
                st.last_error = None;
                st.clone()
            };
            let _ = self.events_tx.send(IpcEvent::StateChanged(snap.clone()));
            return Ok(snap);
        }

        // Fast path 2: Seamlessly replace Sidecar child while preserving System Proxy & TUN
        let spec = SidecarSpec {
            core_kind,
            binary_path,
            config_path,
            work_dir: self.work_dir.clone(),
            pid_file: self.state_dir.join("core.pid"),
            expected_sha256: Some(bin_sha256),
            require_root_owned: is_privileged,
        };
        let pid = self.sidecar.start(spec).await?;
        self.wait_for_inbound_ports(bundle.runtime.mixed_port, http_port)
            .await?;

        if core_kind == CoreKind::SingBox {
            *self.running_singbox_config.lock() = Some(artifact.config_content.clone());
            let selections = singbox_runtime_selections(&artifact.config_content);
            if !selections.is_empty()
                && let Some(tc) = tc_opt
            {
                let _ = tc
                    .apply_runtime_selections(&selections, Duration::from_secs(3))
                    .await;
            }
        } else {
            *self.running_singbox_config.lock() = None;
        }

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

        let snap = {
            let mut st = self.status.lock();
            st.state = ProxyRunState::Running;
            st.core_pid = Some(pid);
            st.active_interface = primary_iface;
            st.last_error = None;
            st.clone()
        };
        let _ = self.events_tx.send(IpcEvent::StateChanged(snap.clone()));
        Ok(snap)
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
                if bundle.runtime.system_proxy_enabled {
                    let sys_plan = InterceptionPlan {
                        mode: EngineMode::SystemProxy,
                        mixed_port: bundle.runtime.mixed_port,
                        http_port: Some(sys_http_port),
                        bypass_domains: bundle.runtime.system_proxy_bypass.clone(),
                        primary_interface: primary_iface.clone(),
                        ..Default::default()
                    };
                    let _ = self.sys_proxy_backend.reload_rules(sys_plan).await;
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

        let mut bundle = match bundle_opt {
            Some(mut b) => {
                if let Some(g) = b.proxy_groups.iter_mut().find(|g| g.id == group_id) {
                    g.selected = Some(target.clone());
                }
                b
            }
            None => {
                let mut cached = self
                    .last_bundle
                    .lock()
                    .as_ref()
                    .map(|(b, _)| b.clone())
                    .ok_or_else(|| anyhow::anyhow!("守护服务尚未缓存运行配置，请附带完整配置重试"))?;
                if let Some(g) = cached.proxy_groups.iter_mut().find(|g| g.id == group_id) {
                    g.selected = Some(target.clone());
                }
                cached
            }
        };

        if !is_running {
            if let Some(saved) = self.last_bundle.lock().as_mut() {
                saved.0 = bundle;
            }
            return Ok(self.current_status());
        }

        let core_kind = bundle.runtime.active_core;
        let selector_tag = group_tag(group_id);
        let (direct_tag, block_tag) = if core_kind == CoreKind::Mihomo {
            ("DIRECT", "REJECT")
        } else {
            ("direct", "block")
        };
        let target_tag = resolve_outbound_tag(&target, &bundle, direct_tag, block_tag);

        let tc_opt = self.telemetry_client.lock().clone();
        if matches!(core_kind, CoreKind::SingBox | CoreKind::Mihomo)
            && let Some(tc) = tc_opt
            && tc.select_proxy(&selector_tag, &target_tag).await.is_ok()
        {
            tc.set_tag_labels(build_tag_label_map(&bundle));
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
                    *self.running_singbox_config.lock() = Some(cfg);
                }
            }
            let (primary_iface, _) = tokio::task::spawn_blocking(NetworkGuard::detect_primary_route)
                .await
                .unwrap_or((None, None));
            let resolved_bundle_paths = self.cached_bundle_paths().await;
            let local_ruleset_paths = self.discover_local_rulesets();
            let secret = self.active_secret.lock().clone();
            let use_dynamic = core_kind == CoreKind::Xray
                || uses_userspace_divert_tun(
                    bundle.runtime.engine_mode,
                    core_kind,
                    bundle.runtime.tun_enabled,
                )
                || bundle.runtime.engine_mode == EngineMode::NeAppProxy;
            let opts = CompileOptions {
                control_api_secret: secret,
                outbound_interface: primary_iface,
                use_dynamic_inbound_mapping: use_dynamic,
                dynamic_port_base: 24000,
                resolved_bundle_paths,
                local_ruleset_paths,
                allow_remote_sub_js: false,
            };
            let work_dir = self.work_dir.clone();
            let bundle_for_persist = bundle.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(art) = compile_bundle(&bundle_for_persist, core_kind, &opts) {
                    let _ = write_restricted_config(
                        &work_dir.join(&art.config_filename),
                        &art.config_content,
                    );
                }
            })
            .await;
            if let Some(saved) = self.last_bundle.lock().as_mut() {
                saved.0 = std::mem::take(&mut bundle);
            }
            return Ok(self.current_status());
        }

        let prev_override = self.last_bundle.lock().as_ref().and_then(|(_, b)| b.clone());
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

        let core_kind = bundle.runtime.active_core;
        let engine_mode = bundle.runtime.engine_mode;
        let tun_enabled = bundle.runtime.tun_enabled;
        let is_privileged = is_privileged_process();

        if matches!(engine_mode, EngineMode::UtunSplit | EngineMode::WinDivert)
            && tun_enabled
            && !is_privileged
        {
            anyhow::bail!(
                "透明虚拟网卡 (TUN) 模式需要系统提权守护服务权限。请先切换为「轻量模式 · 系统代理」立即使用，或在设置中点击「一键授权启用守护服务」。"
            );
        }

        let effective_override = if is_privileged {
            if core_binary_override.is_some() {
                tracing::warn!("系统提权模式下已忽略客户端传入的 core_binary_path");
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

        let cores = Arc::clone(&self.cores);
        let ov_clone = effective_override.clone();
        let binary_path = tokio::task::spawn_blocking(move || {
            cores.resolve_binary(core_kind, ov_clone.as_deref())
        })
        .await
        .map_err(|e| anyhow::anyhow!("解析内核路径任务失败: {e}"))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "未找到 {} 内核二进制文件，请在「内核与设置」页面下载或安装后重试",
                core_kind.display_name()
            )
        })?;

        let cores_for_hash = Arc::clone(&self.cores);
        let bin_for_hash = binary_path.clone();
        let bin_sha256 = tokio::task::spawn_blocking(move || {
            cores_for_hash.cached_sha256(&bin_for_hash)
        })
        .await
        .map_err(|e| anyhow::anyhow!("校验内核摘要任务失败: {e}"))??;

        let ((primary_iface, primary_gw), primary_gw_v6) = tokio::task::spawn_blocking(|| {
            (
                NetworkGuard::detect_primary_route(),
                detect_any_primary_ipv6_gateway(),
            )
        })
        .await
        .unwrap_or(((None, None), None));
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
        };

        let bundle_for_compile = bundle.clone();
        let artifact = tokio::task::spawn_blocking(move || {
            compile_bundle(&bundle_for_compile, core_kind, &compile_opts)
        })
        .await
        .map_err(|e| anyhow::anyhow!("编译内核配置任务失败: {e}"))??;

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

        let guard_for_snap = Arc::clone(&self.guard);
        let _ = tokio::task::spawn_blocking(move || {
            guard_for_snap.capture_snapshot_with_scope(None, will_touch_dns, will_touch_proxy)
        })
        .await;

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
            .wait_for_inbound_ports(bundle.runtime.mixed_port, http_port)
            .await
        {
            let _ = self.sidecar.stop().await;
            let guard_rb = Arc::clone(&self.guard);
            let _ = tokio::task::spawn_blocking(move || guard_rb.recover_if_dirty()).await;
            return Err(err);
        }

        let tag_labels = build_tag_label_map(&bundle);
        let target_ports: Vec<TargetPortEntry> = artifact
            .dynamic_inbounds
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
        let (vps_server_ips, primary_vps_ips) = collect_active_vps_hosts(&bundle);

        let plan = InterceptionPlan {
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
            dns_hijack_addr: if core_kind == CoreKind::Xray {
                "127.0.0.1:23953".to_string()
            } else {
                "198.18.0.1:53".to_string()
            },
            bypass_domains: bundle.runtime.system_proxy_bypass.clone(),
            primary_interface: primary_iface.clone(),
            primary_gateway: primary_gw,
            primary_gateway_v6: primary_gw_v6,
            vps_server_ips,
            primary_vps_ips,
            bypass_pids: vec![std::process::id(), pid],
        };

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
                        #[cfg(target_os = "macos")]
                        {
                            active_utun = self.utun_backend.active_utun_name();
                        }
                        #[cfg(target_os = "linux")]
                        {
                            active_utun = Some("cftun0".to_string());
                        }
                        #[cfg(target_os = "windows")]
                        {
                            active_utun = Some("CoreFlowTun".to_string());
                        }
                        self.sync_utun_snapshot_routes().await;
                    }
                } else if tun_enabled {
                    let tun_label = if cfg!(target_os = "macos") {
                        "utun88".to_string()
                    } else {
                        "CoreFlowTun".to_string()
                    };
                    active_utun = Some(tun_label.clone());
                    let guard_routes = Arc::clone(&self.guard);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = guard_routes.update_snapshot_routes(Some(tun_label), Vec::new());
                    })
                    .await;
                }
                if backend_err.is_none() && bundle.runtime.system_proxy_enabled {
                    let sys_plan = InterceptionPlan {
                        mode: EngineMode::SystemProxy,
                        mixed_port: bundle.runtime.mixed_port,
                        http_port: Some(http_port),
                        bypass_domains: bundle.runtime.system_proxy_bypass.clone(),
                        primary_interface: primary_iface.clone(),
                        ..Default::default()
                    };
                    if let Err(err) = self.sys_proxy_backend.start(sys_plan).await {
                        tracing::warn!("TUN 模式下附带启用系统代理失败: {err}");
                    } else {
                        sys_proxy_active = true;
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
            let _ = self.sidecar.stop().await;
            let guard_rb = Arc::clone(&self.guard);
            let _ = tokio::task::spawn_blocking(move || guard_rb.recover_if_dirty()).await;
            return Err(err);
        }

        self.guard.set_active_flags(active_utun, sys_proxy_active);
        *self.active_mode.lock() = Some(engine_mode);
        *self.active_dynamic_inbounds.lock() = artifact.dynamic_inbounds;
        *self.last_bundle.lock() = Some((bundle.clone(), effective_override));
        if core_kind == CoreKind::SingBox {
            *self.running_singbox_config.lock() = Some(artifact.config_content.clone());
        } else {
            *self.running_singbox_config.lock() = None;
        }

        let telemetry_client = Arc::new(TelemetryClient::new(
            core_kind,
            artifact.control_api_addr,
            artifact.control_api_secret,
        ));
        telemetry_client.set_tag_labels(tag_labels);
        telemetry_client.set_live_connections(self.live_conn_watchers.load(Ordering::Relaxed) > 0);
        if core_kind == CoreKind::SingBox {
            let selections = singbox_runtime_selections(&artifact.config_content);
            if !selections.is_empty() {
                let _ = telemetry_client
                    .apply_runtime_selections(&selections, Duration::from_secs(3))
                    .await;
            }
        }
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
                    let Some(rt) = weak_rt.upgrade() else { break; };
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

        let snap = {
            let mut st = self.status.lock();
            st.state = ProxyRunState::Running;
            st.active_core = Some(core_kind);
            st.engine_mode = Some(engine_mode);
            st.core_pid = Some(pid);
            st.mixed_port = bundle.runtime.mixed_port;
            st.control_api_port = bundle.runtime.control_api_port;
            st.active_interface = primary_iface;
            st.last_error = None;
            st.clone()
        };
        let _ = self.events_tx.send(IpcEvent::StateChanged(snap.clone()));
        Ok(snap)
    }

    fn weak_self(&self) -> Weak<Self> {
        self.self_weak.clone()
    }

    pub async fn stop_proxy_internal(&self) -> anyhow::Result<ServiceStatus> {
        let _guard = self.lifecycle_lock.lock().await;
        self.stop_proxy_unlocked().await
    }

    async fn stop_proxy_unlocked(&self) -> anyhow::Result<ServiceStatus> {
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
        *self.active_mode.lock() = None;
        *self.last_bundle.lock() = None;
        *self.running_singbox_config.lock() = None;
        self.needs_post_wake_restart.store(false, Ordering::SeqCst);
        *self.suppressed_circuit_break.lock() = None;

        let snap = {
            let mut st = self.status.lock();
            st.state = ProxyRunState::Stopped;
            st.core_pid = None;
            st.uptime_secs = 0;
            st.clone()
        };
        let _ = self.events_tx.send(IpcEvent::StateChanged(snap.clone()));
        Ok(snap)
    }

    async fn build_mitm_ca_info(&self, regenerate: bool) -> Result<MitmCaInfo, String> {
        let mitm_parent = self.mitm_parent_dir();
        let ca = tokio::task::spawn_blocking(move || {
            ensure_or_generate_mitm_ca(&mitm_parent, regenerate)
        })
        .await
        .map_err(|e| format!("生成 MITM CA 任务失败: {e}"))??;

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
                return Err("请先启动代理后再开启 HTTP 抓包监听".to_string());
            }
            let capture_port = {
                let mut guard = self.mitm_proxy.lock().await;
                if let Some(existing) = guard.as_ref() {
                    existing.listen_addr().port()
                } else {
                    let proxy = MitmCaptureProxy::start(
                        0,
                        raw_http_port,
                        Arc::clone(&self.http_capture),
                    )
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

        self.build_mitm_ca_info(false).await
    }

    pub async fn handle_request(&self, req: IpcRequest) -> IpcResult {
        match req {
            IpcRequest::AuthHello {
                protocol_version,
                dev_token,
                ..
            } => {
                if protocol_version != IPC_PROTOCOL_VERSION {
                    return IpcResult::Err {
                        code: "PROTOCOL_MISMATCH".to_string(),
                        message: format!(
                            "IPC 协议版本不兼容 (client={protocol_version}, server={IPC_PROTOCOL_VERSION})"
                        ),
                    };
                }
                if let Some(expected) = self.ipc_token.lock().clone()
                    && dev_token.as_deref() != Some(expected.as_str())
                {
                    return IpcResult::Err {
                        code: "UNAUTHORIZED".to_string(),
                        message: "IPC 鉴权令牌无效".to_string(),
                    };
                }
                IpcResult::Ok {
                    data: IpcResponseData::Hello(self.capabilities()),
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
                if is_privileged_process() {
                    return IpcResult::Err {
                        code: "PRIVILEGED_DAEMON_PROTECTED".to_string(),
                        message:
                            "系统级守护进程由系统服务管理器托管，不随图形界面退出而关闭".to_string(),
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
                let effective_bundle = match bundle {
                    Some(b) => Some(b),
                    None => self.last_bundle.lock().as_ref().map(|(b, _)| b.clone()),
                };
                let Some(bundle) = effective_bundle else {
                    let now = chrono::Utc::now();
                    let msg = "守护服务尚未缓存运行配置，请先启动代理或附带完整配置重试".to_string();
                    let mut results = Vec::with_capacity(node_ids.len() + chain_ids.len());
                    for nid in node_ids {
                        results.push(ProbeResult {
                            node_id: Some(nid),
                            chain_id: None,
                            tcping_ms: None,
                            http204_ms: None,
                            error: Some(msg.clone()),
                            checked_at: now,
                        });
                    }
                    for cid in chain_ids {
                        results.push(ProbeResult {
                            node_id: None,
                            chain_id: Some(cid),
                            tcping_ms: None,
                            http204_ms: None,
                            error: Some(msg.clone()),
                            checked_at: now,
                        });
                    }
                    return IpcResult::Ok {
                        data: IpcResponseData::ProbeResults(results),
                    };
                };

                let (is_running, active_core, mixed_port) = {
                    let st = self.status.lock();
                    (
                        st.state == ProxyRunState::Running,
                        st.active_core,
                        st.mixed_port,
                    )
                };
                let tc_opt = self.telemetry_client.lock().clone();
                let dyn_socks_map: HashMap<OutboundTarget, String> = self
                    .active_dynamic_inbounds
                    .lock()
                    .iter()
                    .map(|d| (d.target.clone(), format_dynamic_socks5_url(d)))
                    .collect();

                let node_map: HashMap<NodeId, StandaloneNode> =
                    bundle.nodes.iter().cloned().map(|n| (n.id, n)).collect();
                let chain_map: HashMap<ChainId, ProxyChain> =
                    bundle.chains.iter().cloned().map(|c| (c.id, c)).collect();

                let default_target = bundle.runtime.default_outbound.clone();
                let routing_mode = bundle.runtime.routing_mode;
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
                            return match client.probe_proxy_delay(&tag, &test_url, 5000).await {
                                Ok(ms) => ProbeResult {
                                    node_id: Some(node_id),
                                    chain_id: None,
                                    tcping_ms: None,
                                    http204_ms: Some(ms),
                                    error: None,
                                    checked_at: chrono::Utc::now(),
                                },
                                Err(e) => ProbeResult {
                                    node_id: Some(node_id),
                                    chain_id: None,
                                    tcping_ms: None,
                                    http204_ms: None,
                                    error: Some(e.to_string()),
                                    checked_at: chrono::Utc::now(),
                                },
                            };
                        }

                        if is_running && let Some(socks_url) = dyn_socks {
                            return match probe_http204_via_socks5(
                                &socks_url,
                                &test_url,
                                Duration::from_secs(5),
                            )
                            .await
                            {
                                Ok(ms) => ProbeResult {
                                    node_id: Some(node_id),
                                    chain_id: None,
                                    tcping_ms: None,
                                    http204_ms: Some(ms),
                                    error: None,
                                    checked_at: chrono::Utc::now(),
                                },
                                Err(e) => ProbeResult {
                                    node_id: Some(node_id),
                                    chain_id: None,
                                    tcping_ms: None,
                                    http204_ms: None,
                                    error: Some(e),
                                    checked_at: chrono::Utc::now(),
                                },
                            };
                        }

                        // Strictly NEVER probe mixed_port for a non-default target! Only allow mixed_port
                        // when this exact node is the active default outbound.
                        if is_active_default {
                            let mixed_url = format!("socks5h://127.0.0.1:{mixed_port}");
                            return match probe_http204_via_socks5(
                                &mixed_url,
                                &test_url,
                                Duration::from_secs(5),
                            )
                            .await
                            {
                                Ok(ms) => ProbeResult {
                                    node_id: Some(node_id),
                                    chain_id: None,
                                    tcping_ms: None,
                                    http204_ms: Some(ms),
                                    error: None,
                                    checked_at: chrono::Utc::now(),
                                },
                                Err(e) => ProbeResult {
                                    node_id: Some(node_id),
                                    chain_id: None,
                                    tcping_ms: None,
                                    http204_ms: None,
                                    error: Some(e),
                                    checked_at: chrono::Utc::now(),
                                },
                            };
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
                                .unwrap_or_else(|| ProbeResult {
                                    node_id: Some(node_id),
                                    chain_id: None,
                                    tcping_ms: None,
                                    http204_ms: None,
                                    error: Some("TCPing 探测失败".to_string()),
                                    checked_at: chrono::Utc::now(),
                                })
                            }
                            Some(_) => ProbeResult {
                                node_id: Some(node_id),
                                chain_id: None,
                                tcping_ms: None,
                                http204_ms: None,
                                error: Some(
                                    "纯 UDP/QUIC 协议不支持 TCP 握手测速，请启动 sing-box 或 Mihomo 后执行真连接 HTTP-204 测速"
                                        .to_string(),
                                ),
                                checked_at: chrono::Utc::now(),
                            },
                            None => ProbeResult {
                                node_id: Some(node_id),
                                chain_id: None,
                                tcping_ms: None,
                                http204_ms: None,
                                error: Some("未找到对应节点配置".to_string()),
                                checked_at: chrono::Utc::now(),
                            },
                        }
                    }
                });

                let chain_tasks = chain_ids.into_iter().map(|chain_id| {
                    let sem = Arc::clone(&sem);
                    let tc = tc_opt.clone();
                    let dyn_socks = dyn_socks_map.get(&OutboundTarget::Chain(chain_id)).cloned();
                    let chain_opt = chain_map.get(&chain_id).cloned();
                    let entry_node = chain_opt
                        .as_ref()
                        .and_then(|c| c.hops.first())
                        .and_then(|nid| node_map.get(nid).cloned());
                    let test_url = test_url.clone();
                    let is_active_default = is_running
                        && mixed_port > 0
                        && routing_mode != RoutingMode::Direct
                        && default_target == OutboundTarget::Chain(chain_id);

                    async move {
                        let _permit = sem.acquire_owned().await.ok();
                        let Some(chain) = chain_opt else {
                            return ProbeResult {
                                node_id: None,
                                chain_id: Some(chain_id),
                                tcping_ms: None,
                                http204_ms: None,
                                error: Some("未找到对应链式代理配置".to_string()),
                                checked_at: chrono::Utc::now(),
                            };
                        };
                        if chain.hops.is_empty() {
                            return ProbeResult {
                                node_id: None,
                                chain_id: Some(chain_id),
                                tcping_ms: None,
                                http204_ms: None,
                                error: Some("链式代理跳数为空".to_string()),
                                checked_at: chrono::Utc::now(),
                            };
                        }
                        let exit_tag = chain_hop_tag(chain_id, chain.hops.len() - 1);

                        if is_running
                            && matches!(active_core, Some(CoreKind::SingBox | CoreKind::Mihomo))
                            && let Some(client) = tc
                        {
                            return match client.probe_proxy_delay(&exit_tag, &test_url, 6000).await {
                                Ok(ms) => ProbeResult {
                                    node_id: None,
                                    chain_id: Some(chain_id),
                                    tcping_ms: None,
                                    http204_ms: Some(ms),
                                    error: None,
                                    checked_at: chrono::Utc::now(),
                                },
                                Err(e) => ProbeResult {
                                    node_id: None,
                                    chain_id: Some(chain_id),
                                    tcping_ms: None,
                                    http204_ms: None,
                                    error: Some(e.to_string()),
                                    checked_at: chrono::Utc::now(),
                                },
                            };
                        }

                        if is_running && let Some(socks_url) = dyn_socks {
                            return match probe_http204_via_socks5(
                                &socks_url,
                                &test_url,
                                Duration::from_secs(6),
                            )
                            .await
                            {
                                Ok(ms) => ProbeResult {
                                    node_id: None,
                                    chain_id: Some(chain_id),
                                    tcping_ms: None,
                                    http204_ms: Some(ms),
                                    error: None,
                                    checked_at: chrono::Utc::now(),
                                },
                                Err(e) => ProbeResult {
                                    node_id: None,
                                    chain_id: Some(chain_id),
                                    tcping_ms: None,
                                    http204_ms: None,
                                    error: Some(e),
                                    checked_at: chrono::Utc::now(),
                                },
                            };
                        }

                        if is_active_default {
                            let mixed_url = format!("socks5h://127.0.0.1:{mixed_port}");
                            return match probe_http204_via_socks5(
                                &mixed_url,
                                &test_url,
                                Duration::from_secs(6),
                            )
                            .await
                            {
                                Ok(ms) => ProbeResult {
                                    node_id: None,
                                    chain_id: Some(chain_id),
                                    tcping_ms: None,
                                    http204_ms: Some(ms),
                                    error: None,
                                    checked_at: chrono::Utc::now(),
                                },
                                Err(e) => ProbeResult {
                                    node_id: None,
                                    chain_id: Some(chain_id),
                                    tcping_ms: None,
                                    http204_ms: None,
                                    error: Some(e),
                                    checked_at: chrono::Utc::now(),
                                },
                            };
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
                                    None => ProbeResult {
                                        node_id: None,
                                        chain_id: Some(chain_id),
                                        tcping_ms: None,
                                        http204_ms: None,
                                        error: Some("入口节点 TCPing 测速失败".to_string()),
                                        checked_at: chrono::Utc::now(),
                                    },
                                }
                            }
                            _ => ProbeResult {
                                node_id: None,
                                chain_id: Some(chain_id),
                                tcping_ms: None,
                                http204_ms: None,
                                error: Some(
                                    "请先启动代理后再对链式拓扑执行端到端 HTTP-204 测速".to_string(),
                                ),
                                checked_at: chrono::Utc::now(),
                            },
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
                        anyhow::bail!("安全拒绝：仅允许校验受管内核目录内的二进制文件");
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
                        message: format!("内核校验任务失败: {err}"),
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
                            match parse_subscription_full(
                                &raw.body,
                                &group_name,
                                Some(&pipeline),
                            ) {
                                Ok(parsed) => IpcResult::Ok {
                                    data: IpcResponseData::FetchedSubscription(
                                        FetchedSubscription {
                                            nodes: parsed.nodes,
                                            proxy_groups: parsed.proxy_groups,
                                            traffic_rules: parsed.traffic_rules,
                                            rule_providers: parsed.rule_providers,
                                            default_target: parsed.default_target,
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
                            message: "待上传的加密备份内容为空".to_string(),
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
                                message: format!("已上传加密备份至 {target_url}"),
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
                                        message: format!("已从云端拉取备份 ({len} 字节)"),
                                    }),
                                },
                                Err(err) => IpcResult::Err {
                                    code: "WEBDAV_DECODE_FAILED".to_string(),
                                    message: format!("远端备份内容不是有效 UTF-8 JSON: {err}"),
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
                let (primary_iface, _) =
                    tokio::task::spawn_blocking(NetworkGuard::detect_primary_route)
                        .await
                        .unwrap_or((None, None));
                let resolved_bundle_paths = self.cached_bundle_paths().await;
                let local_ruleset_paths = self.discover_local_rulesets();
                let use_dynamic = target_core == CoreKind::Xray
                    || uses_userspace_divert_tun(
                        bundle.runtime.engine_mode,
                        target_core,
                        bundle.runtime.tun_enabled,
                    )
                    || bundle.runtime.engine_mode == EngineMode::NeAppProxy;
                let opts = CompileOptions {
                    outbound_interface: primary_iface,
                    use_dynamic_inbound_mapping: use_dynamic,
                    dynamic_port_base: 24000,
                    resolved_bundle_paths,
                    local_ruleset_paths,
                    allow_remote_sub_js: false,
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
                        message: format!("预览编译任务失败: {err}"),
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
            IpcRequest::MitmStatusOrGenerateCa { regenerate } => {
                match self.build_mitm_ca_info(regenerate).await {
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
                        message: format!("创建规则集缓存目录失败: {err}"),
                    };
                }
                let canon_rulesets_dir = match fs::canonicalize(&rulesets_dir) {
                    Ok(p) => p,
                    Err(err) => {
                        return IpcResult::Err {
                            code: "RULESET_DIR_FAILED".to_string(),
                            message: format!("解析规则集缓存目录失败: {err}"),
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
                            message: format!(
                                "规则集「{}」包含不受支持的格式「{}」",
                                provider.name, provider.format
                            ),
                        };
                    };
                    let stem = sanitize_ruleset_stem(&provider.name);
                    let dest = canon_rulesets_dir.join(format!("{stem}.{ext}"));
                    if dest.parent() != Some(canon_rulesets_dir.as_path()) {
                        return IpcResult::Err {
                            code: "RULE_PROVIDER_REFRESH_FAILED".to_string(),
                            message: format!("安全拒绝：规则集「{}」目标路径越界", provider.name),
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
                                message: format!("更新规则集「{}」失败: {err}", provider.name),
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
                match check_app_update(&current_version, mirror_prefix.as_deref(), proxy_port).await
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

/// Extracts `(vps_server_ips, primary_vps_ips)` strictly scoped to actively referenced nodes,
/// policy groups, and the entry relay hop (`hops[0]`) of referenced proxy chains, rejecting
/// bogon/loopback/FakeIP literal addresses via `is_routable_public_vps_ip` (`DIV-SVC-03`).
fn collect_active_vps_hosts(bundle: &UnifiedIrBundle) -> (Vec<String>, Vec<String>) {
    if bundle.runtime.routing_mode == RoutingMode::Direct {
        return (Vec::new(), Vec::new());
    }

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
        let mut visited_groups: HashSet<GroupId> = HashSet::new();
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
                    if let Some(node) = node_map.get(&nid)
                        && let Some(host) = accept_vps_host(&node.server)
                        && seen_hosts.insert(host.clone())
                    {
                        out.push(host);
                    }
                }
                OutboundTarget::Chain(cid) => {
                    // Only the entry relay (`hops[0]`) dials directly from the physical NIC;
                    // subsequent hops are tunneled inside the entry proxy connection.
                    if let Some(chain) = chain_map.get(&cid)
                        && let Some(first_hop) = chain.hops.first()
                        && let Some(node) = node_map.get(first_hop)
                        && let Some(host) = accept_vps_host(&node.server)
                        && seen_hosts.insert(host.clone())
                    {
                        out.push(host);
                    }
                }
                OutboundTarget::Group(gid) => {
                    if !visited_groups.insert(gid) {
                        continue;
                    }
                    let Some(group) = group_map.get(&gid) else {
                        continue;
                    };
                    if group.kind == ProxyGroupKind::Select {
                        if let Some(sel) = &group.selected {
                            queue.push(sel.clone());
                        } else if let Some(&first_sub) = group.sub_groups.first() {
                            queue.push(OutboundTarget::Group(first_sub));
                        } else if let Some(first_nid) = group
                            .resolve_matching_nodes_with_index(&bundle.nodes, &name_index)
                            .into_iter()
                            .next()
                        {
                            queue.push(OutboundTarget::Node(first_nid));
                        }
                    } else {
                        for &sub_gid in &group.sub_groups {
                            queue.push(OutboundTarget::Group(sub_gid));
                        }
                        for nid in
                            group.resolve_matching_nodes_with_index(&bundle.nodes, &name_index)
                        {
                            queue.push(OutboundTarget::Node(nid));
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

#[cfg(unix)]
pub async fn run_uds_server(socket_path: &Path, runtime: Arc<ServiceRuntime>) -> anyhow::Result<()> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(smeta) = fs::symlink_metadata(socket_path) {
        if smeta.file_type().is_symlink() {
            anyhow::bail!(
                "安全拒绝：IPC 套接字路径是符号链接，拒绝删除或绑定 ({})",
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
        let mode = if is_privileged_process() { 0o666 } else { 0o600 };
        let _ = fs::set_permissions(socket_path, fs::Permissions::from_mode(mode));
    }

    tracing::info!("CoreFlow IPC server listening on {}", socket_path.display());

    let conn_sem = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));

    loop {
        let (stream, _) = listener.accept().await?;
        if let Err(reason) = verify_unix_peer(&stream) {
            tracing::warn!("Rejected unauthorized IPC connection: {reason}");
            continue;
        }
        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            tracing::warn!(
                "Rejected IPC connection: concurrent client limit ({MAX_IPC_CONNECTIONS}) reached"
            );
            continue;
        };
        let rt = Arc::clone(&runtime);
        tokio::spawn(async move {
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
    let pipe_name = pipe_path.to_string_lossy().into_owned();
    let privileged = is_privileged_process();
    if privileged {
        let _ = crate::platform::harden_windows_service_dirs(&runtime.base_dir);
    }

    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    *runtime.ipc_token.lock() = Some(token.clone());
    let token_path = write_file_atomic_0600(&runtime.run_dir, "ipc.token", token.as_bytes())?;
    let _ = crate::platform::harden_windows_ipc_token_acl(&token_path);

    let mut server = crate::platform::create_named_pipe_with_sddl(&pipe_name, true, privileged)?;

    tracing::info!("CoreFlow Windows Named Pipe IPC listening on {pipe_name}");
    let conn_sem = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));

    loop {
        server.connect().await?;
        let connected = server;
        server = crate::platform::create_named_pipe_with_sddl(&pipe_name, false, privileged)?;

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

/// Verifies local Unix peer credentials (`LOCAL_PEERCRED` on macOS, `SO_PEERCRED` on Linux):
/// - Non-root daemon: strictly requires `peer_uid == my_uid`.
/// - Root daemon: allows `peer_uid == 0`, or the active local desktop user running a verified
///   CoreFlow client executable (live `SecCodeRef` TeamID+BundleID or CDHash on macOS; `/proc/<pid>/exe`
///   root-owned or manifest-verified binary on Linux).
#[cfg(unix)]
fn verify_unix_peer(stream: &UnixStream) -> Result<(), String> {
    let cred = stream
        .peer_cred()
        .map_err(|e| format!("无法获取对端凭证: {e}"))?;
    let peer_uid = cred.uid();
    let my_uid = unsafe { libc::geteuid() };

    if my_uid != 0 {
        if peer_uid != my_uid {
            return Err(format!("UID 不匹配 (peer={peer_uid}, self={my_uid})"));
        }
        return Ok(());
    }

    if peer_uid == 0 {
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata("/dev/console")
            .map_err(|e| format!("安全拒绝：无法读取 /dev/console 控制台归属 ({e})"))?;
        let console_uid = meta.uid();
        if peer_uid != console_uid {
            return Err(format!(
                "非活跃控制台用户 (peer_uid={peer_uid}, console_uid={console_uid})"
            ));
        }
        let Some(pid) = cred.pid() else {
            return Err("安全拒绝：无法获取对端 PID".to_string());
        };
        verify_macos_peer_process(pid)?;
        tracing::debug!(
            peer_uid = peer_uid,
            peer_pid = pid,
            "Authorized macOS console user IPC peer"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        verify_linux_peer_process(peer_uid, cred.pid())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(format!(
            "安全拒绝：root 守护进程不支持当前 Unix 平台的非 root 对端连接 (peer_uid={peer_uid})"
        ))
    }
}

#[cfg(unix)]
fn load_verified_authorized_clients(path: &Path) -> Option<AuthorizedClientsManifest> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 || meta.len() > 256 * 1024 {
        return None;
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw).ok()?;
    serde_json::from_str::<AuthorizedClientsManifest>(&raw).ok()
}

#[cfg(target_os = "macos")]
fn verify_macos_peer_process(pid: i32) -> Result<(), String> {
    if pid <= 0 {
        return Err(format!("无效的对端 PID: {pid}"));
    }
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
    unsafe extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut std::ffi::c_void, buffersize: u32) -> i32;
    }
    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    let len = unsafe {
        proc_pidpath(
            pid,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            PROC_PIDPATHINFO_MAXSIZE as u32,
        )
    };
    if len <= 0 {
        return Err(format!("安全拒绝：无法解析对端进程路径 (pid={pid})"));
    }
    let path_str = String::from_utf8_lossy(&buf[..len as usize]).into_owned();
    let canon_peer = fs::canonicalize(&path_str)
        .map_err(|e| format!("安全拒绝：对端路径规范化失败 ({path_str}): {e}"))?;
    let fname = canon_peer
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_coreflow_client = matches!(fname, "coreflow-gui" | "coreflow-service" | "CoreFlow");
    if !is_coreflow_client {
        return Err(format!(
            "安全拒绝：对端进程 ({fname}) 不是受信任的 CoreFlow 客户端"
        ));
    }

    let manifest = load_verified_authorized_clients(Path::new(AUTHORIZED_CLIENTS_PATH));
    verify_macos_peer_codesign_and_trust(pid, &canon_peer, manifest.as_ref())
}

#[cfg(target_os = "macos")]
fn verify_macos_peer_codesign_and_trust(
    pid: i32,
    canon_peer: &Path,
    manifest: Option<&AuthorizedClientsManifest>,
) -> Result<(), String> {
    use std::ffi::c_void;
    use std::ptr;

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecGuestAttributePid: *const c_void;
        fn SecCodeCopyGuestWithAttributes(
            host: *const c_void,
            attributes: *const c_void,
            flags: u32,
            guest: *mut *const c_void,
        ) -> i32;
        fn SecCodeCheckValidity(code: *const c_void, flags: u32, requirement: *const c_void)
            -> i32;
        fn SecRequirementCreateWithString(
            text: *const c_void,
            flags: u32,
            requirement: *mut *const c_void,
        ) -> i32;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFNumberCreate(
            allocator: *const c_void,
            the_type: isize,
            value_ptr: *const c_void,
        ) -> *const c_void;
        fn CFDictionaryCreate(
            allocator: *const c_void,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> *const c_void;
        fn CFStringCreateWithBytes(
            alloc: *const c_void,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> *const c_void;
        fn CFRelease(cf: *const c_void);
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
    }

    struct CfRef(*const c_void);
    impl Drop for CfRef {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    const K_CF_NUMBER_SINT32_TYPE: isize = 3;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    let guest = unsafe {
        let cf_pid = CfRef(CFNumberCreate(
            ptr::null(),
            K_CF_NUMBER_SINT32_TYPE,
            (&pid as *const i32) as *const c_void,
        ));
        if cf_pid.0.is_null() {
            return Err("无法创建 CFNumber(pid)".to_string());
        }
        let keys = [kSecGuestAttributePid];
        let vals = [cf_pid.0];
        let attrs = CfRef(CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            vals.as_ptr(),
            1,
            &kCFTypeDictionaryKeyCallBacks as *const c_void,
            &kCFTypeDictionaryValueCallBacks as *const c_void,
        ));
        if attrs.0.is_null() {
            return Err("无法创建 SecCode 属性字典".to_string());
        }
        let mut raw_guest: *const c_void = ptr::null();
        let copy_status = SecCodeCopyGuestWithAttributes(ptr::null(), attrs.0, 0, &mut raw_guest);
        if copy_status != 0 || raw_guest.is_null() {
            return Err(format!(
                "安全拒绝：无法获取对端代码签名对象 (OSStatus={copy_status})"
            ));
        }
        let g = CfRef(raw_guest);
        let valid_status = SecCodeCheckValidity(g.0, 0, ptr::null());
        if valid_status != 0 {
            return Err(format!(
                "安全拒绝：对端客户端代码签名校验失败 (OSStatus={valid_status})"
            ));
        }
        g
    };

    // Trust Anchor A: Apple Developer Team ID + CoreFlow Bundle Identifier (`DIV-SVC-05`)
    let configured_team_id = option_env!("COREFLOW_APPLE_TEAM_ID")
        .or_else(|| manifest.and_then(|m| m.apple_team_id.as_deref()));
    if let Some(team_id) = configured_team_id
        .map(str::trim)
        .filter(|s| (1..=16).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric()))
    {
        let req_str = format!(
            "anchor apple generic and certificate leaf[subject.OU] = \"{team_id}\" and (identifier \"com.coreflow.gui\" or identifier \"com.coreflow.service\")"
        );
        let team_ok = unsafe {
            let cf_req_str = CfRef(CFStringCreateWithBytes(
                ptr::null(),
                req_str.as_ptr(),
                req_str.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                0,
            ));
            if !cf_req_str.0.is_null() {
                let mut raw_req: *const c_void = ptr::null();
                if SecRequirementCreateWithString(cf_req_str.0, 0, &mut raw_req) == 0
                    && !raw_req.is_null()
                {
                    let req = CfRef(raw_req);
                    SecCodeCheckValidity(guest.0, 0, req.0) == 0
                } else {
                    false
                }
            } else {
                false
            }
        };
        if team_ok {
            return Ok(());
        }
    }

    // Trust Anchor B1: Live kernel-verified `kSecCodeInfoUnique` CDHash pinned in root-owned
    // `authorized_clients.json` (eliminates TOCTOU file-swap / hardlink bypasses!).
    let live_cdhash = extract_cdhash_from_sec_code(guest.0);
    if let (Some(live_hash), Some(mf)) = (live_cdhash.as_deref(), manifest)
        && mf.clients.iter().any(|entry| {
            entry
                .cdhash
                .as_deref()
                .is_some_and(|expected| expected.eq_ignore_ascii_case(live_hash))
        })
    {
        return Ok(());
    }

    // Trust Anchor B2: Root-owned immutable system installation directory (e.g. `/Applications/CoreFlow.app`)
    if is_trusted_binary_path(canon_peer, true) {
        return Ok(());
    }

    Err(format!(
        "安全拒绝：对端客户端 ({}) 未通过 TeamID 或 CDHash 授信校验，请在设置中重新执行「一键授权启用守护服务」",
        canon_peer.display()
    ))
}

#[cfg(target_os = "linux")]
fn verify_linux_peer_process(peer_uid: u32, peer_pid: Option<i32>) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    if peer_uid < 1000 || peer_uid == 65534 {
        return Err(format!(
            "安全拒绝：不允许非桌面系统账号连接守护进程 (peer_uid={peer_uid})"
        ));
    }
    let runtime_session_dir = PathBuf::from(format!("/run/user/{peer_uid}"));
    let session_meta = fs::symlink_metadata(&runtime_session_dir).map_err(|e| {
        format!(
            "安全拒绝：未检测到活跃桌面会话目录 {} ({e})",
            runtime_session_dir.display()
        )
    })?;
    if !session_meta.is_dir() || session_meta.uid() != peer_uid {
        return Err(format!(
            "安全拒绝：桌面会话目录归属异常 ({})",
            runtime_session_dir.display()
        ));
    }

    let Some(pid) = peer_pid.filter(|&p| p > 0) else {
        return Err("安全拒绝：无法获取对端进程 PID".to_string());
    };
    let proc_exe = PathBuf::from(format!("/proc/{pid}/exe"));
    let target = fs::read_link(&proc_exe)
        .map_err(|e| format!("安全拒绝：无法读取 {} ({e})", proc_exe.display()))?;
    let target_str = target.to_string_lossy();
    if target_str.ends_with(" (deleted)") {
        return Err("安全拒绝：对端可执行文件已被替换或删除".to_string());
    }
    let fname = target.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if !matches!(fname, "coreflow-gui" | "coreflow-service" | "CoreFlow") {
        return Err(format!(
            "安全拒绝：对端进程 ({fname}) 不是受信任的 CoreFlow 客户端"
        ));
    }

    if is_trusted_binary_path(&target, true) {
        return Ok(());
    }

    if let Some(mf) = load_verified_authorized_clients(Path::new("/etc/coreflow/authorized_clients.json"))
        && let Ok(live_sha) = CoreBinaryManager::compute_sha256(&proc_exe)
        && mf
            .clients
            .iter()
            .any(|c| c.sha256.eq_ignore_ascii_case(&live_sha))
    {
        return Ok(());
    }

    Err(format!(
        "安全拒绝：Linux 对端客户端 ({}) 未安装在受信任的系统目录中",
        target.display()
    ))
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
            self.runtime.live_log_watchers.fetch_add(1, Ordering::Relaxed);
        }
        if st.conns {
            self.runtime.live_conn_watchers.fetch_add(1, Ordering::Relaxed);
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
        self.wants_conns.store(enable_connections, Ordering::Relaxed);
        self.wants_traffic.store(enable_traffic, Ordering::Relaxed);

        if st.active {
            if st.logs != enable_logs {
                if enable_logs {
                    self.runtime.live_log_watchers.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.runtime.live_log_watchers.fetch_sub(1, Ordering::Relaxed);
                }
            }
            if st.conns != enable_connections {
                if enable_connections {
                    self.runtime.live_conn_watchers.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.runtime.live_conn_watchers.fetch_sub(1, Ordering::Relaxed);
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
            self.runtime.live_log_watchers.fetch_sub(1, Ordering::Relaxed);
        }
        if st.conns {
            self.runtime.live_conn_watchers.fetch_sub(1, Ordering::Relaxed);
            self.runtime.sync_live_connections_flag();
        }
        if st.traffic {
            self.runtime
                .live_traffic_watchers
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
}

async fn handle_client_connection<S>(
    stream: S,
    runtime: Arc<ServiceRuntime>,
) -> anyhow::Result<()>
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
                                message: format!("无效 IPC 帧: {err}"),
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
                                message: "请先完成 IPC AuthHello 鉴权握手".to_string(),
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

    event_pusher.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use coreflow_ir::{
        CoreKind, TrafficTick, UnifiedIrBundle, parse_share_link,
    };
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
                assert_eq!(
                    snap.dns_queries[0].fake_ip.as_deref(),
                    Some("198.18.0.42")
                );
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
            } => {
                assert_eq!(sub.nodes.len(), 1);
                assert_eq!(sub.nodes[0].group, "TestSub");
                assert_eq!(sub.upload_bytes, 100);
                assert_eq!(sub.download_bytes, 200);
                assert_eq!(sub.total_bytes, Some(1000));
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
            } => {
                assert_eq!(updated.len(), 1);
                assert!(updated[0].updated_at.is_some());
                assert!(rt.work_dir.join("rulesets/apple-direct.yaml").exists());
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
            .handle_request(IpcRequest::RefreshRuleProviders {
                providers: vec![bad_provider],
                mirror_prefix: None,
            })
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

        let capture_addr = rt
            .mitm_proxy
            .lock()
            .await
            .as_ref()
            .unwrap()
            .listen_addr();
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
        assert!(info_off.captured_requests[0].request_body_preview.is_empty());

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
        match rt
            .handle_request(IpcRequest::ProbeUrlTest {
                bundle: None,
                node_ids: vec![dead_id],
                chain_ids: vec![chain_id],
                test_url: "http://www.gstatic.com/generate_204".to_string(),
            })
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
}
