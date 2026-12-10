use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use coreflow_adapter::audit::{
    AuditRequestStatus, LiveConnectionObservation, RequestAuditor, sample_process_rss_bytes,
};
use coreflow_adapter::compiler::{group_tag, node_tag, resolve_outbound_tag};
use coreflow_adapter::ip_intel::{RawUnlockStatus, probe_ip_intel};
use coreflow_adapter::mitm_ca::{HttpCaptureRing, ensure_or_generate_mitm_ca};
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
    detect_primary_ipv6_gateway, list_running_processes, scan_installed_apps,
};
#[cfg(target_os = "macos")]
use coreflow_divert::macos::{MacSystemProxyBackend, MacUtunSplitBackend};
#[cfg(target_os = "linux")]
use coreflow_divert::linux::{LinuxSystemProxyBackend, LinuxTunSplitBackend};
#[cfg(target_os = "windows")]
use coreflow_divert::windows::{WinSystemProxyBackend, WinTunSplitBackend};
use coreflow_divert::{
    InterceptionPlan, NetworkChangeEvent, TargetPortEntry, TrafficInterceptor,
};
use coreflow_ir::{
    AuditSnapshot, CapturedHttpEntry, CompiledConfigPreview, ConnectionSnapshot, CoreBinary,
    CoreKind, DiagnosticSeverity, DnsAuditEntry, EngineMode, FetchedSubscription,
    IPC_PROTOCOL_VERSION, IpIntelReport, IpcEvent, IpcFrame, IpcRequest, IpcResponseData,
    IpcResult, LogEntry, MAX_IPC_FRAME_BYTES, MitmCaInfo, OutboundTarget, ProxyRunState,
    RequestAuditEntry, RoutingMode, ServiceCapabilities, ServiceStatus, ServiceUnlockItem,
    ServiceUnlockStatus, SubscriptionImportMode, UnifiedIrBundle, WebDavSyncDirection,
    WebDavSyncResult, apply_substore_pipeline, normalize_ruleset_format, parse_subscription_full,
    parse_subscription_payload, sanitize_ruleset_stem,
};
use futures::{SinkExt, StreamExt};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, broadcast, mpsc};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

use crate::core_manager::{CoreBinaryManager, check_app_update};
use crate::macos_events::{HostEventMonitorGuard, HostSystemEvent, spawn_host_event_monitor};
use crate::network_guard::NetworkGuard;
#[cfg(target_os = "macos")]
use crate::network_guard::RouteSnapshot;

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

fn is_running_as_root() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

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

fn write_staging_file_0600(dir: &Path, suffix: &str, content: &[u8]) -> anyhow::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".staging-{}-{}", Uuid::new_v4().simple(), suffix));
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?
    };
    #[cfg(not(unix))]
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    f.write_all(content)?;
    f.sync_all()?;
    Ok(tmp)
}

type BundlePathsCache = Option<(Instant, HashMap<String, Vec<String>>)>;

pub struct ServiceRuntime {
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
    ipc_token: Mutex<Option<String>>,
    lifecycle_lock: AsyncMutex<()>,
    telemetry_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    telemetry_stream_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    telemetry_client: Mutex<Option<Arc<TelemetryClient>>>,
    host_event_guard: Mutex<Option<HostEventMonitorGuard>>,
    active_mode: Mutex<Option<EngineMode>>,
    active_secret: Mutex<String>,
    last_bundle: Mutex<Option<(UnifiedIrBundle, Option<String>)>>,
    bundle_paths_cache: Mutex<BundlePathsCache>,
    env_cache: Arc<Mutex<Option<(Instant, NetworkEnvironment)>>>,
    system_sleeping: AtomicBool,
    needs_post_wake_restart: AtomicBool,
    suppressed_circuit_break: Mutex<Option<(String, Vec<String>)>>,
}

impl ServiceRuntime {
    pub fn new(base_dir: PathBuf) -> Arc<Self> {
        let state_dir = base_dir.join("state");
        let work_dir = base_dir.join("runtime");
        let run_dir = base_dir.join("run");
        let _ = fs::create_dir_all(&state_dir);
        let _ = fs::create_dir_all(&work_dir);
        let _ = fs::create_dir_all(&run_dir);

        let sidecar = Arc::new(SidecarManager::new());
        let cores = Arc::new(CoreBinaryManager::new(&base_dir));
        let guard = Arc::new(NetworkGuard::new(&state_dir));
        let auditor = Arc::new(RequestAuditor::new());
        let http_capture = Arc::new(HttpCaptureRing::new());
        let (events_tx, _) = broadcast::channel(512);

        #[cfg(target_os = "macos")]
        let sys_proxy_backend = Arc::new(MacSystemProxyBackend::new());
        #[cfg(target_os = "windows")]
        let sys_proxy_backend = Arc::new(WinSystemProxyBackend);
        #[cfg(target_os = "linux")]
        let sys_proxy_backend = Arc::new(LinuxSystemProxyBackend);

        let rt = Arc::new(Self {
            state_dir,
            work_dir,
            run_dir,
            sidecar,
            cores,
            guard,
            auditor,
            http_capture,
            utun_backend: Arc::new(PlatformTunBackend::new()),
            sys_proxy_backend,
            ne_backend: Arc::new(MacNeAppProxyBackend),
            status: Arc::new(Mutex::new(ServiceStatus::default())),
            events_tx,
            ipc_token: Mutex::new(None),
            lifecycle_lock: AsyncMutex::new(()),
            telemetry_task: Mutex::new(None),
            telemetry_stream_task: Mutex::new(None),
            telemetry_client: Mutex::new(None),
            host_event_guard: Mutex::new(None),
            active_mode: Mutex::new(None),
            active_secret: Mutex::new(format!("cf-{}", Uuid::new_v4().simple())),
            last_bundle: Mutex::new(None),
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

    fn spawn_sidecar_event_bridge(self: &Arc<Self>) {
        let mut rx = self.sidecar.subscribe();
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            let mut log_batch: Vec<LogEntry> = Vec::new();
            let mut flush = tokio::time::interval(Duration::from_millis(100));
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
                        match ev {
                            SidecarEvent::Log(entry) => {
                                rt.auditor
                                    .ingest_log_for_dns_and_failures(&entry.source, &entry.message);
                                log_batch.push(entry);
                                if log_batch.len() >= 32 {
                                    let batch = std::mem::take(&mut log_batch);
                                    let _ = rt.events_tx.send(IpcEvent::LogBatch(batch));
                                }
                            }
                            SidecarEvent::Started { pid, core_kind } => {
                                let snap = {
                                    let mut st = rt.status.lock();
                                    st.state = ProxyRunState::Running;
                                    st.core_pid = Some(pid);
                                    st.active_core = Some(core_kind);
                                    st.restart_count = rt.sidecar.restart_count();
                                    st.clone()
                                };
                                let _ = rt.events_tx.send(IpcEvent::StateChanged(snap));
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
                    _ = flush.tick() => {
                        if !log_batch.is_empty() {
                            let batch = std::mem::take(&mut log_batch);
                            let _ = rt.events_tx.send(IpcEvent::LogBatch(batch));
                        }
                    }
                }
            }
        });
    }

    /// Event-driven macOS `SCDynamicStore` + IOKit sleep/wake listener with a lightweight 30s
    /// fallback sanity check so interface transitions reconcile immediately without polling lag.
    fn spawn_network_change_watcher(self: &Arc<Self>) {
        let rt = Arc::clone(self);
        let (mut host_rx, guard) = spawn_host_event_monitor();
        *self.host_event_guard.lock() = Some(guard);
        tokio::spawn(async move {
            let mut last_route = tokio::task::spawn_blocking(NetworkGuard::detect_primary_route)
                .await
                .unwrap_or((None, None));
            let mut fallback_tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                let reason_opt: Option<String> = tokio::select! {
                    Some(ev) = host_rx.recv() => {
                        match ev {
                            HostSystemEvent::SystemWillSleep => {
                                rt.system_sleeping.store(true, Ordering::SeqCst);
                                tracing::info!("Host entering sleep; pausing circuit-breaker sensitivity");
                                None
                            }
                            HostSystemEvent::SystemDidWake => {
                                *rt.env_cache.lock() = None;
                                tokio::time::sleep(Duration::from_millis(1200)).await;
                                rt.system_sleeping.store(false, Ordering::SeqCst);
                                Some("macOS wake from sleep".to_string())
                            }
                            HostSystemEvent::NetworkTopologyChanged { changed_keys } => {
                                *rt.env_cache.lock() = None;
                                Some(format!("SCDynamicStore ({})", changed_keys.join(", ")))
                            }
                        }
                    }
                    _ = fallback_tick.tick() => {
                        Some("periodic route sanity check".to_string())
                    }
                };

                let Some(reason) = reason_opt else {
                    continue;
                };
                let woke_up = reason == "macOS wake from sleep";
                let mut current = tokio::task::spawn_blocking(NetworkGuard::detect_primary_route)
                    .await
                    .unwrap_or((None, None));
                if woke_up && current.0.is_none() {
                    for _ in 0..3 {
                        tokio::time::sleep(Duration::from_millis(600)).await;
                        current = tokio::task::spawn_blocking(NetworkGuard::detect_primary_route)
                            .await
                            .unwrap_or((None, None));
                        if current.0.is_some() {
                            break;
                        }
                    }
                }

                // If a circuit-breaker tripped while asleep, recover unconditionally upon waking!
                if woke_up && rt.needs_post_wake_restart.swap(false, Ordering::SeqCst) {
                    let suppressed = rt.suppressed_circuit_break.lock().take();
                    let saved = rt.last_bundle.lock().clone();
                    let restarted = if let Some((bundle, bin_override)) = saved {
                        tracing::info!("Attempting post-wake proxy restart after sleep-suppressed circuit break");
                        rt.start_proxy(bundle, bin_override).await.is_ok()
                    } else {
                        false
                    };
                    if !restarted {
                        tracing::error!("Post-wake restart failed; executing Fail-Safe rollback");
                        let _ = rt.stop_proxy_internal().await;
                        let (reason_msg, logs) = suppressed.unwrap_or_else(|| {
                            ("休眠期间内核异常退出，唤醒后自动重启失败".to_string(), Vec::new())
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

                if (current != last_route || woke_up) && current.0.is_some() {
                    let iface_changed = current.0 != last_route.0;
                    tracing::info!(
                        "Reconciling host primary route ({reason}): {:?} -> {:?}",
                        last_route,
                        current
                    );
                    last_route = current.clone();
                    let ev = NetworkChangeEvent {
                        new_interface: current.0.clone(),
                        new_gateway: current.1.clone(),
                        reason,
                    };
                    let active_mode = *rt.active_mode.lock();
                    if let Some(mode) = active_mode {
                        match mode {
                            EngineMode::UtunSplit => {
                                let _ = rt.utun_backend.on_network_change(ev).await;
                            }
                            EngineMode::SystemProxy => {
                                let _ = rt.sys_proxy_backend.on_network_change(ev).await;
                            }
                            EngineMode::NeAppProxy => {
                                let _ = rt.ne_backend.on_network_change(ev).await;
                            }
                            EngineMode::WinDivert => {}
                        }
                    }
                    rt.status.lock().active_interface = current.0;

                    // Flush dead sockets left stale across macOS sleep/wake so first post-wake request dials fresh
                    if woke_up {
                        let tc_opt = rt.telemetry_client.lock().clone();
                        if let Some(tc) = tc_opt {
                            let _ = tc.close_all_connections().await;
                        }
                    }

                    // If underlying physical NIC changed while proxy is running, hot-reload core interface bindings
                    let is_running = rt.status.lock().state == ProxyRunState::Running;
                    if is_running && iface_changed {
                        let saved = rt.last_bundle.lock().clone();
                        if let Some((bundle, bin_override)) = saved {
                            let _ = rt.reload_proxy(bundle, bin_override).await;
                        }
                    }
                }
            }
        });
    }

    pub fn capabilities(&self) -> ServiceCapabilities {
        let is_privileged = is_running_as_root();
        let ne_available = MacNeAppProxyBackend::is_extension_available();
        let mut modes = vec![EngineMode::SystemProxy];
        if is_privileged {
            modes.insert(0, EngineMode::UtunSplit);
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

    /// Hot-reloads proxy configuration without tearing down macOS System Proxy or `utun` when
    /// core kind, engine mode, and listening ports remain unchanged — preventing `ERR_NETWORK_CHANGED` drops!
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
        let is_privileged = is_running_as_root();
        let effective_override = if is_privileged {
            if core_binary_override.is_some() {
                tracing::warn!("root 提权模式下已忽略客户端传入的 core_binary_path");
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
        let cores = Arc::clone(&self.cores);
        let ov_clone = effective_override.clone();
        let binary_path = tokio::task::spawn_blocking(move || {
            cores.resolve_binary(core_kind, ov_clone.as_deref())
        })
        .await
        .map_err(|e| anyhow::anyhow!("解析内核路径任务失败: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("未找到 {} 内核二进制文件", core_kind.display_name()))?;

        let bin_for_hash = binary_path.clone();
        let bin_sha256 = tokio::task::spawn_blocking(move || {
            CoreBinaryManager::compute_sha256(&bin_for_hash)
        })
        .await
        .map_err(|e| anyhow::anyhow!("校验内核摘要任务失败: {e}"))??;

        let ((primary_iface, primary_gw), primary_gw_v6) = tokio::task::spawn_blocking(|| {
            (
                NetworkGuard::detect_primary_route(),
                detect_primary_ipv6_gateway(),
            )
        })
        .await
        .unwrap_or(((None, None), None));
        let resolved_bundle_paths = self.cached_bundle_paths().await;
        let use_dynamic = core_kind == CoreKind::Xray
            || matches!(engine_mode, EngineMode::NeAppProxy | EngineMode::WinDivert);
        let secret = self.active_secret.lock().clone();

        let compile_opts = CompileOptions {
            control_api_secret: secret,
            outbound_interface: primary_iface.clone(),
            use_dynamic_inbound_mapping: use_dynamic,
            dynamic_port_base: 24000,
            resolved_bundle_paths,
        };
        let bundle_for_compile = bundle.clone();
        let artifact = tokio::task::spawn_blocking(move || {
            compile_bundle(&bundle_for_compile, core_kind, &compile_opts)
        })
        .await
        .map_err(|e| anyhow::anyhow!("编译配置任务失败: {e}"))??;

        // Validate in an atomically created 0o600 staging file first so running proxy is NEVER disturbed
        let tmp_config = write_staging_file_0600(
            &self.work_dir,
            &artifact.config_filename,
            artifact.config_content.as_bytes(),
        )?;
        if let Err(err) =
            SidecarManager::validate_config(core_kind, &binary_path, &tmp_config, &self.work_dir)
                .await
        {
            let _ = fs::remove_file(&tmp_config);
            return Err(err.into());
        }

        let config_path = self.work_dir.join(&artifact.config_filename);
        fs::rename(&tmp_config, &config_path)?;
        *self.last_bundle.lock() = Some((bundle.clone(), effective_override));

        let http_port = if core_kind == CoreKind::Xray {
            bundle.runtime.mixed_port.saturating_add(1)
        } else {
            bundle.runtime.mixed_port
        };

        // Update interception plan in-place (zero NIC teardown, zero redundant `networksetup` writes)
        let target_ports: Vec<TargetPortEntry> = artifact
            .dynamic_inbounds
            .iter()
            .map(|d| TargetPortEntry {
                target: d.target.clone(),
                listen_addr: d.listen_addr.clone(),
                listen_port: d.listen_port,
                socks_user: d.socks_user.clone(),
                socks_pass: d.socks_pass.clone(),
                outbound_label: d.target_outbound_tag.clone(),
            })
            .collect();

        let mut bypass_pids = vec![std::process::id()];
        if let Some(cur_pid) = self.sidecar.current_pid() {
            bypass_pids.push(cur_pid);
        }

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
            vps_server_ips: bundle.nodes.iter().map(|n| n.server.clone()).collect(),
            bypass_pids,
        };

        // Fast path 1: Mihomo supports zero-restart in-process config reload via REST API!
        let tc_opt = self.telemetry_client.lock().clone();
        if core_kind == CoreKind::Mihomo
            && let Some(tc) = tc_opt
            && tc.reload_config(&config_path).await.is_ok()
        {
            self.apply_reload_interception_plan(engine_mode, core_kind, &bundle, plan, &primary_iface, http_port)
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

        // Fast path 2: Seamlessly replace Sidecar child while preserving System Proxy, `utun`,
        // `cache.db` (Fake-IP & remote `.srs` rule-set cache), and `TelemetryClient` auto-reconnect!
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

    async fn apply_reload_interception_plan(
        &self,
        engine_mode: EngineMode,
        core_kind: CoreKind,
        bundle: &UnifiedIrBundle,
        plan: InterceptionPlan,
        primary_iface: &Option<String>,
        http_port: u16,
    ) {
        match engine_mode {
            EngineMode::SystemProxy => {
                let _ = self.sys_proxy_backend.reload_rules(plan).await;
            }
            EngineMode::UtunSplit | EngineMode::WinDivert => {
                if core_kind == CoreKind::Xray {
                    let _ = self.utun_backend.reload_rules(plan).await;
                }
                if bundle.runtime.system_proxy_enabled {
                    let sys_plan = InterceptionPlan {
                        mode: EngineMode::SystemProxy,
                        mixed_port: bundle.runtime.mixed_port,
                        http_port: Some(http_port),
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
    /// persisting the updated config to disk atomically without restarting any process.
    pub async fn select_proxy_group(
        &self,
        group_id: coreflow_ir::GroupId,
        target: OutboundTarget,
        bundle: UnifiedIrBundle,
    ) -> anyhow::Result<ServiceStatus> {
        let _guard = self.lifecycle_lock.lock().await;
        let is_running = self.status.lock().state == ProxyRunState::Running;
        if !is_running {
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
            // Persist updated default selection to disk atomically (0o600) for crash self-healing
            let (primary_iface, _) = tokio::task::spawn_blocking(NetworkGuard::detect_primary_route)
                .await
                .unwrap_or((None, None));
            let resolved_bundle_paths = self.cached_bundle_paths().await;
            let secret = self.active_secret.lock().clone();
            let use_dynamic = core_kind == CoreKind::Xray
                || matches!(
                    bundle.runtime.engine_mode,
                    EngineMode::NeAppProxy | EngineMode::WinDivert
                );
            let opts = CompileOptions {
                control_api_secret: secret,
                outbound_interface: primary_iface,
                use_dynamic_inbound_mapping: use_dynamic,
                dynamic_port_base: 24000,
                resolved_bundle_paths,
            };
            let work_dir = self.work_dir.clone();
            let bundle_for_persist = bundle.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(art) = compile_bundle(&bundle_for_persist, core_kind, &opts) {
                    let _ = write_file_atomic_0600(
                        &work_dir,
                        &art.config_filename,
                        art.config_content.as_bytes(),
                    );
                }
            })
            .await;
            if let Some(saved) = self.last_bundle.lock().as_mut() {
                saved.0 = bundle;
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
        let is_privileged = is_running_as_root();

        if engine_mode == EngineMode::UtunSplit && !is_privileged {
            anyhow::bail!(
                "方案 A (macOS utun) 需要 root 权限守护服务。请先在总览切换为「轻量模式 · 系统代理」立即使用，或在终端执行 sudo /Applications/CoreFlow.app/Contents/MacOS/coreflow-service --install-launchd 安装提权守护服务。"
            );
        }

        let effective_override = if is_privileged {
            if core_binary_override.is_some() {
                tracing::warn!("root 提权模式下已忽略客户端传入的 core_binary_path");
            }
            None
        } else {
            core_binary_override
        };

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

        let bin_for_hash = binary_path.clone();
        let bin_sha256 = tokio::task::spawn_blocking(move || {
            CoreBinaryManager::compute_sha256(&bin_for_hash)
        })
        .await
        .map_err(|e| anyhow::anyhow!("校验内核摘要任务失败: {e}"))??;

        let ((primary_iface, primary_gw), primary_gw_v6) = tokio::task::spawn_blocking(|| {
            (
                NetworkGuard::detect_primary_route(),
                detect_primary_ipv6_gateway(),
            )
        })
        .await
        .unwrap_or(((None, None), None));
        let resolved_bundle_paths = self.cached_bundle_paths().await;
        let use_dynamic = core_kind == CoreKind::Xray
            || matches!(engine_mode, EngineMode::NeAppProxy | EngineMode::WinDivert);
        let secret = format!("cf-{}", Uuid::new_v4().simple());
        *self.active_secret.lock() = secret.clone();

        let compile_opts = CompileOptions {
            control_api_secret: secret,
            outbound_interface: primary_iface.clone(),
            use_dynamic_inbound_mapping: use_dynamic,
            dynamic_port_base: 24000,
            resolved_bundle_paths,
        };

        let bundle_for_compile = bundle.clone();
        let artifact = tokio::task::spawn_blocking(move || {
            compile_bundle(&bundle_for_compile, core_kind, &compile_opts)
        })
        .await
        .map_err(|e| anyhow::anyhow!("编译内核配置任务失败: {e}"))??;

        // Write atomically with 0o600 permissions before preflight validation
        let staging_path = write_staging_file_0600(
            &self.work_dir,
            &artifact.config_filename,
            artifact.config_content.as_bytes(),
        )?;

        if let Err(err) =
            SidecarManager::validate_config(core_kind, &binary_path, &staging_path, &self.work_dir)
                .await
        {
            let _ = fs::remove_file(&staging_path);
            return Err(err.into());
        }

        let config_path = self.work_dir.join(&artifact.config_filename);
        fs::rename(&staging_path, &config_path)?;

        // Capture Fail-Safe atomic snapshot before modifying any host network state
        let guard_for_snap = Arc::clone(&self.guard);
        let _ = tokio::task::spawn_blocking(move || guard_for_snap.capture_snapshot(None)).await;

        // Start Sidecar core with verified binary hash & root-ownership enforcement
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
                let _ = tokio::task::spawn_blocking(move || guard_rb.recover_from_snapshot()).await;
                return Err(err.into());
            }
        };

        let http_port = if core_kind == CoreKind::Xray {
            bundle.runtime.mixed_port.saturating_add(1)
        } else {
            bundle.runtime.mixed_port
        };

        // Configure traffic interception backend according to chosen engine mode
        let target_ports: Vec<TargetPortEntry> = artifact
            .dynamic_inbounds
            .iter()
            .map(|d| TargetPortEntry {
                target: d.target.clone(),
                listen_addr: d.listen_addr.clone(),
                listen_port: d.listen_port,
                socks_user: d.socks_user.clone(),
                socks_pass: d.socks_pass.clone(),
                outbound_label: d.target_outbound_tag.clone(),
            })
            .collect();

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
            vps_server_ips: bundle.nodes.iter().map(|n| n.server.clone()).collect(),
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
                // In Xray mode, coreflow-divert owns TUN; in sing-box/Mihomo native fast path, core owns TUN.
                if core_kind == CoreKind::Xray {
                    #[cfg(target_os = "macos")]
                    let plan_for_routes = plan.clone();
                    if let Err(err) = self.utun_backend.start(plan).await {
                        backend_err = Some(err.into());
                    } else {
                        #[cfg(target_os = "macos")]
                        {
                            active_utun = self.utun_backend.active_utun_name();
                            if let Some(utun_name) = active_utun.clone() {
                                let guard_routes = Arc::clone(&self.guard);
                                let _ = tokio::task::spawn_blocking(move || {
                                    let planned = MacUtunSplitBackend::compute_dual_stack_routes(
                                        &utun_name,
                                        &plan_for_routes,
                                    );
                                    let snaps = planned
                                        .into_iter()
                                        .map(|r| RouteSnapshot {
                                            dest_cidr: r.dest_cidr,
                                            is_ipv6: r.is_ipv6,
                                            via_interface: r.via_interface,
                                            via_gateway: r.via_gateway,
                                        })
                                        .collect();
                                    let _ =
                                        guard_routes.update_snapshot_routes(Some(utun_name), snaps);
                                })
                                .await;
                            }
                        }
                        #[cfg(not(target_os = "macos"))]
                        {
                            active_utun = Some("CoreFlowTun".to_string());
                        }
                    }
                } else {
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
            let _ = tokio::task::spawn_blocking(move || guard_rb.recover_from_snapshot()).await;
            return Err(err);
        }

        self.guard.set_active_flags(active_utun, sys_proxy_active);
        *self.active_mode.lock() = Some(engine_mode);
        *self.last_bundle.lock() = Some((bundle.clone(), effective_override));

        // Start unified telemetry aggregator:
        // - sing-box / Mihomo: Clash REST/WS API stream
        // - Xray-core + Plan A utun: real-time per-app telemetry directly from `smoltcp` userspace netstack!
        let bridge_handle = if core_kind == CoreKind::Xray && engine_mode == EngineMode::UtunSplit {
            let divert_telemetry = self.utun_backend.telemetry();
            let events_tx = self.events_tx.clone();
            let auditor = Arc::clone(&self.auditor);
            tokio::spawn(async move {
                let mut traffic_ticker = tokio::time::interval(Duration::from_secs(1));
                let mut conn_ticker = tokio::time::interval(Duration::from_millis(500));
                loop {
                    tokio::select! {
                        _ = traffic_ticker.tick() => {
                            let tick = divert_telemetry.sample_traffic_tick();
                            let _ = events_tx.send(IpcEvent::TrafficTick(tick));
                        }
                        _ = conn_ticker.tick() => {
                            let conns = divert_telemetry.snapshot_connections();
                            auditor.ingest_live_connections(&to_live_observations(&conns));
                            let _ = events_tx.send(IpcEvent::ConnectionsSnapshot(conns));
                        }
                    }
                }
            })
        } else {
            let telemetry = Arc::new(TelemetryClient::new(
                core_kind,
                artifact.control_api_addr,
                artifact.control_api_secret,
            ));
            let (tx, mut rx) = mpsc::channel(64);
            let stream_handle = telemetry.spawn_stream(tx);
            *self.telemetry_stream_task.lock() = Some(stream_handle);
            let events_tx = self.events_tx.clone();
            let auditor = Arc::clone(&self.auditor);
            *self.telemetry_client.lock() = Some(telemetry);
            tokio::spawn(async move {
                while let Some(update) = rx.recv().await {
                    match update {
                        TelemetryUpdate::Traffic(tick) => {
                            let _ = events_tx.send(IpcEvent::TrafficTick(tick));
                        }
                        TelemetryUpdate::Connections(conns) => {
                            auditor.ingest_live_connections(&to_live_observations(&conns));
                            let _ = events_tx.send(IpcEvent::ConnectionsSnapshot(conns));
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

        let _ = self.utun_backend.stop().await;
        let _ = self.sys_proxy_backend.stop().await;
        let _ = self.ne_backend.stop().await;
        let _ = self.sidecar.stop().await;
        let guard_rb = Arc::clone(&self.guard);
        let _ = tokio::task::spawn_blocking(move || guard_rb.recover_from_snapshot()).await;
        self.auditor.mark_all_closed();
        *self.active_mode.lock() = None;
        *self.last_bundle.lock() = None;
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
                test_url,
                ..
            } => {
                let is_running = self.status.lock().state == ProxyRunState::Running;
                let proxy_url = format!("socks5h://127.0.0.1:{}", bundle.runtime.mixed_port);
                let tc_opt = self.telemetry_client.lock().clone();
                let single_target = node_ids.len() == 1;
                let sem = Arc::new(Semaphore::new(8));
                let tasks = node_ids.into_iter().map(|node_id| {
                    let sem = Arc::clone(&sem);
                    let tc = tc_opt.clone();
                    let proxy_url = proxy_url.clone();
                    let test_url = test_url.clone();
                    async move {
                        let _permit = sem.acquire_owned().await.ok();
                        let tag = node_tag(node_id);
                        // Never fall back to `mixed_port` when a specific node probe fails via Clash API
                        // (that would return the active node's latency as a false positive for a dead node).
                        let delay_res: std::result::Result<u32, String> = if let Some(client) = tc {
                            client
                                .probe_proxy_delay(&tag, &test_url, 5000)
                                .await
                                .map_err(|e| e.to_string())
                        } else if !is_running {
                            Err("代理未运行，无法执行 HTTP 204 测速".to_string())
                        } else if single_target {
                            probe_http204_via_socks5(&proxy_url, &test_url, Duration::from_secs(5))
                                .await
                        } else {
                            Err("当前内核不支持多节点独立 URL 测速，请使用 TCPing 或切换至 sing-box/Mihomo".to_string())
                        };
                        match delay_res {
                            Ok(ms) => coreflow_ir::ProbeResult {
                                node_id: Some(node_id),
                                chain_id: None,
                                tcping_ms: None,
                                http204_ms: Some(ms),
                                error: None,
                                checked_at: chrono::Utc::now(),
                            },
                            Err(e) => coreflow_ir::ProbeResult {
                                node_id: Some(node_id),
                                chain_id: None,
                                tcping_ms: None,
                                http204_ms: None,
                                error: Some(e),
                                checked_at: chrono::Utc::now(),
                            },
                        }
                    }
                });
                let results = futures::future::join_all(tasks).await;
                IpcResult::Ok {
                    data: IpcResponseData::ProbeResults(results),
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
                let client = self.telemetry_client.lock().clone();
                if let Some(c) = client {
                    let _ = c.close_connection(&connection_id).await;
                }
                IpcResult::Ok {
                    data: IpcResponseData::Ack,
                }
            }
            IpcRequest::ConnCloseAll => {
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
                    let status = tokio::task::spawn_blocking(move || guard.status())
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
            IpcRequest::IpIntelCheck { mixed_port } => match probe_ip_intel(mixed_port).await {
                Ok(raw) => {
                    let intranet_ips = if raw.intranet_ips.is_empty() {
                        tokio::task::spawn_blocking(|| detect_network_environment().intranet_ips())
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
            },
            IpcRequest::SubscriptionFetch {
                url,
                user_agent,
                group_name,
                import_mode,
                pipeline,
            } => {
                let proxy_port = {
                    let st = self.status.lock();
                    if st.state == ProxyRunState::Running && st.mixed_port > 0 {
                        Some(st.mixed_port)
                    } else {
                        None
                    }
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
                let use_dynamic = target_core == CoreKind::Xray
                    || matches!(
                        bundle.runtime.engine_mode,
                        EngineMode::NeAppProxy | EngineMode::WinDivert
                    );
                let opts = CompileOptions {
                    outbound_interface: primary_iface,
                    use_dynamic_inbound_mapping: use_dynamic,
                    dynamic_port_base: 24000,
                    resolved_bundle_paths,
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
                let state_dir = self.state_dir.clone();
                let ca_res = tokio::task::spawn_blocking(move || {
                    ensure_or_generate_mitm_ca(&state_dir, regenerate)
                })
                .await;
                match ca_res {
                    Ok(Ok(ca)) => {
                        let captured_requests: Vec<CapturedHttpEntry> = self
                            .http_capture
                            .recent(100)
                            .into_iter()
                            .map(|item| {
                                let request_headers = if let Some(app) = item.client_app {
                                    vec![("X-Client-App".to_string(), app)]
                                } else {
                                    Vec::new()
                                };
                                let request_body_preview = if item.req_bytes > 0 {
                                    format!("{} B", item.req_bytes)
                                } else {
                                    String::new()
                                };
                                let response_body_preview = if item.resp_bytes > 0 {
                                    format!("{} B", item.resp_bytes)
                                } else {
                                    String::new()
                                };
                                CapturedHttpEntry {
                                    id: item.id,
                                    method: item.method,
                                    url: item.url,
                                    host: item.host,
                                    status_code: item.status_code,
                                    content_type: item.content_type,
                                    request_headers,
                                    response_headers: Vec::new(),
                                    request_body_preview,
                                    response_body_preview,
                                    duration_ms: item.latency_ms,
                                    timestamp: item.timestamp,
                                }
                            })
                            .collect();

                        IpcResult::Ok {
                            data: IpcResponseData::MitmCaInfo(MitmCaInfo {
                                cert_pem_path: ca.cert_pem_path.to_string_lossy().into_owned(),
                                cert_fingerprint: ca.cert_fingerprint_sha256,
                                trust_command: ca.trust_command,
                                captured_requests,
                            }),
                        }
                    }
                    Ok(Err(err)) => IpcResult::Err {
                        code: "MITM_CA_FAILED".to_string(),
                        message: err,
                    },
                    Err(err) => IpcResult::Err {
                        code: "MITM_CA_FAILED".to_string(),
                        message: format!("生成 MITM CA 任务失败: {err}"),
                    },
                }
            }
            IpcRequest::RefreshRuleProviders {
                mut providers,
                mirror_prefix,
            } => {
                let rulesets_dir = self.work_dir.join("rulesets");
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
                    if st.state == ProxyRunState::Running && st.mixed_port > 0 {
                        Some(st.mixed_port)
                    } else {
                        None
                    }
                };

                for provider in &mut providers {
                    if !provider.enabled || provider.url.trim().is_empty() {
                        continue;
                    }
                    let Some(ext) = normalize_ruleset_format(&provider.format, &provider.url) else {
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
                let info = check_app_update(
                    &current_version,
                    mirror_prefix.as_deref(),
                    proxy_port,
                )
                .await;
                IpcResult::Ok {
                    data: IpcResponseData::AppUpdateInfo(info),
                }
            }
        }
    }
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
    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        // Socket is connectable by local GUI users while enforcing strict peer UID checks on accept.
        let mode = if unsafe { libc::geteuid() == 0 } {
            0o666
        } else {
            0o600
        };
        let _ = fs::set_permissions(socket_path, fs::Permissions::from_mode(mode));
    }

    tracing::info!("CoreFlow IPC server listening on {}", socket_path.display());

    let conn_sem = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));

    loop {
        let (stream, _) = listener.accept().await?;
        if let Err(reason) = verify_macos_peer(&stream) {
            tracing::warn!("Rejected unauthorized IPC connection: {reason}");
            continue;
        }
        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            tracing::warn!("Rejected IPC connection: concurrent client limit ({MAX_IPC_CONNECTIONS}) reached");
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
    use tokio::net::windows::named_pipe::ServerOptions;

    let pipe_name = pipe_path.to_string_lossy().into_owned();
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    *runtime.ipc_token.lock() = Some(token.clone());
    let _ = write_file_atomic_0600(&runtime.run_dir, "ipc.token", token.as_bytes());

    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&pipe_name)?;

    tracing::info!("CoreFlow Windows Named Pipe IPC listening on {pipe_name}");
    let conn_sem = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));

    loop {
        server.connect().await?;
        let connected = server;
        server = ServerOptions::new()
            .reject_remote_clients(true)
            .create(&pipe_name)?;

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

/// Verifies local Unix peer credentials (`LOCAL_PEERCRED` / `LOCAL_PEERPID` on macOS):
/// - Non-root daemon: only allows exact same UID (`peer_uid == my_uid`).
/// - Root LaunchDaemon: fails closed unless peer is `uid == 0` OR on macOS the active `/dev/console`
///   user running a verified CoreFlow client executable (plus Security framework validation when signed).
#[cfg(unix)]
fn verify_macos_peer(stream: &UnixStream) -> Result<(), String> {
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
        if let Some(pid) = cred.pid() {
            verify_macos_peer_process(pid)?;
        } else {
            return Err("安全拒绝：无法获取对端 PID".to_string());
        }
        tracing::debug!(
            peer_uid = peer_uid,
            peer_pid = ?cred.pid(),
            "Authorized macOS console user IPC peer"
        );
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    {
        Err(format!(
            "安全拒绝：root 守护进程仅允许 root 对端连接 (peer_uid={peer_uid})"
        ))
    }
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
    let p = Path::new(&path_str);
    let fname = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_coreflow_client = matches!(fname, "coreflow-gui" | "coreflow-service" | "CoreFlow");
    if !is_coreflow_client {
        return Err(format!(
            "安全拒绝：对端进程 ({fname}) 不是受信任的 CoreFlow 客户端"
        ));
    }

    // In Release builds, also verify the peer's code signature via Security.framework if signed.
    #[cfg(not(debug_assertions))]
    {
        verify_macos_peer_codesign(pid)?;
    }

    Ok(())
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
fn verify_macos_peer_codesign(pid: i32) -> Result<(), String> {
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
        fn SecCodeCheckValidity(code: *const c_void, flags: u32, requirement: *const c_void) -> i32;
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
        fn CFRelease(cf: *const c_void);
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
    }
    const K_CF_NUMBER_SINT32_TYPE: isize = 3;

    unsafe {
        let cf_pid = CFNumberCreate(
            ptr::null(),
            K_CF_NUMBER_SINT32_TYPE,
            (&pid as *const i32) as *const c_void,
        );
        if cf_pid.is_null() {
            return Err("无法创建 CFNumber(pid)".to_string());
        }
        let keys = [kSecGuestAttributePid];
        let vals = [cf_pid];
        let attrs = CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            vals.as_ptr(),
            1,
            &kCFTypeDictionaryKeyCallBacks as *const c_void,
            &kCFTypeDictionaryValueCallBacks as *const c_void,
        );
        CFRelease(cf_pid);
        if attrs.is_null() {
            return Err("无法创建 SecCode 属性字典".to_string());
        }
        let mut guest: *const c_void = ptr::null();
        let copy_status = SecCodeCopyGuestWithAttributes(ptr::null(), attrs, 0, &mut guest);
        CFRelease(attrs);
        if copy_status != 0 || guest.is_null() {
            return Err(format!(
                "安全拒绝：无法获取对端代码签名对象 (OSStatus={copy_status})"
            ));
        }
        let valid_status = SecCodeCheckValidity(guest, 0, ptr::null());
        CFRelease(guest);
        if valid_status != 0 {
            return Err(format!(
                "安全拒绝：对端客户端代码签名校验失败 (OSStatus={valid_status})"
            ));
        }
    }
    Ok(())
}

async fn handle_client_connection<S>(
    stream: S,
    runtime: Arc<ServiceRuntime>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let codec = LengthDelimitedCodec::builder()
        .max_frame_length(MAX_IPC_FRAME_BYTES)
        .new_codec();
    let framed = Framed::new(stream, codec);
    let (mut sink, mut source) = framed.split::<tokio_util::bytes::Bytes>();

    let (out_tx, mut out_rx) = mpsc::channel::<IpcFrame>(128);
    let mut events_rx = runtime.events_tx.subscribe();
    let authed = Arc::new(AtomicBool::new(runtime.ipc_token.lock().is_none()));

    // Forward frames to socket writer
    let writer = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if let Ok(bytes) = serde_json::to_vec(&frame)
                && sink.send(tokio_util::bytes::Bytes::from(bytes)).await.is_err() {
                    break;
                }
        }
    });

    // Forward broadcast telemetry/state events to authenticated clients (resilient to transient broadcast lag!)
    let ev_tx = out_tx.clone();
    let ev_authed = Arc::clone(&authed);
    let event_pusher = tokio::spawn(async move {
        loop {
            match events_rx.recv().await {
                Ok(ev) => {
                    if !ev_authed.load(Ordering::Acquire) {
                        continue;
                    }
                    if ev_tx.send(IpcFrame::Event { event: ev }).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::debug!("IPC client event stream lagged by {skipped} events; continuing");
                    continue;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    let req_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_REQUESTS_PER_CONN));

    while let Some(item) = source.next().await {
        let bytes = item?;
        let frame: IpcFrame = match serde_json::from_slice(&bytes) {
            Ok(f) => f,
            Err(err) => {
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
                let _ = out_tx
                    .send(IpcFrame::Response {
                        request_id,
                        result: IpcResult::Err {
                            code: "UNAUTHORIZED".to_string(),
                            message: "请先完成 IPC AuthHello 鉴权握手".to_string(),
                        },
                    })
                    .await;
                continue;
            }
            if is_hello {
                let result = runtime.handle_request(payload).await;
                if matches!(result, IpcResult::Ok { .. }) {
                    authed.store(true, Ordering::Release);
                }
                let _ = out_tx
                    .send(IpcFrame::Response { request_id, result })
                    .await;
                continue;
            }

            let Ok(permit) = Arc::clone(&req_sem).acquire_owned().await else {
                break;
            };
            let rt = Arc::clone(&runtime);
            let tx = out_tx.clone();
            tokio::spawn(async move {
                let _req_permit = permit;
                let result = rt.handle_request(payload).await;
                let _ = tx
                    .send(IpcFrame::Response { request_id, result })
                    .await;
            });
        }
    }

    event_pusher.abort();
    writer.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use coreflow_ir::{CoreKind, UnifiedIrBundle, parse_share_link};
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

        // Wait briefly for listener bind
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
                result: IpcResult::Ok { data: IpcResponseData::Hello(caps) },
            } => {
                assert_eq!(request_id, req_id);
                assert_eq!(caps.protocol_version, IPC_PROTOCOL_VERSION);
                assert_eq!(caps.platform, std::env::consts::OS);
            }
            other => panic!("unexpected hello response: {other:?}"),
        }

        // 2. CompatCheck over live UDS
        let hy2 = parse_share_link("hysteria2://pw@vps.example.com:443?sni=vps.example.com#HY2").unwrap();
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
                result: IpcResult::Ok { data: IpcResponseData::Compat(diags) },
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

        // 3. MitmStatusOrGenerateCa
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
                #[cfg(target_os = "macos")]
                assert!(info.trust_command.contains("security add-trusted-cert"));
                #[cfg(target_os = "windows")]
                assert!(info.trust_command.contains("certutil -addstore"));
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                assert!(!info.trust_command.is_empty());
                assert_eq!(info.captured_requests.len(), 1);
                assert_eq!(info.captured_requests[0].host, "api.openai.com");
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

        // Unauthenticated request before AuthHello must fail with UNAUTHORIZED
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

        // Valid AuthHello with ipc.token must succeed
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
