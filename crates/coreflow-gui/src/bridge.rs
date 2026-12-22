use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::Utc;
#[cfg(unix)]
use coreflow_ir::DEFAULT_MACOS_SOCKET_PATH;
#[cfg(windows)]
use coreflow_ir::DEFAULT_WINDOWS_PIPE_NAME;
use coreflow_ir::{
    AppUpdateStatus, AuditSnapshot, ChainId, CompiledConfigPreview, CoreBinary, CoreFlowStore,
    CoreKind, EncryptedBackupFile, EngineMode, FetchedSubscription, GroupId,
    HANDLED_BY_CLIENT_CODE, IPC_PROTOCOL_VERSION, InstalledAppInfo, IpIntelReport, IpcEvent,
    IpcFrame, IpcRequest, IpcResponseData, IpcResult, MAX_IPC_FRAME_BYTES, MAX_PROXY_PROVIDERS,
    MitmCaInfo, NetworkGuardStatus, NodeId, OutboundTarget, ProbeResult, RuleProvider,
    RunningProcessInfo, ServiceCapabilities, ServiceStatus, SubId, SubStorePipeline,
    SubscriptionImportMode, UnifiedIrBundle, WebDavConfig, WebDavSyncDirection, WebDavSyncResult,
    apply_substore_pipeline, finalize_subscription, normalize_ruleset_format,
    parse_subscription_payload, parse_subscription_topology, sanitize_ruleset_stem,
    select_first_usable_node,
};
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub enum GuiCommand {
    BootstrapScan,
    ScanInstalledApps,
    ScanRunningProcesses,
    SetLaunchAtLogin(bool),
    ReloadCustomThemes,
    ExportTextFile {
        path: PathBuf,
        content: String,
        private_mode: bool,
        success_prefix: String,
    },
    ExportLocalBackup {
        bundle: Box<UnifiedIrBundle>,
        password: Zeroizing<String>,
    },
    RestoreLocalBackup {
        password: Zeroizing<String>,
        custom_path: String,
    },
    WebDavUploadBundle {
        bundle: Box<UnifiedIrBundle>,
        config: WebDavConfig,
        backup_password: Zeroizing<String>,
    },
    WebDavDecryptDownloaded {
        payload_json: String,
        backup_password: Zeroizing<String>,
    },
    StartProxy {
        bundle_gen: u64,
        bundle: Box<UnifiedIrBundle>,
    },
    ReloadProxy {
        bundle_gen: u64,
        bundle: Box<UnifiedIrBundle>,
    },
    ReloadProxyImmediate {
        bundle_gen: u64,
        bundle: Box<UnifiedIrBundle>,
    },
    SelectProxyGroup {
        bundle_gen: u64,
        group_id: GroupId,
        target: OutboundTarget,
        bundle: Option<Box<UnifiedIrBundle>>,
        fallback_bundle: Box<UnifiedIrBundle>,
    },
    StopProxy,
    ShutdownForQuit {
        stop_proxy: bool,
        shutdown_user_daemon: bool,
        ack: flume::Sender<()>,
    },
    RefreshStatus,
    ProbeTcping(Vec<(NodeId, String, u16)>),
    ProbeUrlTest {
        bundle: Option<Box<UnifiedIrBundle>>,
        node_ids: Vec<NodeId>,
        chain_ids: Vec<ChainId>,
        tcping_targets: Vec<(NodeId, String, u16)>,
        test_url: String,
    },
    ListCores,
    DownloadCore {
        kind: CoreKind,
        mirror_prefix: Option<String>,
    },
    CloseConnection(String),
    CloseAllConnections,
    NetworkRecover,
    IpIntelCheck {
        mixed_port: u16,
    },
    SubscriptionFetch {
        sub_id: Option<SubId>,
        url: String,
        user_agent: String,
        group_name: String,
        import_mode: SubscriptionImportMode,
        pipeline: Box<SubStorePipeline>,
    },
    WebDavSync {
        direction: WebDavSyncDirection,
        config: WebDavConfig,
        payload_json: Option<String>,
    },
    PreviewCompiledConfig {
        bundle: Box<UnifiedIrBundle>,
        target_core: CoreKind,
    },
    RequestAuditSnapshot,
    /// Capture status plus any legacy root CA left by older releases (never generates one).
    MitmCaptureStatus,
    MitmCaptureToggle {
        enabled: bool,
    },
    RefreshRuleProviders {
        providers: Vec<RuleProvider>,
        mirror_prefix: Option<String>,
    },
    CheckAppUpdate {
        current_version: String,
        mirror_prefix: Option<String>,
    },
    SetupPrivilegedDaemon {
        install: bool,
    },
    SubscribeTelemetry {
        enable_logs: bool,
        enable_connections: bool,
        enable_traffic: bool,
    },
    /// Language for daemon-produced messages (`zh-CN` / `en-US`).
    SetMessageLanguage(String),
}

#[derive(Debug, Clone)]
pub enum BridgeMessage {
    BootstrapReady {
        installed_apps: Vec<InstalledAppInfo>,
        local_cores: Vec<CoreBinary>,
        audit_env: AuditSnapshot,
    },
    InstalledAppsScanned(Vec<InstalledAppInfo>),
    RunningProcessesScanned(Vec<RunningProcessInfo>),
    LaunchAtLoginUpdated {
        enabled: bool,
        result: Result<String, String>,
    },
    CustomThemesLoaded(Vec<(String, Vec<String>)>),
    BundleRestored {
        bundle: Box<UnifiedIrBundle>,
        notice: String,
    },
    Connected(ServiceCapabilities),
    Disconnected(String),
    StatusUpdated(ServiceStatus),
    ProxyConfigApplied {
        bundle_gen: u64,
        status: ServiceStatus,
    },
    ProxyConfigFailed {
        code: String,
        message: String,
    },
    CoresUpdated(Vec<CoreBinary>),
    CoreInstalled(CoreBinary),
    ProbeResults(Vec<ProbeResult>),
    NetworkGuardUpdated(NetworkGuardStatus),
    IpIntelUpdated(IpIntelReport),
    IpIntelFailed(String),
    SubscriptionFetched {
        sub_id: Option<SubId>,
        group_name: String,
        url: String,
        fetched: FetchedSubscription,
    },
    SubscriptionFetchFailed {
        sub_id: Option<SubId>,
        message: String,
    },
    WebDavSynced {
        direction: WebDavSyncDirection,
        result: WebDavSyncResult,
    },
    WebDavFailed(String),
    ConfigPreviewLoaded(CompiledConfigPreview),
    AuditSnapshotUpdated(AuditSnapshot),
    MitmCaUpdated(MitmCaInfo),
    ProvidersUpdated(Vec<RuleProvider>),
    AppUpdateChecked(AppUpdateStatus),
    Event(IpcEvent),
    Notice {
        message: String,
        is_error: bool,
    },
}

#[derive(Clone)]
pub struct IpcBridgeHandle {
    cmd_tx: flume::Sender<GuiCommand>,
    pub msg_rx: flume::Receiver<BridgeMessage>,
    user_daemon_autostarted: Arc<AtomicBool>,
}

impl IpcBridgeHandle {
    pub fn spawn() -> Self {
        let (cmd_tx, cmd_rx) = flume::unbounded::<GuiCommand>();
        let (msg_tx, msg_rx) = flume::unbounded::<BridgeMessage>();
        let user_daemon_autostarted = Arc::new(AtomicBool::new(false));
        let autostarted_flag = user_daemon_autostarted.clone();

        std::thread::Builder::new()
            .name("coreflow-ipc-bridge".to_string())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("failed to build tokio bridge runtime");
                rt.block_on(bridge_loop(cmd_rx, msg_tx, autostarted_flag));
            })
            .expect("failed to spawn coreflow-ipc-bridge thread");

        Self {
            cmd_tx,
            msg_rx,
            user_daemon_autostarted,
        }
    }

    pub fn send(&self, cmd: GuiCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn was_user_daemon_autostarted(&self) -> bool {
        self.user_daemon_autostarted.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn new_for_test() -> (
        Self,
        flume::Receiver<GuiCommand>,
        flume::Sender<BridgeMessage>,
    ) {
        let (cmd_tx, cmd_rx) = flume::unbounded::<GuiCommand>();
        let (msg_tx, msg_rx) = flume::unbounded::<BridgeMessage>();
        (
            Self {
                cmd_tx,
                msg_rx,
                user_daemon_autostarted: Arc::new(AtomicBool::new(false)),
            },
            cmd_rx,
            msg_tx,
        )
    }
}

pub fn discover_local_cores_offline() -> Vec<CoreBinary> {
    let mut out = Vec::new();
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        dirs.push(exe_dir.join("cores"));
        if let Some(contents) = exe_dir.parent() {
            dirs.push(contents.join("Resources/cores"));
        }
    }
    dirs.extend([
        PathBuf::from("/Applications/CoreFlow.app/Contents/Resources/cores"),
        PathBuf::from("/opt/coreflow/cores"),
        CoreFlowStore::default_data_dir().join("cores"),
        CoreFlowStore::default_data_dir().join("service/cores"),
        PathBuf::from("/Library/Application Support/CoreFlow/cores"),
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ]);
    for kind in CoreKind::all() {
        let bin_name = if cfg!(target_os = "windows") {
            format!("{}.exe", kind.binary_name())
        } else {
            kind.binary_name().to_string()
        };
        for dir in &dirs {
            let p = dir.join(&bin_name);
            if p.is_file() {
                out.push(CoreBinary {
                    id: Uuid::now_v7(),
                    kind,
                    version: "本地已发现".to_string(),
                    arch: CoreBinary::current_arch().to_string(),
                    binary_path: p.to_string_lossy().into_owned(),
                    sha256: String::new(),
                    is_active: true,
                    installed_at: Utc::now(),
                });
                break;
            }
        }
    }
    out
}

/// Discovers cached local rule-set files inside `CoreFlowStore::default_data_dir()/rulesets`
/// keyed by both sanitized stem and matching `RuleProvider.name` for offline compilation previews.
pub fn discover_offline_ruleset_paths(providers: &[RuleProvider]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let dir = CoreFlowStore::default_data_dir().join("rulesets");
    let Ok(entries) = fs::read_dir(&dir) else {
        return map;
    };
    let mut by_stem: HashMap<String, String> = HashMap::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            let clean = sanitize_ruleset_stem(stem);
            let path_str = path.to_string_lossy().into_owned();
            by_stem.insert(stem.to_string(), path_str.clone());
            by_stem.insert(clean.clone(), path_str.clone());
            map.insert(stem.to_string(), path_str.clone());
            map.insert(clean, path_str);
        }
    }
    for p in providers {
        let stem = p.sanitized_stem();
        if let Some(found) = by_stem.get(&stem) {
            map.insert(p.name.trim().to_string(), found.clone());
        }
    }
    map
}

/// Builds offline `CompileOptions` for GUI configuration previews, matching the daemon's
/// physical interface and host IPv6 capability detection (`disable_ipv6`).
pub fn build_offline_preview_compile_options(
    bundle: &UnifiedIrBundle,
    target_core: CoreKind,
) -> coreflow_adapter::CompileOptions {
    let local_ruleset_paths = discover_offline_ruleset_paths(&bundle.rule_providers);
    let tun_enabled = bundle.runtime.tun_enabled;
    let engine_mode = bundle.runtime.engine_mode;
    let use_dynamic = target_core == CoreKind::Xray
        || (tun_enabled
            && ((engine_mode == EngineMode::UtunSplit && target_core == CoreKind::Xray)
                || engine_mode == EngineMode::WinDivert))
        || engine_mode == EngineMode::NeAppProxy;
    let primary_iface = coreflow_divert::macos::detect_network_environment().primary_interface;
    let disable_ipv6 = !coreflow_divert::host_has_usable_ipv6(primary_iface.as_deref());
    coreflow_adapter::CompileOptions {
        outbound_interface: primary_iface,
        local_ruleset_paths,
        use_dynamic_inbound_mapping: use_dynamic,
        disable_ipv6,
        ..coreflow_adapter::CompileOptions::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonEndpointKind {
    Privileged,
    User,
}

#[cfg(unix)]
fn candidate_socket_paths(skip_privileged: bool) -> Vec<(PathBuf, DaemonEndpointKind)> {
    let mut paths = Vec::new();
    if !skip_privileged {
        paths.push((
            PathBuf::from(DEFAULT_MACOS_SOCKET_PATH),
            DaemonEndpointKind::Privileged,
        ));
        paths.push((
            PathBuf::from("/run/coreflow/service.sock"),
            DaemonEndpointKind::Privileged,
        ));
    }
    if let Some(data_dir) = dirs::data_dir() {
        paths.push((
            data_dir.join("CoreFlow/service/run/service.sock"),
            DaemonEndpointKind::User,
        ));
    }
    paths
}

#[cfg(unix)]
fn privileged_endpoint_present() -> bool {
    Path::new(DEFAULT_MACOS_SOCKET_PATH).exists()
        || Path::new("/run/coreflow/service.sock").exists()
}

#[cfg(unix)]
async fn connect_daemon(
    skip_privileged: bool,
    allow_user: bool,
) -> Option<(UnixStream, Option<String>, DaemonEndpointKind)> {
    for (path, kind) in candidate_socket_paths(skip_privileged) {
        if !allow_user && kind == DaemonEndpointKind::User {
            continue;
        }
        if path.exists()
            && let Ok(stream) = UnixStream::connect(&path).await
        {
            return Some((stream, None, kind));
        }
    }
    None
}

#[cfg(windows)]
fn read_nonempty_token_file(path: &Path) -> Option<String> {
    for _ in 0..5 {
        if let Ok(raw) = fs::read_to_string(path) {
            let tok = raw.trim().to_string();
            if !tok.is_empty() {
                return Some(tok);
            }
        }
        if !path.exists() {
            return None;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    None
}

#[cfg(windows)]
fn read_windows_privileged_ipc_token() -> Option<String> {
    let pd = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let base = pd.join("CoreFlow");
    read_nonempty_token_file(&base.join("run").join("ipc.token"))
        .or_else(|| read_nonempty_token_file(&base.join("service").join("run").join("ipc.token")))
}

#[cfg(windows)]
fn read_windows_user_ipc_token() -> Option<String> {
    let data_dir = dirs::data_dir()?;
    read_nonempty_token_file(
        &data_dir
            .join("CoreFlow")
            .join("service")
            .join("run")
            .join("ipc.token"),
    )
}

/// Checks whether a Win32 (`C:\Program Files\CoreFlow\coreflow-service.exe`) or NT kernel device
/// (`\Device\HarddiskVolume3\Program Files\CoreFlow\coreflow-service.exe`) image path points to
/// the installed Windows service binary (never under `Users`, `AppData`, or `Temp`).
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn windows_service_image_matches(image: &str, program_files_dirs: &[&str]) -> bool {
    let clean = coreflow_ir::strip_windows_verbatim_prefix_str(image.trim())
        .replace('/', "\\")
        .to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    for pf in program_files_dirs {
        let pf_norm = coreflow_ir::strip_windows_verbatim_prefix_str(pf.trim())
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if !pf_norm.is_empty() && clean == format!(r"{pf_norm}\coreflow\coreflow-service.exe") {
            return true;
        }
    }
    if let Some(after_dev) = clean.strip_prefix(r"\device\harddiskvolume")
        && let Some((vol_num, rest)) = after_dev.split_once('\\')
        && !vol_num.is_empty()
        && vol_num.bytes().all(|b| b.is_ascii_digit())
    {
        return rest == r"program files\coreflow\coreflow-service.exe"
            || rest == r"program files (x86)\coreflow\coreflow-service.exe";
    }
    false
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsPipeServer {
    CurrentUser,
    PrivilegedService,
}

/// Identifies whether a Windows Named Pipe is served by this user's own sidecar or by the
/// registered `CoreFlowService` (`LocalSystem`). Uses SCM (`QueryServiceStatusEx`) first so
/// standard / UAC-filtered non-elevated desktop users do not fail with `ERROR_ACCESS_DENIED` on
/// `OpenProcess` against a `LocalSystem` PID.
#[cfg(windows)]
fn windows_pipe_server_kind(
    client: &tokio::net::windows::named_pipe::NamedPipeClient,
) -> Option<WindowsPipeServer> {
    use coreflow_ir::{WINDOWS_SCM_SERVICE_NAME, winsec};
    use std::os::windows::io::AsRawHandle;

    let pid = winsec::named_pipe_server_pid(client.as_raw_handle())?;
    let server_sid = winsec::process_user_sid(pid);
    if server_sid.is_some() && server_sid == winsec::current_process_user_sid() {
        return Some(WindowsPipeServer::CurrentUser);
    }
    if winsec::scm_service_running_pid(WINDOWS_SCM_SERVICE_NAME) == Some(pid) {
        return Some(WindowsPipeServer::PrivilegedService);
    }
    if winsec::process_session_id(pid) != Some(0) {
        return None;
    }
    let image = winsec::kernel_process_image_path(pid)?;
    let pf_vals: Vec<String> = ["ProgramW6432", "ProgramFiles"]
        .iter()
        .filter_map(|var| std::env::var(var).ok())
        .collect();
    let pf_refs: Vec<&str> = if pf_vals.is_empty() {
        vec![r"C:\Program Files"]
    } else {
        pf_vals.iter().map(String::as_str).collect()
    };
    windows_service_image_matches(&image, &pf_refs).then_some(WindowsPipeServer::PrivilegedService)
}

#[cfg(windows)]
async fn open_windows_pipe_with_retries(
    pipe_name: &str,
) -> Option<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    for _ in 0..8 {
        match ClientOptions::new().open(pipe_name) {
            Ok(client) => return Some(client),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(_) => return None,
        }
    }
    None
}

#[cfg(windows)]
fn privileged_endpoint_present() -> bool {
    coreflow_ir::winsec::scm_service_running_pid(coreflow_ir::WINDOWS_SCM_SERVICE_NAME).is_some()
}

#[cfg(windows)]
async fn connect_daemon(
    skip_privileged: bool,
    allow_user: bool,
) -> Option<(
    tokio::net::windows::named_pipe::NamedPipeClient,
    Option<String>,
    DaemonEndpointKind,
)> {
    if !skip_privileged
        && let Some(client) = open_windows_pipe_with_retries(DEFAULT_WINDOWS_PIPE_NAME).await
    {
        match windows_pipe_server_kind(&client) {
            Some(WindowsPipeServer::PrivilegedService) => {
                return Some((
                    client,
                    read_windows_privileged_ipc_token(),
                    DaemonEndpointKind::Privileged,
                ));
            }
            Some(WindowsPipeServer::CurrentUser) if allow_user => {
                let tok = read_windows_privileged_ipc_token().or_else(read_windows_user_ipc_token);
                return Some((client, tok, DaemonEndpointKind::User));
            }
            Some(WindowsPipeServer::CurrentUser) => {}
            None => {
                tracing::warn!("Refusing a CoreFlow pipe served by an untrusted process");
            }
        }
    }

    if !allow_user {
        return None;
    }

    let user_pipe = coreflow_ir::winsec::windows_user_pipe_name();
    if let Some(client) = open_windows_pipe_with_retries(&user_pipe).await {
        if windows_pipe_server_kind(&client) == Some(WindowsPipeServer::CurrentUser) {
            return Some((
                client,
                read_windows_user_ipc_token(),
                DaemonEndpointKind::User,
            ));
        }
        tracing::warn!("Refusing a user-mode CoreFlow pipe served by another account");
    }
    None
}

/// Outcome of an offline wait slice in `bridge_loop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfflineWait {
    /// Timer expired normally; proceed with normal backoff reconnect.
    Continue,
    /// Privileged daemon setup completed; clear any blocklist and reconnect immediately.
    ReconnectNow,
    /// GUI command channel closed; terminate bridge loop.
    Shutdown,
}

/// Serves commands offline for `wait` unless interrupted by `reconnect_rx` or channel shutdown.
async fn serve_offline_for(
    wait: Duration,
    cmd_rx: &flume::Receiver<GuiCommand>,
    msg_tx: &flume::Sender<BridgeMessage>,
    reconnect_rx: &mut mpsc::Receiver<()>,
    reconnect_tx: &mpsc::Sender<()>,
    setup_in_flight: &Arc<AtomicBool>,
) -> OfflineWait {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return OfflineWait::Continue;
        }
        tokio::select! {
            reconn = reconnect_rx.recv() => {
                if reconn.is_some() {
                    return OfflineWait::ReconnectNow;
                }
            }
            recv_res = tokio::time::timeout(remaining, cmd_rx.recv_async()) => {
                match recv_res {
                    Ok(Ok(cmd)) => {
                        let tx = msg_tx.clone();
                        let reconn_tx = reconnect_tx.clone();
                        let in_flight = Arc::clone(setup_in_flight);
                        tokio::spawn(async move {
                            handle_offline_command_with_setup(cmd, &tx, &reconn_tx, &in_flight).await;
                        });
                    }
                    Ok(Err(_)) => return OfflineWait::Shutdown,
                    Err(_) => return OfflineWait::Continue,
                }
            }
        }
    }
}

async fn bridge_loop(
    cmd_rx: flume::Receiver<GuiCommand>,
    msg_tx: flume::Sender<BridgeMessage>,
    user_daemon_autostarted: Arc<AtomicBool>,
) {
    let mut backoff_secs = 1u64;
    let mut autostart_attempted = false;
    let mut was_disconnected = false;
    // When a running privileged daemon refuses this client (`CLIENT_NOT_AUTHORIZED`, version
    // mismatch, or rebuilt binary), NEVER spawn a conflicting second user-mode `coreflow-service`
    // while the root service may still own TUN / SystemProxy / ports. Instead stay offline and
    // instruct the user to re-authorize the privileged service.
    let mut privileged_rejected_until: Option<tokio::time::Instant> = None;
    let mut privileged_auth_rejected = false;
    let (reconnect_tx, mut reconnect_rx) = mpsc::channel::<()>(4);
    let setup_in_flight = Arc::new(AtomicBool::new(false));

    loop {
        if cmd_rx.is_disconnected() || msg_tx.is_disconnected() {
            break;
        }
        if reconnect_rx.try_recv().is_ok() {
            while reconnect_rx.try_recv().is_ok() {}
            autostart_attempted = false;
            privileged_rejected_until = None;
            privileged_auth_rejected = false;
            backoff_secs = 1;
        }
        if privileged_auth_rejected && !privileged_endpoint_present() {
            // Privileged service was uninstalled externally; allow user-mode fallback again.
            privileged_auth_rejected = false;
            privileged_rejected_until = None;
            autostart_attempted = false;
        }
        let skip_privileged =
            privileged_rejected_until.is_some_and(|until| tokio::time::Instant::now() < until);
        let allow_user = !privileged_auth_rejected;

        let mut connection = connect_daemon(skip_privileged, allow_user).await;
        if connection.is_none()
            && allow_user
            && !autostart_attempted
            && !setup_in_flight.load(Ordering::Relaxed)
        {
            autostart_attempted = true;
            let started =
                tokio::task::spawn_blocking(crate::macos_integration::try_autostart_user_daemon)
                    .await
                    .unwrap_or(false);
            if started {
                user_daemon_autostarted.store(true, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(450)).await;
                connection = connect_daemon(skip_privileged, allow_user).await;
            }
        }

        let Some((stream, dev_token, endpoint_kind)) = connection else {
            if !was_disconnected {
                was_disconnected = true;
                let _ = msg_tx.send(BridgeMessage::Disconnected(
                    coreflow_ir::i18n::tr(
                        "守护服务未运行（离线编辑模式：可执行配置编辑、链接导入、配置编译预览与测速）",
                        "The service is not running (offline mode: configuration editing, link import, compile preview and latency tests remain available)",
                    )
                    .to_string(),
                ));
            }
            // Responsive offline wait: dispatch commands immediately without waiting for backoff sleep.
            match serve_offline_for(
                Duration::from_secs(backoff_secs),
                &cmd_rx,
                &msg_tx,
                &mut reconnect_rx,
                &reconnect_tx,
                &setup_in_flight,
            )
            .await
            {
                OfflineWait::Shutdown => return,
                OfflineWait::ReconnectNow => {
                    autostart_attempted = false;
                    privileged_rejected_until = None;
                    privileged_auth_rejected = false;
                    backoff_secs = 1;
                    continue;
                }
                OfflineWait::Continue => {}
            }
            backoff_secs = (backoff_secs + 1).min(5);
            continue;
        };

        backoff_secs = 1;
        was_disconnected = false;
        if endpoint_kind == DaemonEndpointKind::Privileged {
            privileged_auth_rejected = false;
            privileged_rejected_until = None;
        }
        match run_connected_session(
            stream,
            dev_token,
            &cmd_rx,
            &msg_tx,
            &mut reconnect_rx,
            &reconnect_tx,
            &setup_in_flight,
            &user_daemon_autostarted,
        )
        .await
        {
            Ok(SessionExit::Shutdown) => break,
            Ok(SessionExit::Reconnect) => {
                // Allow auto-starting user-mode daemon right after uninstalling privileged daemon,
                // and retry a freshly (re)installed privileged daemon immediately.
                autostart_attempted = false;
                privileged_rejected_until = None;
                privileged_auth_rejected = false;
            }
            Ok(SessionExit::Rejected(reason)) => {
                let first_rejection = !privileged_auth_rejected;
                if endpoint_kind == DaemonEndpointKind::Privileged {
                    privileged_auth_rejected = true;
                }
                privileged_rejected_until =
                    Some(tokio::time::Instant::now() + Duration::from_secs(15));
                was_disconnected = true;
                let guidance = coreflow_ir::trf!(
                    "{reason}（检测到系统提权守护服务已运行但未授权当前客户端，为避免双守护进程端口/路由冲突已禁止拉起普通用户守护进程；请在「设置」或「总览」重新执行一键授权）",
                    "{reason} (The privileged system service is active and rejected this client; refusing to start a conflicting user-mode daemon — please re-authorize the service in Settings or Dashboard)"
                );
                let _ = msg_tx.send(BridgeMessage::Disconnected(guidance.clone()));
                if first_rejection {
                    let _ = msg_tx.send(BridgeMessage::Notice {
                        message: guidance,
                        is_error: true,
                    });
                }
                continue;
            }
            Err(err) => {
                let _ = msg_tx.send(BridgeMessage::Disconnected(coreflow_ir::trf!(
                    "与守护服务连接断开：{err}",
                    "Lost the connection to the service: {err}"
                )));
                was_disconnected = true;
            }
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
    }
}

enum SessionExit {
    Reconnect,
    Shutdown,
    /// The daemon refused this client (authorization / protocol mismatch).
    Rejected(String),
}

fn current_message_lang_code() -> &'static str {
    match coreflow_ir::i18n::message_lang() {
        coreflow_ir::i18n::MessageLang::En => "en-US",
        coreflow_ir::i18n::MessageLang::Zh => "zh-CN",
    }
}

/// Runs commands that need no privileges in the desktop process even while a daemon is
/// connected (subscriptions, WebDAV, exit-IP checks, update checks, TCPing), using the local proxy
/// port when the core is running.
async fn handle_client_side_command(
    cmd: GuiCommand,
    proxy_port: Option<u16>,
    msg_tx: &flume::Sender<BridgeMessage>,
) {
    match cmd {
        GuiCommand::SubscriptionFetch {
            sub_id,
            url,
            user_agent,
            group_name,
            import_mode,
            pipeline,
        } => {
            fetch_subscription_locally(
                sub_id,
                url,
                user_agent,
                group_name,
                import_mode,
                *pipeline,
                proxy_port,
                msg_tx,
            )
            .await;
        }
        GuiCommand::CheckAppUpdate {
            current_version,
            mirror_prefix,
        } => {
            check_app_update_locally(
                &current_version,
                mirror_prefix.as_deref(),
                proxy_port,
                msg_tx,
            )
            .await;
        }
        GuiCommand::RefreshRuleProviders {
            providers,
            mirror_prefix,
        } => {
            refresh_rule_providers_locally(providers, mirror_prefix, proxy_port, msg_tx).await;
        }
        other => handle_offline_command(other, msg_tx).await,
    }
}

async fn check_app_update_locally(
    current_version: &str,
    mirror_prefix: Option<&str>,
    proxy_port: Option<u16>,
    msg_tx: &flume::Sender<BridgeMessage>,
) {
    match coreflow_adapter::check_app_update(current_version, mirror_prefix, proxy_port).await {
        Ok(status) => {
            let _ = msg_tx.send(BridgeMessage::AppUpdateChecked(status));
        }
        Err(message) => {
            let _ = msg_tx.send(BridgeMessage::Notice {
                message: coreflow_ir::trf!(
                    "检查更新失败：{message}",
                    "Update check failed: {message}"
                ),
                is_error: true,
            });
        }
    }
}

/// Handles commands that are purely local/GUI-side (startup scans, local Argon2id backup crypto,
/// autostart file/registry updates, custom theme reads, and private file exports) off the UI thread.
fn try_spawn_local_worker(
    cmd: GuiCommand,
    msg_tx: &flume::Sender<BridgeMessage>,
) -> Option<GuiCommand> {
    match cmd {
        GuiCommand::BootstrapScan => {
            let tx = msg_tx.clone();
            tokio::spawn(async move {
                let (installed_apps, local_cores, env) = tokio::task::spawn_blocking(|| {
                    (
                        coreflow_divert::macos::scan_installed_apps(),
                        discover_local_cores_offline(),
                        coreflow_divert::macos::detect_network_environment(),
                    )
                })
                .await
                .unwrap_or_default();
                let audit_env = AuditSnapshot {
                    history: Vec::new(),
                    dns_queries: Vec::new(),
                    core_memory_bytes: 0,
                    current_ssid: env.ssid.clone(),
                    is_wifi: env.is_wifi,
                    is_ethernet: env.is_ethernet,
                    intranet_ips: env.intranet_ips(),
                };
                let _ = tx.send(BridgeMessage::BootstrapReady {
                    installed_apps,
                    local_cores,
                    audit_env,
                });
            });
            None
        }
        GuiCommand::ScanInstalledApps => {
            let tx = msg_tx.clone();
            tokio::spawn(async move {
                let apps = tokio::task::spawn_blocking(coreflow_divert::macos::scan_installed_apps)
                    .await
                    .unwrap_or_default();
                let _ = tx.send(BridgeMessage::InstalledAppsScanned(apps));
            });
            None
        }
        GuiCommand::SetLaunchAtLogin(enabled) => {
            let tx = msg_tx.clone();
            tokio::spawn(async move {
                let result = tokio::task::spawn_blocking(move || {
                    crate::macos_integration::set_launch_at_login(enabled)
                        .map(|p| p.display().to_string())
                })
                .await
                .unwrap_or_else(|e| Err(format!("开机自启配置任务异常：{e}")));
                let _ = tx.send(BridgeMessage::LaunchAtLoginUpdated { enabled, result });
            });
            None
        }
        GuiCommand::ReloadCustomThemes => {
            let tx = msg_tx.clone();
            tokio::spawn(async move {
                let files = tokio::task::spawn_blocking(
                    crate::theme_hub::read_custom_theme_files_from_disk,
                )
                .await
                .unwrap_or_default();
                let _ = tx.send(BridgeMessage::CustomThemesLoaded(files));
            });
            None
        }
        GuiCommand::ExportTextFile {
            path,
            content,
            private_mode,
            success_prefix,
        } => {
            let tx = msg_tx.clone();
            tokio::spawn(async move {
                let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
                    if private_mode {
                        write_private_file(&path, content.as_bytes())
                            .map_err(|e| format!("写入文件失败（{}）：{e}", path.display()))?;
                    } else {
                        if let Some(parent) = path.parent() {
                            fs::create_dir_all(parent)
                                .map_err(|e| format!("创建导出目录失败：{e}"))?;
                        }
                        fs::write(&path, content.as_bytes())
                            .map_err(|e| format!("写入导出文件失败（{}）：{e}", path.display()))?;
                    }
                    Ok(format!("{success_prefix}：{}", path.display()))
                })
                .await
                .unwrap_or_else(|e| Err(format!("文件导出任务异常：{e}")));
                match res {
                    Ok(message) => {
                        let _ = tx.send(BridgeMessage::Notice {
                            message,
                            is_error: false,
                        });
                    }
                    Err(message) => {
                        let _ = tx.send(BridgeMessage::Notice {
                            message,
                            is_error: true,
                        });
                    }
                }
            });
            None
        }
        GuiCommand::ExportLocalBackup { bundle, password } => {
            let tx = msg_tx.clone();
            tokio::spawn(async move {
                let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
                    let sealed =
                        EncryptedBackupFile::seal(&bundle, &password).map_err(|e| e.to_string())?;
                    let dir = CoreFlowStore::default_data_dir();
                    fs::create_dir_all(&dir).map_err(|e| format!("创建备份目录失败：{e}"))?;
                    let path = dir.join(format!(
                        "coreflow-backup-{}.cfbak",
                        Utc::now().format("%Y%m%d-%H%M%S")
                    ));
                    let bytes = serde_json::to_vec_pretty(&sealed)
                        .map_err(|e| format!("序列化备份失败：{e}"))?;
                    write_private_file(&path, &bytes)
                        .map_err(|e| format!("写入备份文件失败：{e}"))?;
                    Ok(format!(
                        "已导出 Argon2id + AES-256-GCM 加密备份：{}",
                        path.display()
                    ))
                })
                .await
                .unwrap_or_else(|e| Err(format!("备份导出任务异常：{e}")));
                match res {
                    Ok(message) => {
                        let _ = tx.send(BridgeMessage::Notice {
                            message,
                            is_error: false,
                        });
                    }
                    Err(message) => {
                        let _ = tx.send(BridgeMessage::Notice {
                            message,
                            is_error: true,
                        });
                    }
                }
            });
            None
        }
        GuiCommand::RestoreLocalBackup {
            password,
            custom_path,
        } => {
            let tx = msg_tx.clone();
            tokio::spawn(async move {
                let res = tokio::task::spawn_blocking(
                    move || -> Result<(UnifiedIrBundle, String), String> {
                        let target_path = if !custom_path.trim().is_empty() {
                            PathBuf::from(custom_path.trim())
                        } else {
                            crate::store::find_latest_cfbak_in_data_dir().ok_or_else(|| {
                                format!(
                                    "未在 {} 中找到 coreflow-backup-*.cfbak 文件，请填写备份路径",
                                    CoreFlowStore::default_data_dir().display()
                                )
                            })?
                        };
                        let raw_bytes = fs::read(&target_path).map_err(|e| {
                            format!("读取备份文件失败（{}）：{e}", target_path.display())
                        })?;
                        let sealed: EncryptedBackupFile = serde_json::from_slice(&raw_bytes)
                            .map_err(|e| format!("备份文件结构无效：{e}"))?;
                        let restored = sealed.open(&password).map_err(|e| e.to_string())?;
                        Ok((
                            restored,
                            format!("已成功解密并恢复备份：{}", target_path.display()),
                        ))
                    },
                )
                .await
                .unwrap_or_else(|e| Err(format!("恢复备份任务异常：{e}")));
                match res {
                    Ok((bundle, notice)) => {
                        let _ = tx.send(BridgeMessage::BundleRestored {
                            bundle: Box::new(bundle),
                            notice,
                        });
                    }
                    Err(message) => {
                        let _ = tx.send(BridgeMessage::Notice {
                            message,
                            is_error: true,
                        });
                    }
                }
            });
            None
        }
        GuiCommand::WebDavDecryptDownloaded {
            payload_json,
            backup_password,
        } => {
            let tx = msg_tx.clone();
            tokio::spawn(async move {
                let res =
                    tokio::task::spawn_blocking(move || -> Result<UnifiedIrBundle, String> {
                        let sealed: EncryptedBackupFile = serde_json::from_str(&payload_json)
                            .map_err(|e| format!("远端备份格式无效：{e}"))?;
                        sealed.open(&backup_password).map_err(|e| e.to_string())
                    })
                    .await
                    .unwrap_or_else(|e| Err(format!("解密任务异常：{e}")));
                match res {
                    Ok(bundle) => {
                        let _ = tx.send(BridgeMessage::BundleRestored {
                            bundle: Box::new(bundle),
                            notice: "已从 WebDAV 解密并恢复全量配置".to_string(),
                        });
                    }
                    Err(err) => {
                        let _ = tx.send(BridgeMessage::WebDavFailed(format!(
                            "WebDAV 备份解密失败：{err}"
                        )));
                    }
                }
            });
            None
        }
        other => Some(other),
    }
}

pub fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut f = fs::File::create(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

async fn handle_offline_command(cmd: GuiCommand, msg_tx: &flume::Sender<BridgeMessage>) {
    let Some(cmd) = try_spawn_local_worker(cmd, msg_tx) else {
        return;
    };

    match cmd {
        GuiCommand::ShutdownForQuit { ack, .. } => {
            let _ = ack.send(());
        }
        GuiCommand::ScanRunningProcesses => {
            let procs = tokio::task::spawn_blocking(coreflow_divert::macos::list_running_processes)
                .await
                .unwrap_or_default();
            let _ = msg_tx.send(BridgeMessage::RunningProcessesScanned(procs));
        }
        GuiCommand::ListCores => {
            let cores = tokio::task::spawn_blocking(discover_local_cores_offline)
                .await
                .unwrap_or_default();
            let _ = msg_tx.send(BridgeMessage::CoresUpdated(cores));
        }
        GuiCommand::NetworkRecover => {
            let res = tokio::task::spawn_blocking(|| -> Result<String, String> {
                let bin = crate::macos_integration::resolve_service_executable_path()?;
                let mut cmd = std::process::Command::new(bin);
                cmd.arg("--recover-network");
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    cmd.creation_flags(0x0800_0000);
                }
                let out = cmd
                    .output()
                    .map_err(|e| format!("调用网络恢复命令失败: {e}"))?;
                if out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    Ok(if stdout.is_empty() {
                        "已执行宿主机网络快照还原".to_string()
                    } else {
                        stdout
                    })
                } else {
                    Err(format!(
                        "网络恢复退出失败: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ))
                }
            })
            .await
            .unwrap_or_else(|e| Err(format!("网络恢复任务异常: {e}")));
            match res {
                Ok(message) => {
                    let _ = msg_tx.send(BridgeMessage::Notice {
                        message,
                        is_error: false,
                    });
                }
                Err(message) => {
                    let _ = msg_tx.send(BridgeMessage::Notice {
                        message,
                        is_error: true,
                    });
                }
            }
        }
        GuiCommand::CheckAppUpdate {
            current_version,
            mirror_prefix,
        } => {
            check_app_update_locally(&current_version, mirror_prefix.as_deref(), None, msg_tx)
                .await;
        }
        GuiCommand::WebDavUploadBundle {
            bundle,
            config,
            backup_password,
        } => {
            let sealed_res = tokio::task::spawn_blocking(move || -> Result<String, String> {
                let sealed = EncryptedBackupFile::seal(&bundle, &backup_password)
                    .map_err(|e| e.to_string())?;
                serde_json::to_string_pretty(&sealed)
                    .map_err(|e| format!("序列化加密负载失败：{e}"))
            })
            .await
            .unwrap_or_else(|e| Err(format!("加密备份任务异常：{e}")));
            match sealed_res {
                Ok(body) => {
                    match coreflow_adapter::webdav_upload(
                        &config.url,
                        &config.username,
                        &config.password,
                        &config.remote_path,
                        body.as_bytes(),
                    )
                    .await
                    {
                        Ok(message) => {
                            let _ = msg_tx.send(BridgeMessage::WebDavSynced {
                                direction: WebDavSyncDirection::Upload,
                                result: WebDavSyncResult {
                                    payload_json: None,
                                    message,
                                },
                            });
                        }
                        Err(err) => {
                            let _ = msg_tx.send(BridgeMessage::WebDavFailed(format!(
                                "WebDAV 上传失败：{err}"
                            )));
                        }
                    }
                }
                Err(err) => {
                    let _ = msg_tx.send(BridgeMessage::WebDavFailed(err));
                }
            }
        }
        GuiCommand::ProbeTcping(targets) => {
            let res =
                coreflow_adapter::probe_tcping_batch(targets, 16, Duration::from_secs(3)).await;
            let _ = msg_tx.send(BridgeMessage::ProbeResults(res));
        }
        GuiCommand::PreviewCompiledConfig {
            bundle,
            target_core,
        } => {
            let res = tokio::task::spawn_blocking(move || {
                let opts = build_offline_preview_compile_options(&bundle, target_core);
                coreflow_adapter::compile_bundle(&bundle, target_core, &opts)
            })
            .await;
            match res {
                Ok(Ok(art)) => {
                    let _ =
                        msg_tx.send(BridgeMessage::ConfigPreviewLoaded(CompiledConfigPreview {
                            filename: art.config_filename,
                            content: art.config_content,
                        }));
                }
                Ok(Err(err)) => {
                    let _ = msg_tx.send(BridgeMessage::Notice {
                        message: format!("编译配置失败：{err}"),
                        is_error: true,
                    });
                }
                Err(err) => {
                    let _ = msg_tx.send(BridgeMessage::Notice {
                        message: format!("编译配置任务异常：{err}"),
                        is_error: true,
                    });
                }
            }
        }
        GuiCommand::RequestAuditSnapshot => {
            let env =
                tokio::task::spawn_blocking(coreflow_divert::macos::detect_network_environment)
                    .await
                    .unwrap_or_default();
            let _ = msg_tx.send(BridgeMessage::AuditSnapshotUpdated(AuditSnapshot {
                history: Vec::new(),
                dns_queries: Vec::new(),
                core_memory_bytes: 0,
                current_ssid: env.ssid.clone(),
                is_wifi: env.is_wifi,
                is_ethernet: env.is_ethernet,
                intranet_ips: env.intranet_ips(),
            }));
        }
        GuiCommand::ProbeUrlTest { .. } => {
            let _ = msg_tx.send(BridgeMessage::Notice {
                message: "HTTP 204 真连接测速需要代理运行中".to_string(),
                is_error: true,
            });
        }
        GuiCommand::MitmCaptureToggle { .. } => {
            let _ = msg_tx.send(BridgeMessage::Notice {
                message: "HTTP/HTTPS 调试抓包需要守护服务与代理运行中".to_string(),
                is_error: true,
            });
        }
        GuiCommand::StartProxy { .. }
        | GuiCommand::ReloadProxy { .. }
        | GuiCommand::ReloadProxyImmediate { .. }
        | GuiCommand::StopProxy => {
            let _ = msg_tx.send(BridgeMessage::ProxyConfigFailed {
                code: "DAEMON_OFFLINE".to_string(),
                message: coreflow_ir::i18n::tr(
                    "守护服务 coreflow-service 未启动，请先运行或授权启用守护服务后再启停代理。",
                    "The coreflow-service daemon is not running; start or authorize it first.",
                )
                .to_string(),
            });
        }
        GuiCommand::DownloadCore { .. } => {
            let _ = msg_tx.send(BridgeMessage::Notice {
                message: "在线拉取内核需要守护服务运行中，可点击「一键授权启用守护服务」后重试。"
                    .to_string(),
                is_error: true,
            });
        }
        GuiCommand::SetupPrivilegedDaemon { install } => {
            if install {
                stop_and_retire_any_user_daemon().await;
            }
            let res =
                tokio::task::spawn_blocking(move || setup_privileged_daemon_and_wait(install))
                    .await
                    .unwrap_or_else(|e| {
                        Err(coreflow_ir::trf!(
                            "提权任务异常: {e}",
                            "Privilege elevation task failed: {e}"
                        ))
                    });
            match res {
                Ok(msg) => {
                    let _ = msg_tx.send(BridgeMessage::Notice {
                        message: msg,
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = msg_tx.send(BridgeMessage::Notice {
                        message: err,
                        is_error: true,
                    });
                }
            }
        }
        GuiCommand::IpIntelCheck { mixed_port } => {
            let probe_res = if mixed_port == 0 {
                coreflow_adapter::probe_ip_intel_direct().await
            } else {
                coreflow_adapter::probe_ip_intel(mixed_port).await
            };
            match probe_res {
                Ok(raw) => {
                    let services = raw
                        .services
                        .into_iter()
                        .map(|s| coreflow_ir::ServiceUnlockItem {
                            name: s.name,
                            status: match s.status {
                                coreflow_adapter::RawUnlockStatus::Unlocked => {
                                    coreflow_ir::ServiceUnlockStatus::Unlocked
                                }
                                coreflow_adapter::RawUnlockStatus::Restricted => {
                                    coreflow_ir::ServiceUnlockStatus::Restricted
                                }
                                coreflow_adapter::RawUnlockStatus::Failed => {
                                    coreflow_ir::ServiceUnlockStatus::Failed
                                }
                            },
                            region: s.region,
                            latency_ms: s.latency_ms,
                        })
                        .collect();
                    let intranet_ips = if raw.intranet_ips.is_empty() {
                        tokio::task::spawn_blocking(|| {
                            coreflow_divert::macos::detect_network_environment().intranet_ips()
                        })
                        .await
                        .unwrap_or_default()
                    } else {
                        raw.intranet_ips
                    };
                    let _ = msg_tx.send(BridgeMessage::IpIntelUpdated(IpIntelReport {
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
                    }));
                }
                Err(err) => {
                    let _ = msg_tx.send(BridgeMessage::IpIntelFailed(format!(
                        "出口 IP 检测失败：{err}"
                    )));
                }
            }
        }
        GuiCommand::SubscriptionFetch {
            sub_id,
            url,
            user_agent,
            group_name,
            import_mode,
            pipeline,
        } => {
            fetch_subscription_locally(
                sub_id,
                url,
                user_agent,
                group_name,
                import_mode,
                *pipeline,
                None,
                msg_tx,
            )
            .await;
        }
        GuiCommand::WebDavSync {
            direction,
            config,
            payload_json,
        } => match direction {
            WebDavSyncDirection::Upload => {
                let body = payload_json.unwrap_or_default();
                match coreflow_adapter::webdav_upload(
                    &config.url,
                    &config.username,
                    &config.password,
                    &config.remote_path,
                    body.as_bytes(),
                )
                .await
                {
                    Ok(message) => {
                        let _ = msg_tx.send(BridgeMessage::WebDavSynced {
                            direction,
                            result: WebDavSyncResult {
                                payload_json: None,
                                message,
                            },
                        });
                    }
                    Err(err) => {
                        let _ = msg_tx.send(BridgeMessage::WebDavFailed(format!(
                            "WebDAV 上传失败：{err}"
                        )));
                    }
                }
            }
            WebDavSyncDirection::Download => {
                match coreflow_adapter::webdav_download(
                    &config.url,
                    &config.username,
                    &config.password,
                    &config.remote_path,
                )
                .await
                {
                    Ok(bytes) => match String::from_utf8(bytes) {
                        Ok(text) => {
                            let _ = msg_tx.send(BridgeMessage::WebDavSynced {
                                direction,
                                result: WebDavSyncResult {
                                    payload_json: Some(text),
                                    message: "downloaded".to_string(),
                                },
                            });
                        }
                        Err(err) => {
                            let _ = msg_tx.send(BridgeMessage::WebDavFailed(format!(
                                "WebDAV 远端文件编码无效：{err}"
                            )));
                        }
                    },
                    Err(err) => {
                        let _ = msg_tx.send(BridgeMessage::WebDavFailed(format!(
                            "WebDAV 拉取失败：{err}"
                        )));
                    }
                }
            }
        },
        GuiCommand::MitmCaptureStatus => {
            // `inspect_existing_mitm_ca` appends `mitm/`, resolving to `<data_dir>/CoreFlow/mitm`.
            let dir = CoreFlowStore::default_data_dir();
            let material = tokio::task::spawn_blocking(move || {
                coreflow_adapter::inspect_existing_mitm_ca(&dir)
            })
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
            let _ = msg_tx.send(BridgeMessage::MitmCaUpdated(MitmCaInfo {
                cert_pem_path: material.cert_pem_path.to_string_lossy().into_owned(),
                cert_fingerprint: material.cert_fingerprint_sha256,
                trust_command: material.trust_command,
                untrust_command: material.untrust_command,
                system_trusted: material.system_trusted,
                capture_enabled: false,
                captured_requests: Vec::new(),
            }));
        }
        GuiCommand::RefreshRuleProviders {
            providers,
            mirror_prefix,
        } => {
            refresh_rule_providers_locally(providers, mirror_prefix, None, msg_tx).await;
        }
        _ => {}
    }
}

async fn refresh_rule_providers_locally(
    mut providers: Vec<RuleProvider>,
    mirror_prefix: Option<String>,
    proxy_port: Option<u16>,
    msg_tx: &flume::Sender<BridgeMessage>,
) {
    let dir = CoreFlowStore::default_data_dir().join("rulesets");
    let _ = fs::create_dir_all(&dir);
    let Ok(canon_dir) = fs::canonicalize(&dir) else {
        let _ = msg_tx.send(BridgeMessage::Notice {
            message: coreflow_ir::i18n::tr(
                "创建或解析规则集缓存目录失败",
                "Failed to create or resolve rule-set cache directory",
            )
            .to_string(),
            is_error: true,
        });
        return;
    };
    let mut succeeded = Vec::new();
    let mut last_err = None;
    for p in &mut providers {
        if !p.enabled || p.url.trim().is_empty() {
            continue;
        }
        let Some(ext) = normalize_ruleset_format(&p.format, &p.url) else {
            last_err = Some(coreflow_ir::trf!(
                "规则集「{}」格式不受支持",
                "Rule-set '{}' format is unsupported",
                p.name
            ));
            continue;
        };
        let stem = sanitize_ruleset_stem(&p.name);
        let dest = canon_dir.join(format!("{stem}.{ext}"));
        if dest.parent() != Some(canon_dir.as_path()) {
            last_err = Some(coreflow_ir::trf!(
                "规则集「{}」路径非法",
                "Rule-set '{}' path is invalid",
                p.name
            ));
            continue;
        }
        match coreflow_adapter::download_rule_or_geo_asset_with_mirror(
            &p.url,
            &dest,
            proxy_port,
            mirror_prefix.as_deref(),
        )
        .await
        {
            Ok(_) => {
                p.updated_at = Some(Utc::now());
                succeeded.push(p.clone());
            }
            Err(err) => last_err = Some(err),
        }
    }
    if !succeeded.is_empty() {
        let _ = msg_tx.send(BridgeMessage::ProvidersUpdated(succeeded));
    }
    if let Some(err) = last_err {
        let _ = msg_tx.send(BridgeMessage::Notice {
            message: coreflow_ir::trf!(
                "部分规则集同步失败：{err}",
                "Some rule-sets failed to sync: {err}"
            ),
            is_error: true,
        });
    }
}

async fn fallback_probe_url_test_locally(
    tcping_targets: Vec<(NodeId, String, u16)>,
    node_ids: Vec<NodeId>,
    chain_ids: Vec<ChainId>,
    msg_tx: &flume::Sender<BridgeMessage>,
) {
    let mut out = if !tcping_targets.is_empty() {
        coreflow_adapter::probe_tcping_batch(tcping_targets, 16, Duration::from_secs(3)).await
    } else {
        Vec::new()
    };
    let covered_nodes: std::collections::HashSet<NodeId> =
        out.iter().filter_map(|r| r.node_id).collect();
    let reason = coreflow_ir::i18n::tr(
        "提权守护服务已将探测交由客户端执行（纯 UDP 节点与多跳链路不支持免代理解析 TCP 探测）",
        "Handled by client process (UDP-only nodes and multi-hop chains require core API probing)",
    );
    for nid in node_ids {
        if !covered_nodes.contains(&nid) {
            out.push(ProbeResult::failure(Some(nid), None, reason));
        }
    }
    for cid in chain_ids {
        out.push(ProbeResult::failure(None, Some(cid), reason));
    }
    let _ = msg_tx.send(BridgeMessage::ProbeResults(out));
}

/// Best-effort stop & shutdown of any running unprivileged user-mode daemon before installing
/// or starting the privileged system daemon from an offline/rejected bridge state.
async fn stop_and_retire_any_user_daemon() {
    let Some((stream, dev_token, _)) = connect_daemon(true, true).await else {
        return;
    };
    let codec = LengthDelimitedCodec::builder()
        .max_frame_length(MAX_IPC_FRAME_BYTES)
        .new_codec();
    let mut framed = Framed::new(stream, codec);
    let frames = [
        IpcRequest::AuthHello {
            protocol_version: IPC_PROTOCOL_VERSION,
            client_version: env!("CARGO_PKG_VERSION").to_string(),
            dev_token,
            ui_language: Some(current_message_lang_code().to_string()),
        },
        IpcRequest::ProxyStop,
        IpcRequest::DaemonShutdown,
    ];
    for payload in frames {
        let frame = IpcFrame::Request {
            request_id: Uuid::now_v7(),
            payload,
        };
        if let Ok(bytes) = serde_json::to_vec(&frame) {
            let _ = tokio::time::timeout(
                Duration::from_millis(800),
                framed.send(tokio_util::bytes::Bytes::from(bytes)),
            )
            .await;
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
}

#[allow(clippy::too_many_arguments)]
async fn fetch_subscription_locally(
    sub_id: Option<SubId>,
    url: String,
    user_agent: String,
    group_name: String,
    import_mode: SubscriptionImportMode,
    pipeline: SubStorePipeline,
    proxy_port: Option<u16>,
    msg_tx: &flume::Sender<BridgeMessage>,
) {
    match coreflow_adapter::fetch_remote_subscription(&url, &user_agent, proxy_port).await {
        Ok(raw) => {
            let fetched_res = match import_mode {
                SubscriptionImportMode::FullTopology => {
                    let finalized = match parse_subscription_topology(&raw.body) {
                        Ok(topology) => {
                            // Clash `proxy-providers` referenced through `use:` are fetched here, in
                            // the unprivileged client, with the same SSRF / size protections.
                            let mut payloads: Vec<(String, String)> = Vec::new();
                            for (name, provider_url) in
                                topology.proxy_providers.iter().take(MAX_PROXY_PROVIDERS)
                            {
                                match coreflow_adapter::fetch_remote_subscription(
                                    provider_url,
                                    &user_agent,
                                    proxy_port,
                                )
                                .await
                                {
                                    Ok(body) => payloads.push((name.clone(), body.body)),
                                    Err(err) => tracing::warn!(
                                        "proxy-provider {name} could not be fetched: {err}"
                                    ),
                                }
                            }
                            finalize_subscription(topology, &payloads, &group_name, Some(&pipeline))
                        }
                        Err(err) => Err(err),
                    };
                    finalized.map(|p| FetchedSubscription {
                        nodes: p.nodes,
                        proxy_groups: p.proxy_groups,
                        traffic_rules: p.traffic_rules,
                        rule_providers: p.rule_providers,
                        default_target: p.default_target,
                        chains: p.chains,
                        upload_bytes: raw.upload_bytes,
                        download_bytes: raw.download_bytes,
                        total_bytes: raw.total_bytes,
                        expire_unix: raw.expire_unix,
                    })
                }
                SubscriptionImportMode::NodesOnly => {
                    parse_subscription_payload(&raw.body, &group_name).map(|mut nodes| {
                        if pipeline.enabled {
                            nodes = apply_substore_pipeline(nodes, &pipeline);
                        }
                        let default_target = select_first_usable_node(&nodes);
                        FetchedSubscription {
                            nodes,
                            default_target,
                            upload_bytes: raw.upload_bytes,
                            download_bytes: raw.download_bytes,
                            total_bytes: raw.total_bytes,
                            expire_unix: raw.expire_unix,
                            ..Default::default()
                        }
                    })
                }
            };
            match fetched_res {
                Ok(fetched) => {
                    let _ = msg_tx.send(BridgeMessage::SubscriptionFetched {
                        sub_id,
                        group_name,
                        url,
                        fetched,
                    });
                }
                Err(err) => {
                    let _ = msg_tx.send(BridgeMessage::SubscriptionFetchFailed {
                        sub_id,
                        message: format!("解析订阅内容失败：{err}"),
                    });
                }
            }
        }
        Err(err) => {
            let _ = msg_tx.send(BridgeMessage::SubscriptionFetchFailed {
                sub_id,
                message: format!("拉取远程订阅失败：{err}"),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_connected_session<S>(
    stream: S,
    dev_token: Option<String>,
    cmd_rx: &flume::Receiver<GuiCommand>,
    msg_tx: &flume::Sender<BridgeMessage>,
    reconnect_rx: &mut mpsc::Receiver<()>,
    reconnect_tx: &mpsc::Sender<()>,
    setup_in_flight: &Arc<AtomicBool>,
    user_daemon_autostarted: &Arc<AtomicBool>,
) -> anyhow::Result<SessionExit>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let codec = LengthDelimitedCodec::builder()
        .max_frame_length(MAX_IPC_FRAME_BYTES)
        .new_codec();
    let framed = Framed::new(stream, codec);
    let (mut sink, mut source) = framed.split::<tokio_util::bytes::Bytes>();
    let (out_tx, mut out_rx) = mpsc::channel::<IpcFrame>(64);

    let writer = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if let Ok(bytes) = serde_json::to_vec(&frame)
                && sink
                    .send(tokio_util::bytes::Bytes::from(bytes))
                    .await
                    .is_err()
            {
                break;
            }
        }
    });

    #[allow(dead_code)]
    enum ClientFallbackPayload {
        RefreshProviders {
            providers: Vec<RuleProvider>,
            mirror_prefix: Option<String>,
        },
        ProbeUrlTest {
            tcping_targets: Vec<(NodeId, String, u16)>,
            node_ids: Vec<NodeId>,
            chain_ids: Vec<ChainId>,
        },
    }

    let mut pending_subs: HashMap<Uuid, (Option<SubId>, String, String)> = HashMap::new();
    let mut pending_webdav: HashMap<Uuid, WebDavSyncDirection> = HashMap::new();
    let mut pending_stop_acks: HashMap<Uuid, flume::Sender<()>> = HashMap::new();
    let mut pending_recover_ids: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    let mut pending_apply_gens: HashMap<Uuid, u64> = HashMap::new();
    let mut pending_client_fallbacks: HashMap<Uuid, ClientFallbackPayload> = HashMap::new();
    let mut session_is_privileged = false;
    let mut authenticated = false;
    // Local mixed port of a running core, used to route client-side fetches through the proxy.
    let mut proxy_port: Option<u16> = None;

    // Send handshake + initial queries
    let hello_id = send_req(
        &out_tx,
        IpcRequest::AuthHello {
            protocol_version: IPC_PROTOCOL_VERSION,
            client_version: env!("CARGO_PKG_VERSION").to_string(),
            dev_token,
            ui_language: Some(current_message_lang_code().to_string()),
        },
    )
    .await;
    send_req(&out_tx, IpcRequest::ProxyStatus).await;
    send_req(&out_tx, IpcRequest::CoreList).await;
    send_req(&out_tx, IpcRequest::NetworkStatus).await;
    send_req(&out_tx, IpcRequest::RequestAuditSnapshot).await;
    send_req(&out_tx, IpcRequest::MitmCaptureStatus).await;

    let cmd_rx_async = cmd_rx.clone();
    let mut exit_reason = SessionExit::Reconnect;
    let mut pending_reload: Option<(u64, UnifiedIrBundle)> = None;
    let reload_debounce = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(reload_debounce);

    loop {
        tokio::select! {
            _ = reconnect_rx.recv() => {
                exit_reason = SessionExit::Reconnect;
                break;
            }
            _ = &mut reload_debounce, if pending_reload.is_some() => {
                if let Some((bgen, bundle)) = pending_reload.take() {
                    let req_id = send_req(
                        &out_tx,
                        IpcRequest::ProxyReload {
                            bundle,
                            core_binary_path: None,
                        },
                    )
                    .await;
                    pending_apply_gens.insert(req_id, bgen);
                }
            }
            cmd = cmd_rx_async.recv_async() => {
                let Ok(cmd) = cmd else {
                    exit_reason = SessionExit::Shutdown;
                    break;
                };
                let Some(cmd) = try_spawn_local_worker(cmd, msg_tx) else {
                    continue;
                };
                match cmd {
                    GuiCommand::WebDavUploadBundle { .. }
                    | GuiCommand::WebDavSync { .. }
                    | GuiCommand::SubscriptionFetch { .. }
                    | GuiCommand::IpIntelCheck { .. }
                    | GuiCommand::CheckAppUpdate { .. }
                    | GuiCommand::ProbeTcping(_)
                    | GuiCommand::RefreshRuleProviders { .. } => {
                        let tx = msg_tx.clone();
                        tokio::spawn(async move {
                            handle_client_side_command(cmd, proxy_port, &tx).await;
                        });
                    }
                    GuiCommand::StartProxy { bundle_gen, bundle } => {
                        pending_reload = None;
                        let req_id = send_req(
                            &out_tx,
                            IpcRequest::ProxyStart {
                                bundle: *bundle,
                                core_binary_path: None,
                            },
                        )
                        .await;
                        pending_apply_gens.insert(req_id, bundle_gen);
                    }
                    GuiCommand::ReloadProxy { bundle_gen, bundle } => {
                        pending_reload = Some((bundle_gen, *bundle));
                        reload_debounce
                            .as_mut()
                            .reset(tokio::time::Instant::now() + Duration::from_millis(350));
                    }
                    GuiCommand::ReloadProxyImmediate { bundle_gen, bundle } => {
                        pending_reload = None;
                        let req_id = send_req(
                            &out_tx,
                            IpcRequest::ProxyReload {
                                bundle: *bundle,
                                core_binary_path: None,
                            },
                        )
                        .await;
                        pending_apply_gens.insert(req_id, bundle_gen);
                    }
                    GuiCommand::SelectProxyGroup {
                        bundle_gen,
                        group_id,
                        target,
                        bundle,
                        fallback_bundle,
                    } => {
                        // Clear any armed 350ms reload debounce so older state never overwrites this selection!
                        let effective_bundle = if pending_reload.take().is_some() {
                            Some(*fallback_bundle)
                        } else {
                            bundle.map(|b| *b)
                        };
                        let req_id = send_req(
                            &out_tx,
                            IpcRequest::SelectProxyGroup {
                                group_id,
                                target,
                                bundle: effective_bundle,
                            },
                        )
                        .await;
                        pending_apply_gens.insert(req_id, bundle_gen);
                    }
                    GuiCommand::StopProxy => {
                        pending_reload = None;
                        pending_apply_gens.clear();
                        send_req(&out_tx, IpcRequest::ProxyStop).await;
                    }
                    GuiCommand::ShutdownForQuit {
                        stop_proxy,
                        shutdown_user_daemon,
                        ack,
                    } => {
                        pending_reload = None;
                        pending_apply_gens.clear();
                        if shutdown_user_daemon && !session_is_privileged {
                            let req_id = send_req(&out_tx, IpcRequest::DaemonShutdown).await;
                            pending_stop_acks.insert(req_id, ack);
                        } else if stop_proxy {
                            let req_id = send_req(&out_tx, IpcRequest::ProxyStop).await;
                            pending_stop_acks.insert(req_id, ack);
                        } else {
                            let _ = ack.send(());
                        }
                    }
                    GuiCommand::ScanRunningProcesses => {
                        send_req(&out_tx, IpcRequest::SystemListProcesses).await;
                    }
                    GuiCommand::RefreshStatus => {
                        send_req(&out_tx, IpcRequest::ProxyStatus).await;
                        send_req(&out_tx, IpcRequest::NetworkStatus).await;
                        send_req(&out_tx, IpcRequest::RequestAuditSnapshot).await;
                    }
                    GuiCommand::ProbeUrlTest {
                        bundle,
                        node_ids,
                        chain_ids,
                        tcping_targets,
                        test_url,
                    } => {
                        let req_id = send_req(
                            &out_tx,
                            IpcRequest::ProbeUrlTest {
                                bundle: bundle.map(|b| *b),
                                node_ids: node_ids.clone(),
                                chain_ids: chain_ids.clone(),
                                test_url,
                            },
                        )
                        .await;
                        pending_client_fallbacks.insert(
                            req_id,
                            ClientFallbackPayload::ProbeUrlTest {
                                tcping_targets,
                                node_ids,
                                chain_ids,
                            },
                        );
                    }
                    GuiCommand::ListCores => {
                        send_req(&out_tx, IpcRequest::CoreList).await;
                    }
                    GuiCommand::DownloadCore {
                        kind,
                        mirror_prefix,
                    } => {
                        send_req(
                            &out_tx,
                            IpcRequest::CoreDownload {
                                kind,
                                version: None,
                                mirror_prefix,
                            },
                        )
                        .await;
                    }
                    GuiCommand::CloseConnection(connection_id) => {
                        send_req(&out_tx, IpcRequest::ConnClose { connection_id }).await;
                    }
                    GuiCommand::CloseAllConnections => {
                        send_req(&out_tx, IpcRequest::ConnCloseAll).await;
                    }
                    GuiCommand::NetworkRecover => {
                        let req_id = send_req(&out_tx, IpcRequest::NetworkRecover).await;
                        pending_recover_ids.insert(req_id);
                    }
                    GuiCommand::PreviewCompiledConfig {
                        bundle,
                        target_core,
                    } => {
                        send_req(
                            &out_tx,
                            IpcRequest::PreviewCompiledConfig {
                                bundle: *bundle,
                                target_core,
                            },
                        )
                        .await;
                    }
                    GuiCommand::RequestAuditSnapshot => {
                        send_req(&out_tx, IpcRequest::RequestAuditSnapshot).await;
                    }
                    GuiCommand::MitmCaptureStatus => {
                        send_req(&out_tx, IpcRequest::MitmCaptureStatus).await;
                    }
                    GuiCommand::MitmCaptureToggle { enabled } => {
                        send_req(&out_tx, IpcRequest::MitmCaptureToggle { enabled }).await;
                    }
                    GuiCommand::SetupPrivilegedDaemon { install } => {
                        pending_reload = None;
                        pending_apply_gens.clear();
                        tokio::spawn(switch_privileged_daemon(
                            install,
                            !session_is_privileged,
                            out_tx.clone(),
                            msg_tx.clone(),
                            reconnect_tx.clone(),
                            Arc::clone(setup_in_flight),
                            user_daemon_autostarted.clone(),
                            setup_privileged_daemon_and_wait,
                        ));
                    }
                    GuiCommand::SubscribeTelemetry {
                        enable_logs,
                        enable_connections,
                        enable_traffic,
                    } => {
                        send_req(
                            &out_tx,
                            IpcRequest::SubscribeTelemetry {
                                enable_logs,
                                enable_connections,
                                enable_traffic,
                            },
                        )
                        .await;
                    }
                    GuiCommand::SetMessageLanguage(code) => {
                        send_req(&out_tx, IpcRequest::SetMessageLanguage { code }).await;
                    }
                    GuiCommand::BootstrapScan
                    | GuiCommand::ScanInstalledApps
                    | GuiCommand::SetLaunchAtLogin(_)
                    | GuiCommand::ReloadCustomThemes
                    | GuiCommand::ExportTextFile { .. }
                    | GuiCommand::ExportLocalBackup { .. }
                    | GuiCommand::RestoreLocalBackup { .. }
                    | GuiCommand::WebDavDecryptDownloaded { .. } => {}
                }
            }
            frame_res = source.next() => {
                let Some(item) = frame_res else {
                    if !authenticated {
                        // Older daemons drop unauthorized peers without a response frame.
                        exit_reason = SessionExit::Rejected(
                            coreflow_ir::i18n::tr(
                                "守护服务在握手前断开了连接：当前客户端可能未获授权（应用升级或重新编译后需要在「设置」中重新执行一键授权）",
                                "The service closed the connection before the handshake: this client may not be authorized (re-run the one-click authorization in Settings after an upgrade or rebuild)",
                            )
                            .to_string(),
                        );
                    }
                    break;
                };
                let bytes = item?;
                let frame: IpcFrame = serde_json::from_slice(&bytes)?;
                match frame {
                    IpcFrame::Response { request_id, result } => {
                        if let Some(ack) = pending_stop_acks.remove(&request_id) {
                            let _ = ack.send(());
                        }
                        let was_recover = pending_recover_ids.remove(&request_id);
                        let applied_gen = pending_apply_gens.remove(&request_id);
                        let fallback_payload = pending_client_fallbacks.remove(&request_id);
                        match result {
                            IpcResult::Ok { data } => {
                                if let IpcResponseData::Hello(ref caps) = data {
                                    authenticated = true;
                                    session_is_privileged = caps.is_privileged;
                                    if caps.is_privileged {
                                        user_daemon_autostarted.store(false, Ordering::Relaxed);
                                    }
                                    let client_version = env!("CARGO_PKG_VERSION");
                                    if caps.is_privileged
                                        && !caps.service_version.trim().is_empty()
                                        && caps.service_version.trim_start_matches('v') != client_version
                                    {
                                        let service_version = caps.service_version.as_str();
                                        let _ = msg_tx.send(BridgeMessage::Notice {
                                            message: coreflow_ir::trf!(
                                                "系统守护服务版本 ({service_version}) 与客户端 ({client_version}) 不一致，请在「设置」中重新执行一键授权以升级守护服务",
                                                "The system service version ({service_version}) differs from this client ({client_version}); re-run the one-click authorization in Settings to upgrade it"
                                            ),
                                            is_error: true,
                                        });
                                    }
                                }
                                if let IpcResponseData::Status(ref st) = data {
                                    proxy_port = running_proxy_port(st);
                                    if let Some(bundle_gen) = applied_gen {
                                        let _ = msg_tx.send(BridgeMessage::ProxyConfigApplied {
                                            bundle_gen,
                                            status: st.clone(),
                                        });
                                        continue;
                                    }
                                }
                                dispatch_response(
                                    request_id,
                                    data,
                                    &mut pending_subs,
                                    &mut pending_webdav,
                                    msg_tx,
                                );
                                if was_recover {
                                    let _ = msg_tx.send(BridgeMessage::Notice {
                                        message: "已执行宿主机网络快照还原".to_string(),
                                        is_error: false,
                                    });
                                }
                            }
                            IpcResult::Err { code, message } => {
                                let refused = (request_id.is_nil() && code == "CLIENT_NOT_AUTHORIZED")
                                    || (request_id == hello_id
                                        && (code == "PROTOCOL_MISMATCH" || code == "UNAUTHORIZED"));
                                if refused {
                                    exit_reason = SessionExit::Rejected(message);
                                    break;
                                }
                                if code == HANDLED_BY_CLIENT_CODE
                                    && let Some(payload) = fallback_payload
                                {
                                    let tx = msg_tx.clone();
                                    let port = proxy_port;
                                    tokio::spawn(async move {
                                        match payload {
                                            ClientFallbackPayload::RefreshProviders {
                                                providers,
                                                mirror_prefix,
                                            } => {
                                                refresh_rule_providers_locally(
                                                    providers,
                                                    mirror_prefix,
                                                    port,
                                                    &tx,
                                                )
                                                .await;
                                            }
                                            ClientFallbackPayload::ProbeUrlTest {
                                                tcping_targets,
                                                node_ids,
                                                chain_ids,
                                            } => {
                                                fallback_probe_url_test_locally(
                                                    tcping_targets,
                                                    node_ids,
                                                    chain_ids,
                                                    &tx,
                                                )
                                                .await;
                                            }
                                        }
                                    });
                                    continue;
                                }
                                let failed_sub = pending_subs.remove(&request_id);
                                let was_webdav = pending_webdav.remove(&request_id).is_some();
                                if let Some((sub_id, _, _)) = failed_sub {
                                    let _ = msg_tx.send(BridgeMessage::SubscriptionFetchFailed {
                                        sub_id,
                                        message,
                                    });
                                } else if applied_gen.is_some()
                                    || matches!(
                                        code.as_str(),
                                        "PROXY_START_FAILED"
                                            | "PROXY_RELOAD_FAILED"
                                            | "PROXY_SELECT_FAILED"
                                    )
                                {
                                    send_req(&out_tx, IpcRequest::ProxyStatus).await;
                                    let _ = msg_tx
                                        .send(BridgeMessage::ProxyConfigFailed { code, message });
                                } else if code == "IP_INTEL_FAILED" {
                                    let _ = msg_tx.send(BridgeMessage::IpIntelFailed(message));
                                } else if was_webdav || code.starts_with("WEBDAV_") {
                                    let _ = msg_tx.send(BridgeMessage::WebDavFailed(message));
                                } else {
                                    let _ = msg_tx.send(BridgeMessage::Notice {
                                        message,
                                        is_error: true,
                                    });
                                }
                            }
                        }
                    }
                    IpcFrame::Event { event } => {
                        if let IpcEvent::StateChanged(ref st) = event {
                            proxy_port = running_proxy_port(st);
                        }
                        let _ = msg_tx.send(BridgeMessage::Event(event));
                    }
                    IpcFrame::Request { .. } => {}
                }
            }
        }
    }

    for (_, ack) in pending_stop_acks {
        let _ = ack.send(());
    }
    writer.abort();
    Ok(exit_reason)
}

struct AtomicFlagResetGuard(Arc<AtomicBool>);

impl Drop for AtomicFlagResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

async fn handle_offline_command_with_setup(
    cmd: GuiCommand,
    msg_tx: &flume::Sender<BridgeMessage>,
    reconnect_tx: &mpsc::Sender<()>,
    setup_in_flight: &Arc<AtomicBool>,
) {
    if let GuiCommand::SetupPrivilegedDaemon { install } = cmd {
        setup_in_flight.store(install, Ordering::Relaxed);
        let guard = AtomicFlagResetGuard(Arc::clone(setup_in_flight));
        if install {
            stop_and_retire_any_user_daemon().await;
        }
        let res = tokio::task::spawn_blocking(move || setup_privileged_daemon_and_wait(install))
            .await
            .unwrap_or_else(|e| {
                Err(coreflow_ir::trf!(
                    "提权任务异常: {e}",
                    "Privilege elevation task failed: {e}"
                ))
            });
        drop(guard);
        match res {
            Ok(msg) => {
                let _ = msg_tx.send(BridgeMessage::Notice {
                    message: msg,
                    is_error: false,
                });
                let _ = reconnect_tx.send(()).await;
            }
            Err(err) => {
                let _ = msg_tx.send(BridgeMessage::Notice {
                    message: err,
                    is_error: true,
                });
            }
        }
        return;
    }
    handle_offline_command(cmd, msg_tx).await;
}

/// Runs the elevated (un)install and, after an install, waits up to 4 s for the privileged daemon
/// IPC endpoint and token to become ready.
fn setup_privileged_daemon_and_wait(install: bool) -> Result<String, String> {
    let msg = crate::macos_integration::run_privileged_daemon_setup(install)?;
    #[cfg(unix)]
    if install {
        let root_sock = Path::new(DEFAULT_MACOS_SOCKET_PATH);
        let linux_sock = Path::new("/run/coreflow/service.sock");
        for _ in 0..20 {
            if root_sock.exists() || linux_sock.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    #[cfg(windows)]
    if install {
        for _ in 0..20 {
            let svc_up =
                coreflow_ir::winsec::scm_service_running_pid(coreflow_ir::WINDOWS_SCM_SERVICE_NAME)
                    .is_some();
            if svc_up && read_windows_privileged_ipc_token().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    Ok(msg)
}

/// Elevated install / uninstall of the system daemon, requested from a connected session.
#[allow(clippy::too_many_arguments)]
async fn switch_privileged_daemon(
    install: bool,
    was_unprivileged: bool,
    out_tx: mpsc::Sender<IpcFrame>,
    msg_tx: flume::Sender<BridgeMessage>,
    reconnect_tx: mpsc::Sender<()>,
    setup_in_flight: Arc<AtomicBool>,
    user_daemon_autostarted: Arc<AtomicBool>,
    setup: impl FnOnce(bool) -> Result<String, String> + Send + 'static,
) {
    setup_in_flight.store(install, Ordering::Relaxed);
    let guard = AtomicFlagResetGuard(setup_in_flight);

    // Cleanly stop any active proxy BEFORE both install and uninstall, while keeping any
    // user-mode daemon alive until the elevation prompt actually succeeds.
    let _ = send_req(&out_tx, IpcRequest::ProxyStop).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    let res = tokio::task::spawn_blocking(move || setup(install))
        .await
        .unwrap_or_else(|e| {
            Err(coreflow_ir::trf!(
                "提权任务异常: {e}",
                "Privilege elevation task failed: {e}"
            ))
        });
    drop(guard);

    match res {
        Ok(msg) => {
            if install && was_unprivileged {
                // Retire the user-mode sidecar only after the privileged daemon is installed, and
                // wait for the session writer to close once it exits so `DaemonShutdown` is flushed.
                user_daemon_autostarted.store(false, Ordering::Relaxed);
                let _ = send_req(&out_tx, IpcRequest::DaemonShutdown).await;
                let _ = tokio::time::timeout(Duration::from_secs(2), out_tx.closed()).await;
            }
            let _ = msg_tx.send(BridgeMessage::Notice {
                message: msg,
                is_error: false,
            });
            let _ = reconnect_tx.send(()).await;
        }
        Err(err) => {
            let _ = msg_tx.send(BridgeMessage::Notice {
                message: err,
                is_error: true,
            });
        }
    }
}

fn running_proxy_port(st: &ServiceStatus) -> Option<u16> {
    (st.state == coreflow_ir::ProxyRunState::Running && st.mixed_port > 0).then_some(st.mixed_port)
}

async fn send_req(tx: &mpsc::Sender<IpcFrame>, payload: IpcRequest) -> Uuid {
    let request_id = Uuid::now_v7();
    let _ = tx
        .send(IpcFrame::Request {
            request_id,
            payload,
        })
        .await;
    request_id
}

fn dispatch_response(
    request_id: Uuid,
    data: IpcResponseData,
    pending_subs: &mut HashMap<Uuid, (Option<SubId>, String, String)>,
    pending_webdav: &mut HashMap<Uuid, WebDavSyncDirection>,
    msg_tx: &flume::Sender<BridgeMessage>,
) {
    match data {
        IpcResponseData::Hello(caps) => {
            let _ = msg_tx.send(BridgeMessage::Connected(caps));
        }
        IpcResponseData::Status(st) => {
            let _ = msg_tx.send(BridgeMessage::StatusUpdated(st));
        }
        IpcResponseData::Cores(cores) => {
            let _ = msg_tx.send(BridgeMessage::CoresUpdated(cores));
        }
        IpcResponseData::InstalledCore(bin) => {
            let _ = msg_tx.send(BridgeMessage::CoreInstalled(bin));
        }
        IpcResponseData::Apps(apps) => {
            let _ = msg_tx.send(BridgeMessage::InstalledAppsScanned(apps));
        }
        IpcResponseData::Processes(procs) => {
            let _ = msg_tx.send(BridgeMessage::RunningProcessesScanned(procs));
        }
        IpcResponseData::ProbeResults(res) => {
            let _ = msg_tx.send(BridgeMessage::ProbeResults(res));
        }
        IpcResponseData::NetworkGuard(ng) => {
            let _ = msg_tx.send(BridgeMessage::NetworkGuardUpdated(ng));
        }
        IpcResponseData::IpIntelReport(rep) => {
            let _ = msg_tx.send(BridgeMessage::IpIntelUpdated(rep));
        }
        IpcResponseData::FetchedSubscription(fetched) => {
            let (sub_id, group_name, url) = pending_subs
                .remove(&request_id)
                .unwrap_or_else(|| (None, "远程订阅".to_string(), String::new()));
            let _ = msg_tx.send(BridgeMessage::SubscriptionFetched {
                sub_id,
                group_name,
                url,
                fetched,
            });
        }
        IpcResponseData::WebDavSyncResult(result) => {
            let direction = pending_webdav
                .remove(&request_id)
                .unwrap_or(WebDavSyncDirection::Upload);
            let _ = msg_tx.send(BridgeMessage::WebDavSynced { direction, result });
        }
        IpcResponseData::CompiledConfigPreview(preview) => {
            let _ = msg_tx.send(BridgeMessage::ConfigPreviewLoaded(preview));
        }
        IpcResponseData::AuditSnapshot(snap) => {
            let _ = msg_tx.send(BridgeMessage::AuditSnapshotUpdated(snap));
        }
        IpcResponseData::MitmCaInfo(info) => {
            let _ = msg_tx.send(BridgeMessage::MitmCaUpdated(info));
        }
        IpcResponseData::UpdatedProviders(list) => {
            let _ = msg_tx.send(BridgeMessage::ProvidersUpdated(list));
        }
        IpcResponseData::AppUpdateInfo(status) => {
            let _ = msg_tx.send(BridgeMessage::AppUpdateChecked(status));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain_requests(rx: &mut mpsc::Receiver<IpcFrame>) -> Vec<String> {
        let mut methods = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            if let IpcFrame::Request { payload, .. } = frame {
                let json = serde_json::to_value(&payload).unwrap();
                methods.push(json["method"].as_str().unwrap().to_string());
            }
        }
        methods
    }

    /// The user-mode daemon has to serve the session while the authorization dialog is open:
    /// retiring it earlier ends the session, the bridge respawns it, and the reconnect that should
    /// move the client onto the privileged daemon reaches a session that no longer exists.
    #[tokio::test]
    async fn test_privileged_install_retires_user_daemon_only_after_setup_succeeds() {
        let (out_tx, out_rx) = mpsc::channel::<IpcFrame>(8);
        let out_rx = Arc::new(tokio::sync::Mutex::new(out_rx));
        let (msg_tx, msg_rx) = flume::unbounded();
        let (reconnect_tx, mut reconnect_rx) = mpsc::channel::<()>(2);
        let autostarted = Arc::new(AtomicBool::new(true));
        let setup_in_flight = Arc::new(AtomicBool::new(false));
        let (before_tx, before_rx) = flume::bounded(1);

        let rx_in_setup = Arc::clone(&out_rx);
        let in_flight_check = Arc::clone(&setup_in_flight);
        let task = tokio::spawn(switch_privileged_daemon(
            true,
            true,
            out_tx,
            msg_tx,
            reconnect_tx,
            Arc::clone(&setup_in_flight),
            Arc::clone(&autostarted),
            move |install| {
                assert!(install);
                assert!(in_flight_check.load(Ordering::Relaxed));
                let _ = before_tx.send(drain_requests(&mut rx_in_setup.blocking_lock()));
                Ok("installed".to_string())
            },
        ));

        let before_setup = before_rx.recv_async().await.unwrap();
        assert_eq!(before_setup, ["proxy_stop"]);
        assert!(reconnect_rx.try_recv().is_err());

        // The daemon acts on the shutdown request and its exit closes the session.
        let mut rx = out_rx.lock().await;
        let frame = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap();
        assert!(matches!(
            frame,
            Some(IpcFrame::Request {
                payload: IpcRequest::DaemonShutdown,
                ..
            })
        ));
        rx.close();
        drop(rx);

        task.await.unwrap();
        assert!(!setup_in_flight.load(Ordering::Relaxed));
        assert!(!autostarted.load(Ordering::Relaxed));
        assert!(reconnect_rx.try_recv().is_ok());
        assert!(matches!(
            msg_rx.try_recv(),
            Ok(BridgeMessage::Notice {
                is_error: false,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn test_cancelled_privileged_install_keeps_the_user_daemon() {
        let (out_tx, mut out_rx) = mpsc::channel::<IpcFrame>(8);
        let (msg_tx, msg_rx) = flume::unbounded();
        let (reconnect_tx, mut reconnect_rx) = mpsc::channel::<()>(2);
        let setup_in_flight = Arc::new(AtomicBool::new(false));
        let autostarted = Arc::new(AtomicBool::new(true));

        switch_privileged_daemon(
            true,
            true,
            out_tx,
            msg_tx,
            reconnect_tx,
            Arc::clone(&setup_in_flight),
            Arc::clone(&autostarted),
            |_| Err("已取消管理员授权".to_string()),
        )
        .await;

        assert_eq!(drain_requests(&mut out_rx), ["proxy_stop"]);
        assert!(!setup_in_flight.load(Ordering::Relaxed));
        assert!(reconnect_rx.try_recv().is_err());
        assert!(autostarted.load(Ordering::Relaxed));
        assert!(matches!(
            msg_rx.try_recv(),
            Ok(BridgeMessage::Notice { is_error: true, .. })
        ));
    }

    #[tokio::test]
    async fn test_privileged_reinstall_from_privileged_session_skips_daemon_shutdown() {
        let (out_tx, mut out_rx) = mpsc::channel::<IpcFrame>(8);
        let (msg_tx, msg_rx) = flume::unbounded();
        let (reconnect_tx, mut reconnect_rx) = mpsc::channel::<()>(2);
        let setup_in_flight = Arc::new(AtomicBool::new(false));
        let autostarted = Arc::new(AtomicBool::new(false));

        switch_privileged_daemon(
            true,
            false,
            out_tx,
            msg_tx,
            reconnect_tx,
            Arc::clone(&setup_in_flight),
            Arc::clone(&autostarted),
            |install| {
                assert!(install);
                Ok("upgraded".to_string())
            },
        )
        .await;

        assert_eq!(drain_requests(&mut out_rx), ["proxy_stop"]);
        assert!(!setup_in_flight.load(Ordering::Relaxed));
        assert!(reconnect_rx.try_recv().is_ok());
        assert!(matches!(
            msg_rx.try_recv(),
            Ok(BridgeMessage::Notice {
                is_error: false,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn test_serve_offline_for_wakes_immediately_on_reconnect_signal() {
        let (_cmd_tx, cmd_rx) = flume::unbounded::<GuiCommand>();
        let (msg_tx, _msg_rx) = flume::unbounded::<BridgeMessage>();
        let (reconnect_tx, mut reconnect_rx) = mpsc::channel::<()>(2);
        let setup_in_flight = Arc::new(AtomicBool::new(false));

        reconnect_tx.send(()).await.unwrap();
        let started = tokio::time::Instant::now();
        let outcome = serve_offline_for(
            Duration::from_secs(30),
            &cmd_rx,
            &msg_tx,
            &mut reconnect_rx,
            &reconnect_tx,
            &setup_in_flight,
        )
        .await;
        assert_eq!(outcome, OfflineWait::ReconnectNow);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn test_windows_service_image_matcher_accepts_win32_and_nt_device_paths() {
        let pfs = [r"C:\Program Files", r"D:\Program Files"];
        assert!(windows_service_image_matches(
            r"C:\Program Files\CoreFlow\coreflow-service.exe",
            &pfs
        ));
        assert!(windows_service_image_matches(
            r"\\?\D:\Program Files\CoreFlow\coreflow-service.exe",
            &pfs
        ));
        assert!(windows_service_image_matches(
            r"\Device\HarddiskVolume3\Program Files\CoreFlow\coreflow-service.exe",
            &pfs
        ));
        assert!(!windows_service_image_matches(
            r"C:\Users\alice\AppData\Local\Programs\CoreFlow\coreflow-service.exe",
            &pfs
        ));
        assert!(!windows_service_image_matches(
            r"\Device\HarddiskVolume3\Users\alice\Program Files\CoreFlow\coreflow-service.exe",
            &pfs
        ));
    }

    #[test]
    fn test_build_offline_preview_compile_options_wires_disable_ipv6() {
        let mut bundle = UnifiedIrBundle::default();
        bundle.runtime.engine_mode = EngineMode::UtunSplit;
        bundle.runtime.tun_enabled = true;
        let opts = build_offline_preview_compile_options(&bundle, CoreKind::SingBox);
        let expected_disable =
            !coreflow_divert::host_has_usable_ipv6(opts.outbound_interface.as_deref());
        assert_eq!(opts.disable_ipv6, expected_disable);
    }
}
