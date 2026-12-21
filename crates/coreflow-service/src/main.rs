mod core_manager;
mod ipc_auth;
mod ipc_server;
mod js_sandbox;
mod launchd;
mod macos_events;
mod network_guard;
mod platform;
#[cfg(windows)]
mod windows_service_host;

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser;
use coreflow_adapter::SidecarManager;
#[cfg(unix)]
use coreflow_ir::DEFAULT_MACOS_SOCKET_PATH;
#[cfg(windows)]
use coreflow_ir::DEFAULT_WINDOWS_PIPE_NAME;
use tokio::sync::Notify;
use tracing_subscriber::EnvFilter;

use crate::ipc_server::{ServiceRuntime, run_ipc_server};
use crate::network_guard::NetworkGuard;
use crate::platform::{default_privileged_base_dir, is_privileged_process, raise_fd_limits};

#[derive(Debug, Parser)]
#[command(
    name = "coreflow-service",
    version,
    about = "CoreFlow 跨平台守护服务（LaunchDaemon / systemd / Windows Service / Fail-Safe 网络守卫 / 多内核托管）"
)]
struct Cli {
    /// IPC 监听端点（Unix Domain Socket 路径或 Windows Named Pipe 名称）
    #[arg(long)]
    socket: Option<PathBuf>,

    /// 守护服务状态与内核资产根目录
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// 紧急恢复宿主机网络（拆除残余路由、还原 DNS 与系统代理快照）后退出
    #[arg(long)]
    recover_network: bool,

    /// 注册并启动 macOS LaunchDaemon（需 sudo root 权限）
    #[arg(long)]
    install_launchd: bool,

    /// 卸载 macOS LaunchDaemon（需 sudo root 权限）
    #[arg(long)]
    uninstall_launchd: bool,

    /// 注册并启动 Linux systemd 守护服务（需 root / pkexec 权限）
    #[arg(long)]
    install_systemd: bool,

    /// 卸载 Linux systemd 守护服务（需 root / pkexec 权限）
    #[arg(long)]
    uninstall_systemd: bool,

    /// 注册并启动 Windows SCM 系统服务（需管理员权限）
    #[arg(long)]
    install_service: bool,

    /// 卸载 Windows SCM 系统服务（需管理员权限）
    #[arg(long)]
    uninstall_service: bool,

    /// 与 --install-service 搭配：允许连接守护服务的桌面用户 SID（可重复传入）
    #[arg(long = "authorized-sid", value_name = "SID")]
    authorized_sids: Vec<String>,

    /// 由 Windows 服务控制管理器 (SCM) 拉起时使用的内部参数
    #[arg(long, hide = true)]
    windows_service: bool,
}

impl Cli {
    #[cfg_attr(not(windows), allow(dead_code))]
    fn windows_service_defaults() -> Self {
        Self {
            socket: None,
            data_dir: None,
            recover_network: false,
            install_launchd: false,
            uninstall_launchd: false,
            install_systemd: false,
            uninstall_systemd: false,
            install_service: false,
            uninstall_service: false,
            authorized_sids: Vec::new(),
            windows_service: true,
        }
    }
}

fn default_base_dir() -> PathBuf {
    if is_privileged_process() {
        default_privileged_base_dir()
    } else {
        dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("CoreFlow")
            .join("service")
    }
}

fn default_socket_path(base_dir: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        if is_privileged_process() {
            PathBuf::from(DEFAULT_MACOS_SOCKET_PATH)
        } else {
            base_dir.join("run").join("service.sock")
        }
    }
    #[cfg(windows)]
    {
        let _ = base_dir;
        if is_privileged_process() {
            PathBuf::from(DEFAULT_WINDOWS_PIPE_NAME)
        } else {
            PathBuf::from(coreflow_ir::winsec::windows_user_pipe_name())
        }
    }
}

/// Acquires an exclusive non-blocking instance lock (`flock(LOCK_EX | LOCK_NB)` on Unix,
/// `share_mode(0)` exclusive file handle on Windows) BEFORE sweeping stale PIDs, touching
/// `network_snapshot.json`, or binding IPC endpoints.
fn acquire_instance_lock(state_dir: &Path) -> anyhow::Result<File> {
    fs::create_dir_all(state_dir)?;
    let lock_path = state_dir.join(".service.lock");
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)?;
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            anyhow::bail!(coreflow_ir::trf!(
                "已有另一 coreflow-service 实例持有锁 ({})，拒绝重复启动",
                "Another coreflow-service instance holds the lock ({}); refusing to start twice",
                lock_path.display()
            ));
        }
        f
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(&lock_path)
            .map_err(|e| {
                anyhow::anyhow!(coreflow_ir::trf!(
                    "已有另一 coreflow-service 实例持有排他锁 ({}): {e}",
                    "Another coreflow-service instance holds the exclusive lock ({}): {e}",
                    lock_path.display()
                ))
            })?
    };
    Ok(file)
}

fn main() -> anyhow::Result<()> {
    // The JS sandbox child must not touch tracing, instance locks, sockets or network snapshots.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == js_sandbox::SANDBOX_FLAG)
    {
        std::process::exit(js_sandbox::run_sandbox_child());
    }

    raise_fd_limits();
    // CLI output follows the terminal locale; a connected client switches it via `AuthHello`.
    if let Some(locale) = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|var| std::env::var(var).ok().filter(|v| !v.is_empty()))
    {
        coreflow_ir::i18n::set_message_lang_code(&locale);
    }
    let cli = Cli::parse();

    #[cfg(windows)]
    if cli.windows_service {
        return windows_service_host::run_dispatcher();
    }

    let runs_daemon = !(cli.install_launchd
        || cli.uninstall_launchd
        || cli.install_systemd
        || cli.uninstall_systemd
        || cli.install_service
        || cli.uninstall_service
        || cli.recover_network);
    // A root LaunchDaemon has no console: keep tracing in a size-capped log instead of the
    // unbounded launchd StandardOutPath file.
    let log_file = (cfg!(target_os = "macos") && runs_daemon && is_privileged_process())
        .then(|| PathBuf::from("/Library/Logs/CoreFlow/service.log"));
    init_tracing(log_file);
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(cli, None))
}

/// Initializes tracing to stdout, or to `log_file` (size-rotated) when the process has no console,
/// such as a Windows service or a macOS LaunchDaemon.
pub(crate) fn init_tracing(log_file: Option<PathBuf>) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match log_file.and_then(|path| RotatingLog::open(path, 8 * 1024 * 1024).ok()) {
        Some(log) => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(log)
                .try_init();
        }
        None => {
            let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
        }
    }
}

/// Append-only log file that rotates to `<name>.1` once it exceeds `max_bytes`.
struct RotatingLog {
    path: PathBuf,
    max_bytes: u64,
    state: std::sync::Mutex<(File, u64)>,
}

impl RotatingLog {
    fn open(path: PathBuf, max_bytes: u64) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = Self::open_file(&path)?;
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            max_bytes,
            state: std::sync::Mutex::new((file, len)),
        })
    }

    fn open_file(path: &Path) -> std::io::Result<File> {
        let mut opts = fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o640).custom_flags(libc::O_NOFOLLOW);
        }
        opts.open(path)
    }

    fn rotated_path(&self) -> PathBuf {
        let mut name = self.path.file_name().unwrap_or_default().to_os_string();
        name.push(".1");
        self.path.with_file_name(name)
    }
}

impl std::io::Write for &RotatingLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.1 + buf.len() as u64 > self.max_bytes {
            let _ = fs::rename(&self.path, self.rotated_path());
            if let Ok(file) = RotatingLog::open_file(&self.path) {
                *state = (file, 0);
            }
        }
        let written = state.0.write(buf)?;
        state.1 += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
            .flush()
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RotatingLog {
    type Writer = &'a RotatingLog;

    fn make_writer(&'a self) -> Self::Writer {
        self
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn service_log_path() -> PathBuf {
    default_privileged_base_dir()
        .join("state")
        .join("logs")
        .join("service.log")
}

async fn wait_external_shutdown(notify: Option<Arc<Notify>>) {
    match notify {
        Some(n) => n.notified().await,
        None => std::future::pending::<()>().await,
    }
}

pub(crate) async fn run(cli: Cli, external_shutdown: Option<Arc<Notify>>) -> anyhow::Result<()> {
    if cli.install_launchd {
        let exe = std::env::current_exe()?;
        launchd::install_launchd_daemon(&exe)?;
        println!(
            "{}",
            coreflow_ir::i18n::tr(
                "CoreFlow macOS LaunchDaemon 已成功安装并启动。",
                "CoreFlow macOS LaunchDaemon installed and started."
            )
        );
        return Ok(());
    }
    if cli.uninstall_launchd {
        launchd::uninstall_launchd_daemon()?;
        println!(
            "{}",
            coreflow_ir::i18n::tr(
                "CoreFlow macOS LaunchDaemon 已卸载。",
                "CoreFlow macOS LaunchDaemon uninstalled."
            )
        );
        return Ok(());
    }
    if cli.install_systemd {
        let exe = std::env::current_exe()?;
        platform::install_systemd_service(&exe)?;
        println!(
            "{}",
            coreflow_ir::i18n::tr(
                "CoreFlow Linux systemd 守护服务已成功安装并启动。",
                "CoreFlow Linux systemd service installed and started."
            )
        );
        return Ok(());
    }
    if cli.uninstall_systemd {
        platform::uninstall_systemd_service()?;
        println!(
            "{}",
            coreflow_ir::i18n::tr(
                "CoreFlow Linux systemd 守护服务已卸载。",
                "CoreFlow Linux systemd service uninstalled."
            )
        );
        return Ok(());
    }
    if cli.install_service {
        let exe = std::env::current_exe()?;
        platform::install_windows_service(&exe, &cli.authorized_sids)?;
        println!(
            "{}",
            coreflow_ir::i18n::tr(
                "CoreFlow Windows 系统服务已成功安装并启动。",
                "CoreFlow Windows service installed and started."
            )
        );
        return Ok(());
    }
    if cli.uninstall_service {
        platform::uninstall_windows_service()?;
        println!(
            "{}",
            coreflow_ir::i18n::tr(
                "CoreFlow Windows 系统服务已卸载。",
                "CoreFlow Windows service uninstalled."
            )
        );
        return Ok(());
    }

    let base_dir = cli.data_dir.unwrap_or_else(default_base_dir);
    #[cfg(windows)]
    if is_privileged_process() {
        platform::harden_windows_service_dirs(&base_dir)?;
    }
    let state_dir = base_dir.join("state");

    if cli.recover_network {
        SidecarManager::sweep_stale_orphan_async(&state_dir.join("core.pid")).await;
        let guard = NetworkGuard::new(&state_dir);
        let recovered = guard.recover_from_snapshot()?;
        if recovered {
            println!(
                "{}",
                coreflow_ir::i18n::tr(
                    "已从原子快照恢复宿主机 DNS、路由与系统代理状态。",
                    "Restored host DNS, routes and system proxy from the atomic snapshot."
                )
            );
        } else {
            println!(
                "{}",
                coreflow_ir::i18n::tr(
                    "未检测到脏快照，已执行安全代理清理。",
                    "No dirty snapshot found; performed a safe proxy cleanup."
                )
            );
        }
        return Ok(());
    }

    // Hold exclusive instance lock before sweeping PIDs or binding the IPC endpoint.
    let _instance_lock = acquire_instance_lock(&state_dir)?;

    // Boot-time Fail-Safe sweep: clean stale orphan Sidecar & dirty network snapshot from prior hard crash
    SidecarManager::sweep_stale_orphan_async(&state_dir.join("core.pid")).await;
    let boot_guard = NetworkGuard::new(&state_dir);
    if boot_guard.has_dirty_snapshot() {
        tracing::warn!("Detected dirty network snapshot on startup, running Fail-Safe recovery");
        if let Err(err) = boot_guard.recover_from_snapshot() {
            tracing::error!("Startup Fail-Safe recovery error: {err}");
        }
    }

    if is_privileged_process() {
        js_sandbox::install_for_privileged_daemon();
    }

    let socket_path = cli.socket.unwrap_or_else(|| default_socket_path(&base_dir));
    let runtime = ServiceRuntime::new(base_dir);
    let ipc_shutdown_notify = runtime.shutdown_notify();

    let rt_shutdown = runtime.clone();
    #[cfg(unix)]
    let sock_cleanup = socket_path.clone();

    let mut server_err: Option<anyhow::Error> = None;
    tokio::select! {
        res = run_ipc_server(&socket_path, runtime.clone()) => {
            if let Err(err) = res {
                tracing::error!("IPC server stopped with error: {err}");
                server_err = Some(err);
            }
        }
        _ = shutdown_signal() => {
            tracing::info!("Received OS shutdown signal, stopping proxy and restoring host network");
        }
        _ = ipc_shutdown_notify.notified() => {
            tracing::info!("Received unprivileged DaemonShutdown IPC request, exiting cleanly");
        }
        _ = wait_external_shutdown(external_shutdown) => {
            tracing::info!("Received service manager stop request, stopping proxy and restoring host network");
        }
    }

    let _ = rt_shutdown.stop_proxy_internal().await;
    #[cfg(unix)]
    if let Ok(meta) = fs::symlink_metadata(&sock_cleanup)
        && !meta.file_type().is_symlink()
    {
        let _ = fs::remove_file(&sock_cleanup);
    }

    if let Some(err) = server_err {
        return Err(err);
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_acquire_instance_lock_prevents_second_instance() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let _lock1 = acquire_instance_lock(&state_dir).expect("first instance lock should succeed");
        let err = acquire_instance_lock(&state_dir).expect_err("second instance lock must fail");
        assert!(err.to_string().contains("持有"));
    }
}
