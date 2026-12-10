mod core_manager;
mod ipc_server;
mod launchd;
mod macos_events;
mod network_guard;

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use clap::Parser;
use coreflow_adapter::SidecarManager;
#[cfg(unix)]
use coreflow_ir::DEFAULT_MACOS_SOCKET_PATH;
#[cfg(windows)]
use coreflow_ir::DEFAULT_WINDOWS_PIPE_NAME;
use tracing_subscriber::EnvFilter;

use crate::ipc_server::{ServiceRuntime, run_ipc_server};
use crate::network_guard::NetworkGuard;

#[derive(Debug, Parser)]
#[command(
    name = "coreflow-service",
    version,
    about = "CoreFlow 提权守护服务（macOS 优先：LaunchDaemon / Fail-Safe 网络守卫 / 多内核托管）"
)]
struct Cli {
    /// Unix Domain Socket 监听路径（root 默认 /var/run/coreflow/service.sock，普通用户默认用户数据目录）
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
}

fn is_root_user() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn default_base_dir() -> PathBuf {
    if is_root_user() {
        PathBuf::from("/Library/Application Support/CoreFlow")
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
        if is_root_user() {
            PathBuf::from(DEFAULT_MACOS_SOCKET_PATH)
        } else {
            base_dir.join("run").join("service.sock")
        }
    }
    #[cfg(windows)]
    {
        let _ = base_dir;
        PathBuf::from(DEFAULT_WINDOWS_PIPE_NAME)
    }
}

/// Acquires an exclusive non-blocking advisory lock so two `coreflow-service` instances never
/// race to unlink and rebind the same Unix domain socket.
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
            .open(&lock_path)?;
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            anyhow::bail!(
                "已有另一 coreflow-service 实例持有锁 ({})，拒绝重复启动",
                lock_path.display()
            );
        }
        f
    };
    #[cfg(not(unix))]
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    Ok(file)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    if cli.install_launchd {
        let exe = std::env::current_exe()?;
        launchd::install_launchd_daemon(&exe)?;
        println!("CoreFlow macOS LaunchDaemon 已成功安装并启动。");
        return Ok(());
    }

    if cli.uninstall_launchd {
        launchd::uninstall_launchd_daemon()?;
        println!("CoreFlow macOS LaunchDaemon 已卸载。");
        return Ok(());
    }

    let base_dir = cli.data_dir.unwrap_or_else(default_base_dir);
    let state_dir = base_dir.join("state");

    if cli.recover_network {
        SidecarManager::sweep_stale_orphan(&state_dir.join("core.pid"));
        let guard = NetworkGuard::new(&state_dir);
        let recovered = guard.recover_from_snapshot()?;
        if recovered {
            println!("已从原子快照恢复 macOS DNS、路由与系统代理状态。");
        } else {
            println!("未检测到脏快照，已执行安全代理清理。");
        }
        return Ok(());
    }

    // Hold exclusive instance lock before sweeping PIDs or binding the Unix domain socket.
    let _instance_lock = acquire_instance_lock(&state_dir)?;

    // Boot-time Fail-Safe sweep: clean stale orphan Sidecar & dirty network snapshot from prior hard crash
    SidecarManager::sweep_stale_orphan(&state_dir.join("core.pid"));
    let boot_guard = NetworkGuard::new(&state_dir);
    if boot_guard.has_dirty_snapshot() {
        tracing::warn!("Detected dirty network snapshot on startup, running Fail-Safe recovery");
        if let Err(err) = boot_guard.recover_from_snapshot() {
            tracing::error!("Startup Fail-Safe recovery error: {err}");
        }
    }

    let socket_path = cli.socket.unwrap_or_else(|| default_socket_path(&base_dir));
    let runtime = ServiceRuntime::new(base_dir);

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
            tracing::info!("Received shutdown signal, stopping proxy and restoring host network");
        }
    }

    let _ = rt_shutdown.stop_proxy_internal().await;
    #[cfg(unix)]
    let _ = fs::remove_file(sock_cleanup);

    // Return non-zero exit when the IPC server failed unexpectedly so launchd KeepAlive restarts it.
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
