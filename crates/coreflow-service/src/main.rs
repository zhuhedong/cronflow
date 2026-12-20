mod core_manager;
mod ipc_server;
mod launchd;
mod macos_events;
mod network_guard;
mod platform;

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
        PathBuf::from(DEFAULT_WINDOWS_PIPE_NAME)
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
            anyhow::bail!(
                "已有另一 coreflow-service 实例持有锁 ({})，拒绝重复启动",
                lock_path.display()
            );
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
                anyhow::anyhow!(
                    "已有另一 coreflow-service 实例持有排他锁 ({}): {e}",
                    lock_path.display()
                )
            })?
    };
    Ok(file)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    raise_fd_limits();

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
    if cli.install_systemd {
        let exe = std::env::current_exe()?;
        platform::install_systemd_service(&exe)?;
        println!("CoreFlow Linux systemd 守护服务已成功安装并启动。");
        return Ok(());
    }
    if cli.uninstall_systemd {
        platform::uninstall_systemd_service()?;
        println!("CoreFlow Linux systemd 守护服务已卸载。");
        return Ok(());
    }
    if cli.install_service {
        let exe = std::env::current_exe()?;
        platform::install_windows_service(&exe)?;
        println!("CoreFlow Windows 系统服务已成功安装并启动。");
        return Ok(());
    }
    if cli.uninstall_service {
        platform::uninstall_windows_service()?;
        println!("CoreFlow Windows 系统服务已卸载。");
        return Ok(());
    }

    let base_dir = cli.data_dir.unwrap_or_else(default_base_dir);
    #[cfg(windows)]
    if is_privileged_process() {
        let _ = platform::harden_windows_service_dirs(&base_dir);
    }
    let state_dir = base_dir.join("state");

    if cli.recover_network {
        SidecarManager::sweep_stale_orphan_async(&state_dir.join("core.pid")).await;
        let guard = NetworkGuard::new(&state_dir);
        let recovered = guard.recover_from_snapshot()?;
        if recovered {
            println!("已从原子快照恢复宿主机 DNS、路由与系统代理状态。");
        } else {
            println!("未检测到脏快照，已执行安全代理清理。");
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
