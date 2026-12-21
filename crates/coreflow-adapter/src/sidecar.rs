use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use coreflow_ir::{CoreKind, LogEntry, LogLevel, sanitize_log_line};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::broadcast;

use crate::{AdapterError, Result};

const LOG_RING_CAPACITY: usize = 5_000;
const MAX_CRASHES_IN_WINDOW: usize = 3;
const CRASH_WINDOW: Duration = Duration::from_secs(60);
const MAX_SINGLE_LOG_LINE_BYTES: usize = 16 * 1024;
const MAX_BINARY_VERIFY_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SidecarSpec {
    pub core_kind: CoreKind,
    pub binary_path: PathBuf,
    pub config_path: PathBuf,
    pub work_dir: PathBuf,
    pub pid_file: PathBuf,
    /// Optional SHA-256 hex digest verified before initial spawn and every crash-recovery restart.
    pub expected_sha256: Option<String>,
    /// When true (or when running as root), requires binary & ancestor path to be root-owned and non-writable.
    pub require_root_owned: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct PidRecord {
    pid: u32,
    binary_path: String,
    created_unix: i64,
}

/// Lifecycle events. Core log lines travel on a separate channel ([`SidecarManager::subscribe_logs`])
/// so a burst of logs can never make a subscriber lag past `CircuitBroken` / `Stopped`.
#[derive(Debug, Clone)]
pub enum SidecarEvent {
    Started {
        pid: u32,
        core_kind: CoreKind,
    },
    Restarting {
        attempt: u32,
        backoff_secs: u64,
        reason: String,
    },
    CircuitBroken {
        reason: String,
        recent_logs: Vec<String>,
    },
    Stopped,
}

#[cfg(target_os = "macos")]
struct MacParentDeathGuard {
    watcher_pid: u32,
    _lifeline_tx: fs::File,
}

#[cfg(target_os = "macos")]
impl MacParentDeathGuard {
    fn attach(target_pgid: i32) -> Option<Self> {
        if target_pgid <= 1 {
            return None;
        }
        use std::os::fd::FromRawFd;
        use std::os::unix::process::CommandExt;

        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return None;
        }
        let rx_fd = fds[0];
        let tx_fd = fds[1];

        // Mark write-end FD_CLOEXEC so ONLY the parent `coreflow-service` holds it open!
        unsafe {
            let flags = libc::fcntl(tx_fd, libc::F_GETFD);
            if flags >= 0 {
                let _ = libc::fcntl(tx_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }

        let rx_file = unsafe { fs::File::from_raw_fd(rx_fd) };
        let tx_file = unsafe { fs::File::from_raw_fd(tx_fd) };

        let mut watcher = std::process::Command::new("/bin/sh");
        watcher
            .args([
                "-c",
                "IFS= read -r _ || true; kill -TERM -\"$1\" 2>/dev/null || true; sleep 0.15; kill -KILL -\"$1\" 2>/dev/null || true",
                "cf-pdeath-guard",
                &target_pgid.to_string(),
            ])
            .stdin(Stdio::from(rx_file))
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        unsafe {
            watcher.pre_exec(|| {
                let _ = libc::setsid();
                Ok(())
            });
        }

        match watcher.spawn() {
            Ok(child) => Some(Self {
                watcher_pid: child.id(),
                _lifeline_tx: tx_file,
            }),
            Err(_) => None,
        }
    }

    fn disarm(&mut self) {
        if self.watcher_pid > 1 && self.watcher_pid <= i32::MAX as u32 {
            unsafe {
                let _ = libc::kill(self.watcher_pid as i32, libc::SIGKILL);
                let mut status: libc::c_int = 0;
                let _ = libc::waitpid(self.watcher_pid as i32, &mut status, libc::WNOHANG);
            }
            self.watcher_pid = 0;
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for MacParentDeathGuard {
    fn drop(&mut self) {
        self.disarm();
    }
}

#[cfg(windows)]
struct WinJobGuard(*mut std::ffi::c_void);

#[cfg(windows)]
// SAFETY: Win32 Job Object HANDLE is process-wide kernel object safe to close from any thread.
unsafe impl Send for WinJobGuard {}
#[cfg(windows)]
unsafe impl Sync for WinJobGuard {}

#[cfg(windows)]
impl WinJobGuard {
    fn create_and_assign(pid: u32) -> Option<Self> {
        use std::ffi::c_void;
        const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
        const PROCESS_SET_QUOTA: u32 = 0x0100;
        const PROCESS_TERMINATE: u32 = 0x0001;

        #[repr(C)]
        #[derive(Default)]
        struct IoCounters {
            read_operation_count: u64,
            write_operation_count: u64,
            other_operation_count: u64,
            read_transfer_count: u64,
            write_transfer_count: u64,
            other_transfer_count: u64,
        }

        #[repr(C)]
        #[derive(Default)]
        struct JobObjectBasicLimitInformation {
            per_process_user_time_limit: i64,
            per_job_user_time_limit: i64,
            limit_flags: u32,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
            active_process_limit: u32,
            affinity: usize,
            priority_class: u32,
            scheduling_class: u32,
        }

        #[repr(C)]
        #[derive(Default)]
        struct JobObjectExtendedLimitInformation {
            basic_limit_information: JobObjectBasicLimitInformation,
            io_info: IoCounters,
            process_memory_limit: usize,
            job_memory_limit: usize,
            peak_process_memory_used: usize,
            peak_job_memory_used: usize,
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> *mut c_void;
            fn SetInformationJobObject(
                job: *mut c_void,
                info_class: i32,
                info: *const c_void,
                info_len: u32,
            ) -> i32;
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
            fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }

        unsafe {
            let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&info as *const JobObjectExtendedLimitInformation).cast(),
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            );
            if ok == 0 {
                CloseHandle(job);
                return None;
            }
            let proc_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if proc_handle.is_null() {
                CloseHandle(job);
                return None;
            }
            let assigned = AssignProcessToJobObject(job, proc_handle);
            CloseHandle(proc_handle);
            if assigned == 0 {
                CloseHandle(job);
                return None;
            }
            Some(Self(job))
        }
    }
}

#[cfg(windows)]
impl Drop for WinJobGuard {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        }
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

struct RunningState {
    child_pid: u32,
    #[cfg(unix)]
    pgid: i32,
    exited: bool,
    started_at: Instant,
    spec: SidecarSpec,
    intentional_stop: bool,
    #[cfg(target_os = "macos")]
    pdeath_guard: Option<MacParentDeathGuard>,
    #[cfg(windows)]
    _job_guard: Option<WinJobGuard>,
}

/// Atomically writes a compiled proxy configuration file with `0600` owner-only permissions
/// (and `0700` on its parent directory on Unix) so proxy credentials and controller secrets are
/// never world-readable on disk.
pub fn write_restricted_config(path: &Path, content: &str) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        AdapterError::Sidecar(coreflow_ir::trf!(
            "配置文件缺少父目录: {}",
            "The configuration file has no parent directory: {}",
            path.display()
        ))
    })?;
    ensure_restricted_dir(parent)?;

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("core.cfg");
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}",
        uuid::Uuid::new_v4().simple()
    ));

    let write_res: Result<()> = (|| {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp_path)
                .map_err(|e| {
                    AdapterError::Sidecar(coreflow_ir::trf!(
                        "创建受限配置临时文件失败 ({}): {e}",
                        "Failed to create the restricted temporary config file ({}): {e}",
                        tmp_path.display()
                    ))
                })?
        };
        #[cfg(not(unix))]
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                AdapterError::Sidecar(coreflow_ir::trf!(
                    "创建受限配置临时文件失败 ({}): {e}",
                    "Failed to create the restricted temporary config file ({}): {e}",
                    tmp_path.display()
                ))
            })?;

        file.write_all(content.as_bytes()).map_err(|e| {
            AdapterError::Sidecar(coreflow_ir::trf!(
                "写入配置文件内容失败 ({}): {e}",
                "Failed to write the configuration file ({}): {e}",
                tmp_path.display()
            ))
        })?;
        file.sync_all().map_err(|e| {
            AdapterError::Sidecar(coreflow_ir::trf!(
                "同步配置文件落盘失败 ({}): {e}",
                "Failed to flush the configuration file to disk ({}): {e}",
                tmp_path.display()
            ))
        })?;
        drop(file);

        fs::rename(&tmp_path, path).map_err(|e| {
            AdapterError::Sidecar(coreflow_ir::trf!(
                "原子替换配置文件失败 ({}): {e}",
                "Failed to atomically replace the configuration file ({}): {e}",
                path.display()
            ))
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn ensure_restricted_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        if !dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir).map_err(|e| {
                AdapterError::Sidecar(coreflow_ir::trf!(
                    "创建受限目录失败 ({}): {e}",
                    "Failed to create the restricted directory ({}): {e}",
                    dir.display()
                ))
            })?;
        } else if let Ok(meta) = fs::symlink_metadata(dir) {
            if meta.file_type().is_symlink() {
                return Err(AdapterError::Sidecar(coreflow_ir::trf!(
                    "安全拦截：工作或配置目录不允许为符号链接 ({})",
                    "Blocked: the work or config directory must not be a symlink ({})",
                    dir.display()
                )));
            }
            let euid = unsafe { libc::geteuid() };
            if meta.uid() == euid && (meta.mode() & 0o077) != 0 {
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| {
            AdapterError::Sidecar(coreflow_ir::trf!(
                "创建工作目录失败 ({}): {e}",
                "Failed to create the work directory ({}): {e}",
                dir.display()
            ))
        })
    }
}

/// Manages proxy core Sidecar lifecycle with cross-platform process-group/job orphan prevention,
/// PID + start-time verified stale cleanup, sanitized ring-buffer logging, and backoff crash self-healing.
pub struct SidecarManager {
    lifecycle_lock: tokio::sync::Mutex<()>,
    state: Arc<Mutex<Option<RunningState>>>,
    log_ring: Arc<Mutex<VecDeque<LogEntry>>>,
    events_tx: broadcast::Sender<SidecarEvent>,
    logs_tx: broadcast::Sender<LogEntry>,
    supervisor_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    restart_count: Arc<Mutex<u32>>,
}

impl Default for SidecarManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SidecarManager {
    pub fn new() -> Self {
        let (events_tx, _) = broadcast::channel(64);
        let (logs_tx, _) = broadcast::channel(1024);
        Self {
            lifecycle_lock: tokio::sync::Mutex::new(()),
            state: Arc::new(Mutex::new(None)),
            log_ring: Arc::new(Mutex::new(VecDeque::with_capacity(LOG_RING_CAPACITY))),
            events_tx,
            logs_tx,
            supervisor_task: Mutex::new(None),
            restart_count: Arc::new(Mutex::new(0)),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SidecarEvent> {
        self.events_tx.subscribe()
    }

    /// Sanitized core log lines (high volume; receivers may lag and skip entries).
    pub fn subscribe_logs(&self) -> broadcast::Receiver<LogEntry> {
        self.logs_tx.subscribe()
    }

    pub fn recent_logs(&self, limit: usize) -> Vec<LogEntry> {
        let ring = self.log_ring.lock();
        let skip = ring.len().saturating_sub(limit);
        ring.iter().skip(skip).cloned().collect()
    }

    /// Whether a core is supervised (running, or waiting to restart after a crash); `false` after
    /// a stop or once the crash circuit breaker tripped.
    pub fn is_supervising(&self) -> bool {
        self.state.lock().is_some()
    }

    pub fn current_pid(&self) -> Option<u32> {
        self.state
            .lock()
            .as_ref()
            .filter(|s| !s.exited)
            .map(|s| s.child_pid)
    }

    pub fn uptime_secs(&self) -> u64 {
        self.state
            .lock()
            .as_ref()
            .filter(|s| !s.exited)
            .map(|s| s.started_at.elapsed().as_secs())
            .unwrap_or(0)
    }

    pub fn restart_count(&self) -> u32 {
        *self.restart_count.lock()
    }

    /// Verifies that a local loopback TCP port is not already bound by another process before starting a core.
    pub fn ensure_local_port_available(port: u16) -> Result<()> {
        if port == 0 {
            return Err(AdapterError::Sidecar(
                coreflow_ir::i18n::tr("本地监听端口不能为 0", "The local listen port cannot be 0")
                    .to_string(),
            ));
        }
        std::net::TcpListener::bind(("127.0.0.1", port))
            .map(drop)
            .map_err(|e| {
                AdapterError::Sidecar(coreflow_ir::trf!(
                    "本地端口 127.0.0.1:{port} 已被其他进程占用: {e}",
                    "Local port 127.0.0.1:{port} is already in use by another process: {e}"
                ))
            })
    }

    /// Waits until the freshly started core accepts TCP connections on its local inbound `port`
    /// (so the system proxy / TUN is never pointed at a port nobody listens on yet). Fails fast
    /// (<100ms) when the core exits or is crash-restarted while starting up.
    pub async fn wait_until_ready(&self, port: u16, timeout: Duration) -> Result<Duration> {
        let started = Instant::now();
        let Some(initial_pid) = self.current_pid() else {
            let detail = self.latest_error_detail();
            return Err(AdapterError::Sidecar(coreflow_ir::trf!(
                "内核启动后立即退出{detail}",
                "The core exited right after starting{detail}"
            )));
        };
        let initial_restarts = self.restart_count();

        loop {
            if !self.is_initial_instance_alive(initial_pid, initial_restarts) {
                // Brief flush window so async stderr reader captures the fatal exit reason.
                tokio::time::sleep(Duration::from_millis(65)).await;
                let detail = self.latest_error_detail();
                return Err(AdapterError::Sidecar(coreflow_ir::trf!(
                    "内核启动后立即退出{detail}",
                    "The core exited right after starting{detail}"
                )));
            }

            let probe = tokio::time::timeout(
                Duration::from_millis(250),
                tokio::net::TcpStream::connect(("127.0.0.1", port)),
            )
            .await;
            if matches!(probe, Ok(Ok(_))) {
                // Re-verify our core is STILL alive after connect so a port pre-bound by a foreign
                // process while our core crashed on bind is never mistaken for readiness!
                tokio::time::sleep(Duration::from_millis(15)).await;
                if !self.is_initial_instance_alive(initial_pid, initial_restarts) {
                    tokio::time::sleep(Duration::from_millis(65)).await;
                    let detail = self.latest_error_detail();
                    return Err(AdapterError::Sidecar(coreflow_ir::trf!(
                        "内核端口冲突或启动后立即退出{detail}",
                        "The core hit a port conflict or exited right after starting{detail}"
                    )));
                }
                return Ok(started.elapsed());
            }
            if started.elapsed() >= timeout {
                return Err(AdapterError::Sidecar(coreflow_ir::trf!(
                    "内核在 {}s 内未开始监听 127.0.0.1:{port}",
                    "The core did not start listening on 127.0.0.1:{port} within {}s",
                    timeout.as_secs()
                )));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn is_initial_instance_alive(&self, expected_pid: u32, initial_restarts: u32) -> bool {
        if self.restart_count() != initial_restarts {
            return false;
        }
        self.state
            .lock()
            .as_ref()
            .is_some_and(|s| !s.exited && !s.intentional_stop && s.child_pid == expected_pid)
    }

    fn latest_error_detail(&self) -> String {
        let logs = self.recent_logs(25);
        logs.iter()
            .rev()
            .find(|l| l.level == LogLevel::Error)
            .or_else(|| logs.last())
            .map(|l| format!(": {}", l.message))
            .unwrap_or_default()
    }

    /// Cleans up any stale orphan core recorded in `pid_file` from a prior hard crash (`kill -9`).
    /// Verifies both the live process executable path and creation timestamp before signaling so
    /// PID reuse can never kill an unrelated process.
    pub fn sweep_stale_orphan(pid_file: &Path) {
        if let Some(pid) = parse_verified_stale_pid(pid_file) {
            #[cfg(unix)]
            if pid > 1 && pid <= i32::MAX as u32 {
                let pgid = pid as i32;
                unsafe {
                    let _ = libc::kill(-pgid, libc::SIGTERM);
                    std::thread::sleep(Duration::from_millis(150));
                    let _ = libc::kill(-pgid, libc::SIGKILL);
                }
            }
            #[cfg(windows)]
            if pid > 1 {
                use std::os::windows::process::CommandExt;
                let _ = std::process::Command::new("taskkill")
                    .args(["/F", "/T", "/PID", &pid.to_string()])
                    .creation_flags(0x0800_0000)
                    .output();
            }
        }
        let _ = fs::remove_file(pid_file);
    }

    /// Async-safe stale orphan sweeper that never calls blocking `std::thread::sleep` on a Tokio worker.
    pub async fn sweep_stale_orphan_async(pid_file: &Path) {
        if let Some(pid) = parse_verified_stale_pid(pid_file) {
            terminate_process_tree(pid).await;
        }
        let _ = fs::remove_file(pid_file);
    }

    /// Performs a fast, non-mutating config syntax & schema preflight validation using the core binary itself
    /// (`sing-box check`, `xray run -test`, `mihomo -t`) before mutating host network settings.
    pub async fn validate_config(
        core_kind: CoreKind,
        binary_path: &Path,
        config_path: &Path,
        work_dir: &Path,
    ) -> Result<()> {
        Self::validate_config_verified(
            core_kind,
            binary_path,
            config_path,
            work_dir,
            None,
            is_running_as_root(),
        )
        .await
    }

    /// Performs config preflight validation after verifying `expected_sha256` and root-ownership policy,
    /// executing the canonicalized binary inside an isolated process group.
    pub async fn validate_config_verified(
        core_kind: CoreKind,
        binary_path: &Path,
        config_path: &Path,
        work_dir: &Path,
        expected_sha256: Option<&str>,
        require_root_owned: bool,
    ) -> Result<()> {
        let verified_bin = verify_sidecar_binary(
            binary_path,
            expected_sha256,
            require_root_owned || is_running_as_root(),
        )?;
        ensure_restricted_dir(work_dir)?;

        let mut cmd = Command::new(&verified_bin);
        match core_kind {
            CoreKind::SingBox => {
                cmd.arg("check").arg("-c").arg(config_path);
            }
            CoreKind::Mihomo => {
                cmd.arg("-t")
                    .arg("-f")
                    .arg(config_path)
                    .arg("-d")
                    .arg(work_dir);
            }
            CoreKind::Xray => {
                cmd.arg("run").arg("-test").arg("-c").arg(config_path);
            }
        }
        cmd.current_dir(work_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setpgid(0, 0);
                Ok(())
            });
        }
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = cmd.spawn().map_err(|e| {
            AdapterError::Sidecar(coreflow_ir::trf!(
                "执行 {} 配置预检失败: {e}",
                "Running the {} configuration check failed: {e}",
                core_kind.display_name()
            ))
        })?;
        let child_pid = child.id().unwrap_or(0);

        let output =
            match tokio::time::timeout(Duration::from_secs(5), child.wait_with_output()).await {
                Ok(res) => res.map_err(|e| {
                    AdapterError::Sidecar(coreflow_ir::trf!(
                        "执行 {} 配置预检失败: {e}",
                        "Running the {} configuration check failed: {e}",
                        core_kind.display_name()
                    ))
                })?,
                Err(_) => {
                    if child_pid > 1 {
                        terminate_process_tree(child_pid).await;
                    }
                    return Err(AdapterError::Sidecar(coreflow_ir::trf!(
                        "{} 配置预检超时（5s）",
                        "The {} configuration check timed out (5 s)",
                        core_kind.display_name()
                    )));
                }
            };

        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = stderr
            .lines()
            .chain(stdout.lines())
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(sanitize_log_line)
            .unwrap_or_else(|| format!("exit={}", output.status));

        Err(AdapterError::Sidecar(coreflow_ir::trf!(
            "{} 配置校验失败: {detail}",
            "{} rejected the configuration: {detail}",
            core_kind.display_name()
        )))
    }

    /// Starts (or replaces) the Sidecar core under background crash supervision.
    pub async fn start(&self, spec: SidecarSpec) -> Result<u32> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_locked().await?;
        Self::sweep_stale_orphan_async(&spec.pid_file).await;

        let (child, verified_bin) = spawn_core_process(&spec)?;
        let pid = child.id().ok_or_else(|| {
            AdapterError::Sidecar(
                coreflow_ir::i18n::tr(
                    "无法获取内核子进程 PID",
                    "Could not get the core process PID",
                )
                .to_string(),
            )
        })?;
        write_pid_file(&spec.pid_file, pid, &verified_bin);

        #[cfg(unix)]
        let pgid = i32::try_from(pid).map_err(|_| {
            AdapterError::Sidecar(coreflow_ir::trf!(
                "POSIX PID 超出 i32 范围: {pid}",
                "POSIX PID out of i32 range: {pid}"
            ))
        })?;

        {
            let mut guard = self.state.lock();
            *guard = Some(RunningState {
                child_pid: pid,
                #[cfg(unix)]
                pgid,
                exited: false,
                started_at: Instant::now(),
                spec: spec.clone(),
                intentional_stop: false,
                #[cfg(target_os = "macos")]
                pdeath_guard: MacParentDeathGuard::attach(pgid),
                #[cfg(windows)]
                _job_guard: WinJobGuard::create_and_assign(pid),
            });
        }
        *self.restart_count.lock() = 0;
        let _ = self.events_tx.send(SidecarEvent::Started {
            pid,
            core_kind: spec.core_kind,
        });

        let state = Arc::clone(&self.state);
        let log_ring = Arc::clone(&self.log_ring);
        let events_tx = self.events_tx.clone();
        let logs_tx = self.logs_tx.clone();
        let restart_count = Arc::clone(&self.restart_count);

        let handle = tokio::spawn(async move {
            supervise_loop(
                child,
                spec,
                state,
                log_ring,
                events_tx,
                logs_tx,
                restart_count,
            )
            .await;
        });

        *self.supervisor_task.lock() = Some(handle);
        Ok(pid)
    }

    /// Gracefully stops the running Sidecar process group and cancels crash recovery.
    pub async fn stop(&self) -> Result<()> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_locked().await
    }

    async fn stop_locked(&self) -> Result<()> {
        let stop_info = {
            let mut guard = self.state.lock();
            if let Some(st) = guard.as_mut() {
                st.intentional_stop = true;
                #[cfg(target_os = "macos")]
                if let Some(mut watcher) = st.pdeath_guard.take() {
                    watcher.disarm();
                }
                Some((st.child_pid, st.spec.pid_file.clone()))
            } else {
                None
            }
        };

        if let Some((pid, pid_file)) = stop_info {
            terminate_process_tree(pid).await;
            let _ = fs::remove_file(pid_file);
        }

        let task = self.supervisor_task.lock().take();
        if let Some(handle) = task {
            handle.abort();
            let _ = handle.await;
        }

        *self.state.lock() = None;
        let _ = self.events_tx.send(SidecarEvent::Stopped);
        Ok(())
    }
}

impl Drop for SidecarManager {
    fn drop(&mut self) {
        if let Some(handle) = self.supervisor_task.lock().take() {
            handle.abort();
        }
        if let Some(st) = self.state.lock().take() {
            #[cfg(target_os = "macos")]
            let mut st = st;
            #[cfg(target_os = "macos")]
            if let Some(mut watcher) = st.pdeath_guard.take() {
                watcher.disarm();
            }
            #[cfg(unix)]
            if st.pgid > 1 {
                unsafe {
                    let _ = libc::kill(-st.pgid, libc::SIGKILL);
                }
            }
            #[cfg(windows)]
            if st.child_pid > 1 {
                use std::os::windows::process::CommandExt;
                let _ = std::process::Command::new("taskkill")
                    .args(["/F", "/T", "/PID", &st.child_pid.to_string()])
                    .creation_flags(0x0800_0000)
                    .output();
            }
            let _ = fs::remove_file(&st.spec.pid_file);
        }
    }
}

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

/// Validates sidecar binary existence, regular-file status, root ownership / non-writability
/// across the binary and all ancestor directories when privileged, and optional SHA-256 digest
/// on the opened file handle, returning the canonical verified path to execute.
pub fn verify_sidecar_binary(
    binary_path: &Path,
    expected_sha256: Option<&str>,
    require_root_owned: bool,
) -> Result<PathBuf> {
    let canonical = fs::canonicalize(binary_path).map_err(|e| {
        AdapterError::Sidecar(coreflow_ir::trf!(
            "内核二进制路径不可访问 ({}): {e}",
            "The core binary path is not accessible ({}): {e}",
            binary_path.display()
        ))
    })?;
    let mut file = fs::File::open(&canonical).map_err(|e| {
        AdapterError::Sidecar(coreflow_ir::trf!(
            "打开内核二进制失败 ({}): {e}",
            "Failed to open the core binary ({}): {e}",
            canonical.display()
        ))
    })?;
    let meta = file.metadata().map_err(|e| {
        AdapterError::Sidecar(coreflow_ir::trf!(
            "读取内核二进制元数据失败 ({}): {e}",
            "Failed to read core binary metadata ({}): {e}",
            canonical.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(AdapterError::Sidecar(coreflow_ir::trf!(
            "内核路径不是常规可执行文件: {}",
            "The core path is not a regular executable: {}",
            canonical.display()
        )));
    }
    if meta.len() == 0 || meta.len() > MAX_BINARY_VERIFY_BYTES {
        return Err(AdapterError::Sidecar(coreflow_ir::trf!(
            "内核二进制体积异常 ({} bytes): {}",
            "Unexpected core binary size ({} bytes): {}",
            meta.len(),
            canonical.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode();
        if (mode & 0o111) == 0 {
            return Err(AdapterError::Sidecar(coreflow_ir::trf!(
                "内核二进制缺少可执行权限: {}",
                "The core binary is not executable: {}",
                canonical.display()
            )));
        }
        if require_root_owned {
            if meta.uid() != 0 || (mode & 0o022) != 0 {
                return Err(AdapterError::Sidecar(coreflow_ir::trf!(
                    "特权安全拦截：内核二进制必须归属 root 且不可被组或其他用户写入 ({})",
                    "Privileged mode blocked: the core binary must be owned by root and not group/world-writable ({})",
                    canonical.display()
                )));
            }
            // Walk every ancestor directory up to `/` so placing a root-owned subdir inside a
            // user-owned/world-writable parent (`/tmp` or `/Users/...`) cannot swap the directory via rename().
            #[cfg(target_os = "macos")]
            let mut is_immediate_parent = true;
            let mut cursor = canonical.parent();
            while let Some(dir) = cursor {
                let dmeta = fs::symlink_metadata(dir).map_err(|e| {
                    AdapterError::Sidecar(coreflow_ir::trf!(
                        "读取内核上级目录元数据失败 ({}): {e}",
                        "Failed to read metadata of a core parent directory ({}): {e}",
                        dir.display()
                    ))
                })?;
                if dmeta.file_type().is_symlink() {
                    return Err(AdapterError::Sidecar(coreflow_ir::trf!(
                        "特权安全拦截：规范化路径的上级目录包含符号链接 ({})",
                        "Privileged mode blocked: a parent of the canonical path is a symlink ({})",
                        dir.display()
                    )));
                }
                let dmode = dmeta.mode();
                let world_writable = (dmode & 0o002) != 0;
                // macOS `/Applications` is `0775 root:admin` (gid 80); allow group-write ONLY on `/Applications`
                // itself when root:admin, and forbid group-write on the immediate binary parent and everywhere else.
                #[cfg(target_os = "macos")]
                let allowed_group_write =
                    !is_immediate_parent && dir == Path::new("/Applications") && dmeta.gid() == 80;
                #[cfg(not(target_os = "macos"))]
                let allowed_group_write = false;

                let group_writable = (dmode & 0o020) != 0 && !allowed_group_write;
                if dmeta.uid() != 0 || world_writable || group_writable {
                    return Err(AdapterError::Sidecar(coreflow_ir::trf!(
                        "特权安全拦截：内核祖先目录必须归属 root 且不可被非特权用户写入 ({})",
                        "Privileged mode blocked: every ancestor directory of the core must be owned by root and not writable by unprivileged users ({})",
                        dir.display()
                    )));
                }
                #[cfg(target_os = "macos")]
                {
                    is_immediate_parent = false;
                }
                cursor = dir.parent();
            }
        }
    }
    #[cfg(not(unix))]
    let _ = require_root_owned;

    if let Some(expected) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf).map_err(|e| {
                AdapterError::Sidecar(coreflow_ir::trf!(
                    "读取内核二进制失败: {e}",
                    "Failed to read the core binary: {e}"
                ))
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(AdapterError::Sidecar(coreflow_ir::trf!(
                "内核 SHA-256 完整性校验不匹配（预期 {expected}，实际 {actual}）",
                "Core SHA-256 integrity mismatch (expected {expected}, got {actual})"
            )));
        }
    }

    Ok(canonical)
}

fn spawn_core_process(spec: &SidecarSpec) -> Result<(Child, PathBuf)> {
    let verified_bin = verify_sidecar_binary(
        &spec.binary_path,
        spec.expected_sha256.as_deref(),
        spec.require_root_owned || is_running_as_root(),
    )?;
    ensure_restricted_dir(&spec.work_dir)?;

    #[cfg(unix)]
    if spec.config_path.exists() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if let Ok(meta) = fs::symlink_metadata(&spec.config_path) {
            if meta.file_type().is_symlink() {
                return Err(AdapterError::Sidecar(coreflow_ir::trf!(
                    "安全拦截：内核配置文件不允许为符号链接 ({})",
                    "Blocked: the core configuration file must not be a symlink ({})",
                    spec.config_path.display()
                )));
            }
            if (meta.mode() & 0o077) != 0 {
                let _ = fs::set_permissions(&spec.config_path, fs::Permissions::from_mode(0o600));
            }
        }
    }

    let mut cmd = Command::new(&verified_bin);
    match spec.core_kind {
        CoreKind::SingBox => {
            cmd.arg("run").arg("-c").arg(&spec.config_path);
        }
        CoreKind::Mihomo => {
            cmd.arg("-f")
                .arg(&spec.config_path)
                .arg("-d")
                .arg(&spec.work_dir);
        }
        CoreKind::Xray => {
            cmd.arg("run").arg("-c").arg(&spec.config_path);
        }
    }
    cmd.current_dir(&spec.work_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Isolate into dedicated POSIX process group on Unix + kernel parent-death signal on Linux.
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        let expected_ppid = unsafe { libc::getpid() };
        unsafe {
            cmd.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                #[cfg(target_os = "linux")]
                {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::getppid() != expected_ppid {
                        libc::_exit(1);
                    }
                }
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let child = cmd.spawn().map_err(|e| {
        AdapterError::Sidecar(coreflow_ir::trf!(
            "启动内核子进程失败: {e}",
            "Failed to start the core process: {e}"
        ))
    })?;
    Ok((child, verified_bin))
}

async fn supervise_loop(
    mut current_child: Child,
    spec: SidecarSpec,
    state: Arc<Mutex<Option<RunningState>>>,
    log_ring: Arc<Mutex<VecDeque<LogEntry>>>,
    events_tx: broadcast::Sender<SidecarEvent>,
    logs_tx: broadcast::Sender<LogEntry>,
    restart_count: Arc<Mutex<u32>>,
) {
    let mut crash_timestamps: VecDeque<Instant> = VecDeque::new();
    let backoff_schedule = [1u64, 3, 8];
    let mut session_started_utc: DateTime<Utc> = Utc::now();

    loop {
        attach_log_readers(
            &mut current_child,
            spec.core_kind.display_name().to_string(),
            Arc::clone(&log_ring),
            logs_tx.clone(),
        );

        let exit_status = current_child.wait().await;
        // Mark `exited = true` IMMEDIATELY before any log-flush or backoff sleep so `wait_until_ready`
        // fails fast in <100ms instead of hanging through backoff timers!
        let intentional = {
            let mut guard = state.lock();
            if let Some(st) = guard.as_mut() {
                st.exited = true;
                #[cfg(target_os = "macos")]
                if let Some(mut watcher) = st.pdeath_guard.take() {
                    watcher.disarm();
                }
                st.intentional_stop
            } else {
                true
            }
        };
        if intentional {
            let _ = fs::remove_file(&spec.pid_file);
            return;
        }

        // Allow async stderr/stdout reader tasks to flush the final fatal log line into `log_ring`.
        tokio::time::sleep(Duration::from_millis(60)).await;

        let last_err_line = {
            let ring = log_ring.lock();
            ring.iter()
                .rev()
                .filter(|l| l.timestamp >= session_started_utc)
                .find(|l| l.level == LogLevel::Error)
                .or_else(|| {
                    ring.iter()
                        .rev()
                        .find(|l| l.timestamp >= session_started_utc)
                })
                .map(|l| l.message.clone())
        };

        let base_reason = match exit_status {
            Ok(status) => coreflow_ir::trf!(
                "内核异常退出（exit={status}）",
                "The core exited unexpectedly (exit={status})"
            ),
            Err(err) => coreflow_ir::trf!(
                "等待内核状态失败: {err}",
                "Waiting for the core failed: {err}"
            ),
        };
        let reason = match last_err_line {
            Some(line) if !line.is_empty() => format!("{base_reason}: {line}"),
            _ => base_reason,
        };
        tracing::error!("{reason}");

        let now = Instant::now();
        crash_timestamps.push_back(now);
        while let Some(&front) = crash_timestamps.front() {
            if now.duration_since(front) > CRASH_WINDOW {
                crash_timestamps.pop_front();
            } else {
                break;
            }
        }

        if crash_timestamps.len() >= MAX_CRASHES_IN_WINDOW {
            let recent_logs: Vec<String> = {
                let ring = log_ring.lock();
                let skip = ring.len().saturating_sub(50);
                ring.iter()
                    .skip(skip)
                    .map(|l| format!("[{:?}] {}", l.level, l.message))
                    .collect()
            };
            let _ = fs::remove_file(&spec.pid_file);
            *state.lock() = None;
            let _ = events_tx.send(SidecarEvent::CircuitBroken {
                reason: coreflow_ir::trf!(
                    "60 秒内连续崩溃 {} 次，已触发熔断并自动回滚网络：{reason}",
"Crashed {} times within 60 s; the circuit breaker tripped and the network was rolled back: {reason}",
                    crash_timestamps.len()
                ),
                recent_logs,
            });
            return;
        }

        let attempt = crash_timestamps.len() as u32;
        let backoff_secs = backoff_schedule[(attempt as usize - 1).min(backoff_schedule.len() - 1)];
        let _ = events_tx.send(SidecarEvent::Restarting {
            attempt,
            backoff_secs,
            reason: reason.clone(),
        });

        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;

        let still_active = state
            .lock()
            .as_ref()
            .map(|s| !s.intentional_stop)
            .unwrap_or(false);
        if !still_active {
            return;
        }

        match spawn_core_process(&spec) {
            Ok((child, verified_bin)) => {
                session_started_utc = Utc::now();
                if let Some(pid) = child.id() {
                    write_pid_file(&spec.pid_file, pid, &verified_bin);
                    if let Some(st) = state.lock().as_mut() {
                        st.child_pid = pid;
                        #[cfg(unix)]
                        if let Ok(pgid) = i32::try_from(pid) {
                            st.pgid = pgid;
                            #[cfg(target_os = "macos")]
                            {
                                st.pdeath_guard = MacParentDeathGuard::attach(pgid);
                            }
                        }
                        #[cfg(windows)]
                        {
                            st._job_guard = WinJobGuard::create_and_assign(pid);
                        }
                        st.exited = false;
                        st.started_at = Instant::now();
                    }
                    *restart_count.lock() += 1;
                    let _ = events_tx.send(SidecarEvent::Started {
                        pid,
                        core_kind: spec.core_kind,
                    });
                }
                current_child = child;
            }
            Err(err) => {
                let _ = events_tx.send(SidecarEvent::CircuitBroken {
                    reason: coreflow_ir::trf!(
                        "自愈重启内核失败: {err}",
                        "Self-healing restart of the core failed: {err}"
                    ),
                    recent_logs: Vec::new(),
                });
                *state.lock() = None;
                return;
            }
        }
    }
}

async fn read_capped_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<String>> {
    buf.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(String::from_utf8_lossy(buf).into_owned()));
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos.min(MAX_SINGLE_LOG_LINE_BYTES.saturating_sub(buf.len()));
            buf.extend_from_slice(&available[..take]);
            reader.consume(nl_pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(String::from_utf8_lossy(buf).into_owned()));
        }
        let avail_len = available.len();
        let remaining = MAX_SINGLE_LOG_LINE_BYTES.saturating_sub(buf.len());
        if remaining > 0 {
            let take = avail_len.min(remaining);
            buf.extend_from_slice(&available[..take]);
        }
        reader.consume(avail_len);
    }
}

fn attach_log_readers(
    child: &mut Child,
    source: String,
    log_ring: Arc<Mutex<VecDeque<LogEntry>>>,
    logs_tx: broadcast::Sender<LogEntry>,
) {
    if let Some(stdout) = child.stdout.take() {
        let ring = Arc::clone(&log_ring);
        let tx = logs_tx.clone();
        let src = source.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout);
            let mut buf = Vec::with_capacity(512);
            while let Ok(Some(line)) = read_capped_line(&mut reader, &mut buf).await {
                push_sanitized_log(&ring, &tx, &src, LogLevel::Info, line);
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        let ring = Arc::clone(&log_ring);
        let tx = logs_tx;
        tokio::spawn(async move {
            let mut reader = BufReader::new(stderr);
            let mut buf = Vec::with_capacity(512);
            while let Ok(Some(line)) = read_capped_line(&mut reader, &mut buf).await {
                let lower = line.to_ascii_lowercase();
                let level = if lower.contains("error") || lower.contains("fatal") {
                    LogLevel::Error
                } else {
                    LogLevel::Warn
                };
                push_sanitized_log(&ring, &tx, &source, level, line);
            }
        });
    }
}

fn push_sanitized_log(
    ring: &Mutex<VecDeque<LogEntry>>,
    tx: &broadcast::Sender<LogEntry>,
    source: &str,
    level: LogLevel,
    raw_line: String,
) {
    let entry = LogEntry {
        timestamp: Utc::now(),
        level,
        source: source.to_string(),
        message: sanitize_log_line(&raw_line),
    };
    {
        let mut guard = ring.lock();
        if guard.len() >= LOG_RING_CAPACITY {
            guard.pop_front();
        }
        guard.push_back(entry.clone());
    }
    let _ = tx.send(entry);
}

#[cfg(unix)]
fn is_pgid_alive(pgid: i32) -> bool {
    let rc = unsafe { libc::kill(-pgid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

async fn terminate_process_tree(pid: u32) {
    if pid <= 1 {
        return;
    }
    #[cfg(unix)]
    {
        let Ok(pgid) = i32::try_from(pid) else {
            return;
        };
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGTERM);
        }
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if !is_pgid_alive(pgid) {
                return;
            }
        }
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGKILL);
        }
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if !is_pgid_alive(pgid) {
                return;
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = tokio::process::Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .creation_flags(0x0800_0000)
            .output()
            .await;
        for _ in 0..60 {
            if live_process_exe_path(pid).is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

fn write_pid_file(path: &Path, pid: u32, binary_path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = ensure_restricted_dir(parent);
    }
    let canonical = fs::canonicalize(binary_path).unwrap_or_else(|_| binary_path.to_path_buf());
    let created_unix = live_process_start_unix(pid).unwrap_or_else(|| Utc::now().timestamp());
    let record = PidRecord {
        pid,
        binary_path: canonical.to_string_lossy().into_owned(),
        created_unix,
    };
    if let Ok(json) = serde_json::to_string(&record) {
        let tmp = path.with_extension(format!("pid.tmp.{}", uuid::Uuid::new_v4().simple()));
        #[cfg(unix)]
        let wrote = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .and_then(|mut f| f.write_all(json.as_bytes()))
                .is_ok()
        };
        #[cfg(not(unix))]
        let wrote = fs::write(&tmp, json).is_ok();

        if wrote {
            let _ = fs::rename(&tmp, path);
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
}

fn parse_verified_stale_pid(pid_file: &Path) -> Option<u32> {
    let content = fs::read_to_string(pid_file).ok()?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(rec) = serde_json::from_str::<PidRecord>(trimmed) {
        if rec.pid <= 1 {
            return None;
        }
        if !process_matches_binary(rec.pid, &rec.binary_path) {
            return None;
        }
        // Verify recorded creation timestamp against live kernel start time when available
        // so same-binary PID reuse across a reboot/long uptime cannot kill a newer instance.
        if rec.created_unix > 0
            && let Some(live_start) = live_process_start_unix(rec.pid)
            && (live_start - rec.created_unix).abs() > 15
        {
            return None;
        }
        return Some(rec.pid);
    }
    // Legacy plain-integer PID file: only signal if executable basename looks like a proxy core.
    if let Ok(pid) = trimmed.parse::<u32>()
        && pid > 1
        && process_looks_like_proxy_core(pid)
    {
        return Some(pid);
    }
    None
}

fn live_process_start_unix(pid: u32) -> Option<i64> {
    #[cfg(target_os = "macos")]
    {
        let Ok(pid_i32) = i32::try_from(pid) else {
            return None;
        };
        unsafe {
            let mut info: libc::proc_bsdinfo = std::mem::zeroed();
            let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
            let ret = libc::proc_pidinfo(
                pid_i32,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            );
            if ret == size && info.pbi_start_tvsec > 0 {
                return Some(info.pbi_start_tvsec as i64);
            }
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after_comm = stat.rsplit_once(')')?.1;
        // Field 22 in /proc/pid/stat is index 19 after `) ` (state=0, ppid=1, ..., starttime=19)
        let start_ticks: u64 = after_comm.split_whitespace().nth(19)?.parse().ok()?;
        let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if clk_tck <= 0 {
            return None;
        }
        let proc_stat = fs::read_to_string("/proc/stat").ok()?;
        let btime: i64 = proc_stat
            .lines()
            .find_map(|l| l.strip_prefix("btime "))?
            .trim()
            .parse()
            .ok()?;
        Some(btime + (start_ticks / clk_tck as u64) as i64)
    }
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const WINDOWS_EPOCH_DIFF_SECS: u64 = 11_644_473_600;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
            fn GetProcessTimes(
                process: *mut c_void,
                creation: *mut u64,
                exit: *mut u64,
                kernel: *mut u64,
                user: *mut u64,
            ) -> i32;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let (mut c, mut e, mut k, mut u) = (0u64, 0u64, 0u64, 0u64);
            let ok = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u);
            CloseHandle(h);
            if ok == 0 || c == 0 {
                return None;
            }
            let secs = (c / 10_000_000).saturating_sub(WINDOWS_EPOCH_DIFF_SECS);
            Some(secs as i64)
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = pid;
        None
    }
}

fn live_process_exe_path(pid: u32) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let Ok(pid_i32) = i32::try_from(pid) else {
            return None;
        };
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let ret = unsafe {
            libc::proc_pidpath(
                pid_i32,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len() as u32,
            )
        };
        if ret > 0 {
            let s = String::from_utf8_lossy(&buf[..ret as usize]).into_owned();
            if !s.is_empty() {
                return Some(s);
            }
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }
    #[cfg(windows)]
    {
        windows_process_image_path(pid)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = pid;
        None
    }
}

/// Resolves a live Windows process's full executable path (`QueryFullProcessImageNameW`) so
/// stale-orphan sweeping can verify the PID still belongs to the recorded core binary.
#[cfg(windows)]
pub fn windows_process_image_path(pid: u32) -> Option<String> {
    use std::ffi::c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            process: *mut c_void,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

fn process_matches_binary(pid: u32, recorded_binary: &str) -> bool {
    let Some(live_path) = live_process_exe_path(pid) else {
        return false;
    };
    let live_canon = fs::canonicalize(&live_path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or(live_path);
    let rec_canon = fs::canonicalize(recorded_binary)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| recorded_binary.to_string());
    live_canon == rec_canon
}

fn process_looks_like_proxy_core(pid: u32) -> bool {
    let Some(live_path) = live_process_exe_path(pid) else {
        return false;
    };
    let base = Path::new(&live_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    base.contains("sing-box") || base.contains("mihomo") || base.contains("xray")
}
