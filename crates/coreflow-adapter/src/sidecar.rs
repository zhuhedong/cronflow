use std::collections::VecDeque;
use std::fs;
use std::io::Read;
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
    /// When true (or when running as root), requires binary & parent directory to be root-owned and not group/world-writable.
    pub require_root_owned: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct PidRecord {
    pid: u32,
    binary_path: String,
    created_unix: i64,
}

#[derive(Debug, Clone)]
pub enum SidecarEvent {
    Started { pid: u32, core_kind: CoreKind },
    Log(LogEntry),
    Restarting { attempt: u32, backoff_secs: u64, reason: String },
    CircuitBroken { reason: String, recent_logs: Vec<String> },
    Stopped,
}

struct RunningState {
    child_pid: u32,
    pgid: i32,
    started_at: Instant,
    spec: SidecarSpec,
    intentional_stop: bool,
}

/// Manages proxy core Sidecar lifecycle with macOS process-group orphan prevention,
/// PID-file stale cleanup, sanitized ring-buffer logging, and backoff crash self-healing.
pub struct SidecarManager {
    lifecycle_lock: tokio::sync::Mutex<()>,
    state: Arc<Mutex<Option<RunningState>>>,
    log_ring: Arc<Mutex<VecDeque<LogEntry>>>,
    events_tx: broadcast::Sender<SidecarEvent>,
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
        let (events_tx, _) = broadcast::channel(512);
        Self {
            lifecycle_lock: tokio::sync::Mutex::new(()),
            state: Arc::new(Mutex::new(None)),
            log_ring: Arc::new(Mutex::new(VecDeque::with_capacity(LOG_RING_CAPACITY))),
            events_tx,
            supervisor_task: Mutex::new(None),
            restart_count: Arc::new(Mutex::new(0)),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SidecarEvent> {
        self.events_tx.subscribe()
    }

    pub fn recent_logs(&self, limit: usize) -> Vec<LogEntry> {
        let ring = self.log_ring.lock();
        let skip = ring.len().saturating_sub(limit);
        ring.iter().skip(skip).cloned().collect()
    }

    pub fn current_pid(&self) -> Option<u32> {
        self.state.lock().as_ref().map(|s| s.child_pid)
    }

    pub fn uptime_secs(&self) -> u64 {
        self.state
            .lock()
            .as_ref()
            .map(|s| s.started_at.elapsed().as_secs())
            .unwrap_or(0)
    }

    pub fn restart_count(&self) -> u32 {
        *self.restart_count.lock()
    }

    /// Cleans up any stale orphan core recorded in `pid_file` from a prior hard crash (`kill -9`).
    /// Verifies the live process executable matches the recorded binary path before signaling so
    /// PID reuse can never kill an unrelated process.
    pub fn sweep_stale_orphan(pid_file: &Path) {
        if let Some(pid) = parse_verified_stale_pid(pid_file) {
            #[cfg(unix)]
            unsafe {
                let _ = libc::kill(-pid, libc::SIGTERM);
                std::thread::sleep(Duration::from_millis(150));
                let _ = libc::kill(-pid, libc::SIGKILL);
            }
            #[cfg(windows)]
            {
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
            terminate_process_group(pid).await;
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
        verify_sidecar_binary(binary_path, None, is_running_as_root())?;
        let mut cmd = Command::new(binary_path);
        match core_kind {
            CoreKind::SingBox => {
                cmd.arg("check").arg("-c").arg(config_path);
            }
            CoreKind::Mihomo => {
                cmd.arg("-t").arg("-f").arg(config_path).arg("-d").arg(work_dir);
            }
            CoreKind::Xray => {
                cmd.arg("run").arg("-test").arg("-c").arg(config_path);
            }
        }
        cmd.current_dir(work_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let output = tokio::time::timeout(Duration::from_secs(5), cmd.output())
            .await
            .map_err(|_| {
                AdapterError::Sidecar(format!(
                    "{} 配置预检超时（5s）",
                    core_kind.display_name()
                ))
            })?
            .map_err(|e| {
                AdapterError::Sidecar(format!(
                    "执行 {} 配置预检失败: {e}",
                    core_kind.display_name()
                ))
            })?;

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

        Err(AdapterError::Sidecar(format!(
            "{} 配置校验失败: {detail}",
            core_kind.display_name()
        )))
    }

    /// Starts (or replaces) the Sidecar core under background crash supervision.
    pub async fn start(&self, spec: SidecarSpec) -> Result<u32> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_locked().await?;
        Self::sweep_stale_orphan_async(&spec.pid_file).await;

        verify_sidecar_binary(
            &spec.binary_path,
            spec.expected_sha256.as_deref(),
            spec.require_root_owned || is_running_as_root(),
        )?;

        let child = spawn_core_process(&spec)?;
        let pid = child.id().ok_or_else(|| {
            AdapterError::Sidecar("无法获取内核子进程 PID".to_string())
        })?;
        write_pid_file(&spec.pid_file, pid, &spec.binary_path);

        {
            let mut guard = self.state.lock();
            *guard = Some(RunningState {
                child_pid: pid,
                pgid: pid as i32,
                started_at: Instant::now(),
                spec: spec.clone(),
                intentional_stop: false,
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
        let restart_count = Arc::clone(&self.restart_count);

        let handle = tokio::spawn(async move {
            supervise_loop(child, spec, state, log_ring, events_tx, restart_count).await;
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
                Some((st.pgid, st.spec.pid_file.clone()))
            } else {
                None
            }
        };

        if let Some((pgid, pid_file)) = stop_info {
            terminate_process_group(pgid).await;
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
        if let Some(st) = self.state.lock().as_ref() {
            #[cfg(unix)]
            unsafe {
                let _ = libc::kill(-st.pgid, libc::SIGKILL);
            }
            #[cfg(windows)]
            {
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
/// when privileged, and optional SHA-256 digest before every execution or restart.
pub fn verify_sidecar_binary(
    binary_path: &Path,
    expected_sha256: Option<&str>,
    require_root_owned: bool,
) -> Result<()> {
    let canonical = fs::canonicalize(binary_path).map_err(|e| {
        AdapterError::Sidecar(format!(
            "内核二进制路径不可访问 ({}): {e}",
            binary_path.display()
        ))
    })?;
    let meta = fs::metadata(&canonical).map_err(|e| {
        AdapterError::Sidecar(format!(
            "读取内核二进制元数据失败 ({}): {e}",
            canonical.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(AdapterError::Sidecar(format!(
            "内核路径不是常规可执行文件: {}",
            canonical.display()
        )));
    }
    if meta.len() == 0 || meta.len() > MAX_BINARY_VERIFY_BYTES {
        return Err(AdapterError::Sidecar(format!(
            "内核二进制体积异常 ({} bytes): {}",
            meta.len(),
            canonical.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode();
        if (mode & 0o111) == 0 {
            return Err(AdapterError::Sidecar(format!(
                "内核二进制缺少可执行权限: {}",
                canonical.display()
            )));
        }
        if require_root_owned {
            if meta.uid() != 0 || (mode & 0o022) != 0 {
                return Err(AdapterError::Sidecar(format!(
                    "特权安全拦截：内核二进制必须归属 root 且不可被组或其他用户写入 ({})",
                    canonical.display()
                )));
            }
            if let Some(parent) = canonical.parent()
                && let Ok(pmeta) = fs::metadata(parent)
                && (pmeta.uid() != 0 || (pmeta.mode() & 0o022) != 0)
            {
                return Err(AdapterError::Sidecar(format!(
                    "特权安全拦截：内核所在目录必须归属 root 且不可被非特权用户写入 ({})",
                    parent.display()
                )));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = require_root_owned;

    if let Some(expected) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        let mut file = fs::File::open(&canonical).map_err(|e| {
            AdapterError::Sidecar(format!("读取内核校验哈希失败 ({}): {e}", canonical.display()))
        })?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf).map_err(|e| {
                AdapterError::Sidecar(format!("读取内核二进制失败: {e}"))
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(AdapterError::Sidecar(format!(
                "内核 SHA-256 完整性校验不匹配（预期 {expected}，实际 {actual}）"
            )));
        }
    }

    Ok(())
}

fn spawn_core_process(spec: &SidecarSpec) -> Result<Child> {
    verify_sidecar_binary(
        &spec.binary_path,
        spec.expected_sha256.as_deref(),
        spec.require_root_owned || is_running_as_root(),
    )?;

    #[cfg(unix)]
    if spec.config_path.exists() {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&spec.config_path, fs::Permissions::from_mode(0o600));
    }

    let mut cmd = Command::new(&spec.binary_path);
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

    // Isolate into dedicated POSIX process group on macOS/Unix for atomic orphan cleanup.
    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd.spawn()
        .map_err(|e| AdapterError::Sidecar(format!("启动内核子进程失败: {e}")))
}

async fn supervise_loop(
    mut current_child: Child,
    spec: SidecarSpec,
    state: Arc<Mutex<Option<RunningState>>>,
    log_ring: Arc<Mutex<VecDeque<LogEntry>>>,
    events_tx: broadcast::Sender<SidecarEvent>,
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
            events_tx.clone(),
        );

        let exit_status = current_child.wait().await;
        // Allow async stderr/stdout reader tasks to flush the final fatal log line into `log_ring`.
        tokio::time::sleep(Duration::from_millis(60)).await;
        let intentional = state
            .lock()
            .as_ref()
            .map(|s| s.intentional_stop)
            .unwrap_or(true);
        if intentional {
            let _ = fs::remove_file(&spec.pid_file);
            return;
        }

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
            Ok(status) => format!("内核异常退出（exit={status}）"),
            Err(err) => format!("等待内核状态失败: {err}"),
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
                reason: format!(
                    "60 秒内连续崩溃 {} 次，已触发熔断并自动回滚网络：{reason}",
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
            Ok(child) => {
                session_started_utc = Utc::now();
                if let Some(pid) = child.id() {
                    write_pid_file(&spec.pid_file, pid, &spec.binary_path);
                    if let Some(st) = state.lock().as_mut() {
                        st.child_pid = pid;
                        st.pgid = pid as i32;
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
                    reason: format!("自愈重启内核失败: {err}"),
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
    events_tx: broadcast::Sender<SidecarEvent>,
) {
    if let Some(stdout) = child.stdout.take() {
        let ring = Arc::clone(&log_ring);
        let tx = events_tx.clone();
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
        let tx = events_tx;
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
    tx: &broadcast::Sender<SidecarEvent>,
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
    let _ = tx.send(SidecarEvent::Log(entry));
}

async fn terminate_process_group(pgid: i32) {
    if pgid <= 1 {
        return;
    }
    #[cfg(unix)]
    {
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGTERM);
        }
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let alive = unsafe { libc::kill(-pgid, 0) == 0 };
            if !alive {
                return;
            }
        }
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGKILL);
        }
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let alive = unsafe { libc::kill(-pgid, 0) == 0 };
            if !alive {
                return;
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = tokio::process::Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pgid.to_string()])
            .creation_flags(0x0800_0000)
            .output()
            .await;
    }
}

fn write_pid_file(path: &Path, pid: u32, binary_path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let canonical = fs::canonicalize(binary_path).unwrap_or_else(|_| binary_path.to_path_buf());
    let record = PidRecord {
        pid,
        binary_path: canonical.to_string_lossy().into_owned(),
        created_unix: Utc::now().timestamp(),
    };
    if let Ok(json) = serde_json::to_string(&record) {
        let tmp = path.with_extension(format!("pid.tmp.{}", uuid::Uuid::new_v4().simple()));
        if fs::write(&tmp, json).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }
}

fn parse_verified_stale_pid(pid_file: &Path) -> Option<i32> {
    let content = fs::read_to_string(pid_file).ok()?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(rec) = serde_json::from_str::<PidRecord>(trimmed) {
        if rec.pid <= 1 {
            return None;
        }
        if process_matches_binary(rec.pid, &rec.binary_path) {
            return Some(rec.pid as i32);
        }
        return None;
    }
    // Legacy plain-integer PID file: only signal if executable basename looks like a proxy core.
    if let Ok(pid) = trimmed.parse::<u32>()
        && pid > 1
        && process_looks_like_proxy_core(pid)
    {
        return Some(pid as i32);
    }
    None
}

fn live_process_exe_path(pid: u32) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let ret = unsafe {
            libc::proc_pidpath(
                pid as libc::c_int,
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
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        None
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
