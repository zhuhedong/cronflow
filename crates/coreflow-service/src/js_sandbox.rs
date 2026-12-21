//! Out-of-process evaluation of user JS overrides for the privileged daemon.
//!
//! A root / LocalSystem daemon never evaluates `main(config)` scripts in its own process:
//! - **macOS / Linux**: the daemon re-executes itself as `coreflow-service --js-sandbox-eval`
//!   under the `nobody` account with an empty environment; the child evaluates the program with
//!   JavaScriptCore (macOS) or permission-less Deno (Linux) and prints the result.
//! - **Windows**: the script runs in Deno without any `--allow-*` permission, resolved only from
//!   administrator-owned install locations.

use coreflow_adapter::{
    JsRuntimePolicy, eval_js_expression_in_process, install_js_sandbox_executor,
};

/// Hidden first argument selecting the sandbox child mode.
pub const SANDBOX_FLAG: &str = "--js-sandbox-eval";

/// Installs the sandboxed evaluator; must be called before any configuration is compiled.
pub fn install_for_privileged_daemon() {
    #[cfg(unix)]
    let installed = install_js_sandbox_executor(Box::new(unix::run_in_unprivileged_child));
    #[cfg(windows)]
    let installed = install_js_sandbox_executor(Box::new(|source: &str| {
        eval_js_expression_in_process(source, JsRuntimePolicy::DenoOnly)
    }));
    if !installed {
        tracing::warn!("JS sandbox executor was already installed");
    }
}

/// Entry point of `coreflow-service --js-sandbox-eval`: reads the program from stdin, evaluates it
/// with the strict runtime policy and writes the result to stdout. Returns the process exit code.
pub fn run_sandbox_child() -> i32 {
    use std::io::{Read, Write};

    const MAX_PROGRAM_BYTES: u64 = 48 * 1024 * 1024;

    #[cfg(unix)]
    if unsafe { libc::geteuid() == 0 || libc::getuid() == 0 } {
        eprintln!("refusing to evaluate JS overrides as root");
        return 3;
    }

    let mut source = String::new();
    if std::io::stdin()
        .take(MAX_PROGRAM_BYTES)
        .read_to_string(&mut source)
        .is_err()
    {
        eprintln!("failed to read the JS program from stdin");
        return 4;
    }
    match eval_js_expression_in_process(&source, JsRuntimePolicy::DenoOnly) {
        Ok(out) => {
            let mut stdout = std::io::stdout().lock();
            if stdout
                .write_all(out.as_bytes())
                .and_then(|_| stdout.flush())
                .is_err()
            {
                return 5;
            }
            0
        }
        Err(err) => {
            eprintln!("{err}");
            2
        }
    }
}

#[cfg(unix)]
mod unix {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use coreflow_adapter::AdapterError;
    use coreflow_ir::trf;

    use super::SANDBOX_FLAG;

    const MAX_OUTPUT_BYTES: u64 = 48 * 1024 * 1024;
    const MAX_ERROR_BYTES: u64 = 64 * 1024;
    // Longer than the child's own 10 s runtime cap, so the child reports the timeout itself.
    const SANDBOX_TIMEOUT: Duration = Duration::from_secs(15);

    fn nobody_ids() -> (libc::uid_t, libc::gid_t) {
        unsafe {
            let pw = libc::getpwnam(c"nobody".as_ptr());
            if !pw.is_null() && (*pw).pw_uid != 0 {
                return ((*pw).pw_uid, (*pw).pw_gid);
            }
        }
        #[cfg(target_os = "macos")]
        {
            (4_294_967_294, 4_294_967_294)
        }
        #[cfg(not(target_os = "macos"))]
        {
            (65_534, 65_534)
        }
    }

    pub(super) fn run_in_unprivileged_child(source: &str) -> coreflow_adapter::Result<String> {
        use std::os::unix::process::CommandExt;

        let (uid, gid) = nobody_ids();
        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(exe);
        cmd.arg(SANDBOX_FLAG)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
            .env("HOME", "/var/empty")
            .env("TMPDIR", "/tmp")
            .env("NO_COLOR", "1")
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(move || {
                if libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(gid) != 0
                    || libc::setuid(uid) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getuid() == 0 || libc::geteuid() == 0 {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn().map_err(|e| {
            AdapterError::Compile(trf!(
                "启动 JS 降权沙箱进程失败: {e}",
                "Failed to start the de-privileged JS sandbox: {e}"
            ))
        })?;

        let stdin_writer = child.stdin.take().map(|mut stdin| {
            let payload = source.as_bytes().to_vec();
            std::thread::spawn(move || {
                let _ = stdin.write_all(&payload);
            })
        });
        let stdout_reader = child.stdout.take().map(|pipe| {
            std::thread::spawn(move || {
                let mut out = String::new();
                let _ = pipe.take(MAX_OUTPUT_BYTES).read_to_string(&mut out);
                out
            })
        });
        let stderr_reader = child.stderr.take().map(|pipe| {
            std::thread::spawn(move || {
                let mut out = String::new();
                let _ = pipe.take(MAX_ERROR_BYTES).read_to_string(&mut out);
                out
            })
        });

        let deadline = Instant::now() + SANDBOX_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(AdapterError::Compile(
                        coreflow_ir::i18n::tr(
                            "JS 覆写脚本在降权沙箱中执行超时",
                            "The JS override timed out inside the de-privileged sandbox",
                        )
                        .to_string(),
                    ));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(AdapterError::Io(e));
                }
            }
        };

        if let Some(writer) = stdin_writer {
            let _ = writer.join();
        }
        let stdout = stdout_reader
            .and_then(|r| r.join().ok())
            .unwrap_or_default();
        let stderr = stderr_reader
            .and_then(|r| r.join().ok())
            .unwrap_or_default();

        if status.success() {
            Ok(stdout)
        } else {
            let detail = stderr.trim();
            Err(AdapterError::Compile(trf!(
                "JS 覆写脚本在降权沙箱中执行失败: {detail}",
                "The JS override failed inside the de-privileged sandbox: {detail}"
            )))
        }
    }
}
