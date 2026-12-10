use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

use uuid::Uuid;

pub const LAUNCHD_LABEL: &str = "com.coreflow.service";
pub const LAUNCHD_PLIST_PATH: &str = "/Library/LaunchDaemons/com.coreflow.service.plist";
pub const INSTALLED_SERVICE_BIN: &str = "/Library/Application Support/CoreFlow/bin/coreflow-service";

pub fn render_launchd_plist(binary_path: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{binary_path}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>StandardOutPath</key>
    <string>/Library/Logs/CoreFlow/service.stdout.log</string>
    <key>StandardErrorPath</key>
    <string>/Library/Logs/CoreFlow/service.stderr.log</string>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#
    )
}

#[cfg(unix)]
fn ensure_root_owned_dir(path: &Path, mode: u32) -> anyhow::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            anyhow::bail!("安全拒绝：目标路径是符号链接 {}", path.display());
        }
        if !meta.is_dir() {
            anyhow::bail!("目标路径不是目录 {}", path.display());
        }
    } else {
        fs::create_dir_all(path)?;
    }
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("路径包含空字符"))?;
    if unsafe { libc::chown(c_path.as_ptr(), 0, 0) } != 0 {
        anyhow::bail!(
            "设置目录所有权 root:wheel 失败 ({}): {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(unix)]
fn chown_root_and_chmod(path: &Path, mode: u32) -> anyhow::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("路径包含空字符"))?;
    if unsafe { libc::lchown(c_path.as_ptr(), 0, 0) } != 0 {
        anyhow::bail!(
            "设置文件所有权 root:wheel 失败 ({}): {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

pub fn install_launchd_daemon(current_exe: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!("安装 macOS LaunchDaemon 需要 root 权限，请使用 sudo 运行");
    }

    let canon_exe = fs::canonicalize(current_exe)?;
    if !canon_exe.is_file() {
        anyhow::bail!("当前守护服务二进制无效: {}", canon_exe.display());
    }

    let bin_dest = Path::new(INSTALLED_SERVICE_BIN);
    let plist_dest = Path::new(LAUNCHD_PLIST_PATH);

    // Reject symlinks on destination targets before mutating anything
    for target in [bin_dest, plist_dest] {
        if let Ok(meta) = fs::symlink_metadata(target)
            && meta.file_type().is_symlink()
        {
            anyhow::bail!("安全拒绝：安装目标存在符号链接 {}", target.display());
        }
    }

    #[cfg(unix)]
    {
        ensure_root_owned_dir(Path::new("/Library/Application Support/CoreFlow"), 0o755)?;
        ensure_root_owned_dir(Path::new("/Library/Application Support/CoreFlow/bin"), 0o755)?;
        ensure_root_owned_dir(Path::new("/Library/Logs/CoreFlow"), 0o755)?;
        ensure_root_owned_dir(Path::new("/var/run/coreflow"), 0o755)?;
    }
    #[cfg(not(unix))]
    {
        if let Some(parent) = bin_dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir_all("/Library/Logs/CoreFlow")?;
        fs::create_dir_all("/var/run/coreflow")?;
    }

    // Stop any previously loaded LaunchDaemon BEFORE atomically replacing the binary & plist.
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", "system", LAUNCHD_PLIST_PATH])
        .status();

    if canon_exe != bin_dest {
        let bin_parent = bin_dest
            .parent()
            .ok_or_else(|| anyhow::anyhow!("无法解析安装目录"))?;
        let tmp_bin = bin_parent.join(format!(".coreflow-service.tmp.{}", Uuid::new_v4().simple()));
        {
            let mut src = fs::File::open(&canon_exe)?;
            #[cfg(unix)]
            let mut dst = {
                use std::os::unix::fs::OpenOptionsExt;
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o755)
                    .open(&tmp_bin)?
            };
            #[cfg(not(unix))]
            let mut dst = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_bin)?;
            std::io::copy(&mut src, &mut dst)?;
            dst.sync_all()?;
        }
        #[cfg(unix)]
        chown_root_and_chmod(&tmp_bin, 0o755)?;
        fs::rename(&tmp_bin, bin_dest)?;
    } else {
        #[cfg(unix)]
        chown_root_and_chmod(bin_dest, 0o755)?;
    }

    let plist = render_launchd_plist(INSTALLED_SERVICE_BIN);
    let plist_parent = plist_dest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("无法解析 LaunchDaemons 目录"))?;
    let tmp_plist = plist_parent.join(format!(".{LAUNCHD_LABEL}.plist.tmp.{}", Uuid::new_v4().simple()));
    {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&tmp_plist)?
        };
        #[cfg(not(unix))]
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_plist)?;
        f.write_all(plist.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    chown_root_and_chmod(&tmp_plist, 0o644)?;
    fs::rename(&tmp_plist, plist_dest)?;

    let status = Command::new("/bin/launchctl")
        .args(["bootstrap", "system", LAUNCHD_PLIST_PATH])
        .status()?;
    if !status.success() {
        anyhow::bail!("launchctl bootstrap system 失败: {status}");
    }
    Ok(())
}

pub fn uninstall_launchd_daemon() -> anyhow::Result<()> {
    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!("卸载 macOS LaunchDaemon 需要 root 权限，请使用 sudo 运行");
    }

    let _ = Command::new("/bin/launchctl")
        .args(["bootout", "system", LAUNCHD_PLIST_PATH])
        .status();
    if let Ok(meta) = fs::symlink_metadata(LAUNCHD_PLIST_PATH)
        && !meta.file_type().is_symlink()
    {
        fs::remove_file(LAUNCHD_PLIST_PATH)?;
    }
    Ok(())
}
