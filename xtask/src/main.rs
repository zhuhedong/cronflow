use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "xtask", about = "CoreFlow 跨平台构建、内核内置封装与安装包打包工具")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
#[allow(clippy::enum_variant_names)]
enum Cmd {
    /// 组装 macOS CoreFlow.app Bundle（自动内置可用代理内核，可选生成 .dmg 磁盘镜像）
    BundleMacos {
        #[arg(long)]
        release: bool,
        /// 额外通过 hdiutil 打包生成 target/bundle/CoreFlow.dmg（含 Applications 拖拽快捷方式）
        #[arg(long)]
        dmg: bool,
        /// 指定预下载内核目录（默认自动扫描 ./cores 与本地已安装内核目录）
        #[arg(long)]
        cores_dir: Option<PathBuf>,
        /// Cargo 交叉编译目标 triple（可选，例如 aarch64-apple-darwin）
        #[arg(long)]
        target: Option<String>,
        /// codesign 签名身份（默认 "-" 为 Ad-hoc 本地签名）
        #[arg(long, default_value = "-")]
        sign_identity: String,
    },
    /// 组装 Linux 便携分发目录（含 systemd 服务单元与 .desktop 桌面启动器）
    BundleLinux {
        #[arg(long)]
        release: bool,
        /// 指定预下载 Linux 内核目录
        #[arg(long)]
        cores_dir: Option<PathBuf>,
        /// Cargo 目标 triple（在非 Linux 宿主机打包时必须显式提供 *-linux-*）
        #[arg(long)]
        target: Option<String>,
    },
    /// 组装 Windows 便携分发目录（含 GUI、后台服务与预置内核目录）
    BundleWindows {
        #[arg(long)]
        release: bool,
        /// 指定预下载 Windows 内核目录
        #[arg(long)]
        cores_dir: Option<PathBuf>,
        /// Cargo 目标 triple（在非 Windows 宿主机打包时必须显式提供 *-windows-*）
        #[arg(long)]
        target: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BundleOs {
    Macos,
    Linux,
    Windows,
}

impl BundleOs {
    fn exe_suffix(self) -> &'static str {
        match self {
            Self::Windows => ".exe",
            Self::Macos | Self::Linux => "",
        }
    }

    fn host() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Linux
        }
    }

    fn matches_target_triple(self, triple: &str) -> bool {
        let lower = triple.to_ascii_lowercase();
        match self {
            Self::Macos => lower.contains("apple-darwin"),
            Self::Linux => lower.contains("linux"),
            Self::Windows => lower.contains("windows"),
        }
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::BundleMacos {
            release,
            dmg,
            cores_dir,
            target,
            sign_identity,
        } => bundle_macos(release, dmg, cores_dir, target.as_deref(), &sign_identity),
        Cmd::BundleLinux {
            release,
            cores_dir,
            target,
        } => bundle_linux(release, cores_dir, target.as_deref()),
        Cmd::BundleWindows {
            release,
            cores_dir,
            target,
        } => bundle_windows(release, cores_dir, target.as_deref()),
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask must reside inside workspace root")
        .to_path_buf()
}

fn cargo_target_base(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"))
}

fn resolve_artifact_dir(root: &Path, target: Option<&str>, release: bool) -> PathBuf {
    let profile = if release { "release" } else { "debug" };
    let base = cargo_target_base(root);
    match target {
        Some(triple) if !triple.trim().is_empty() => base.join(triple.trim()).join(profile),
        _ => base.join(profile),
    }
}

fn ensure_bundle_target_compatible(expected_os: BundleOs, target: Option<&str>) -> anyhow::Result<()> {
    match target.map(str::trim).filter(|t| !t.is_empty()) {
        Some(triple) => {
            if !expected_os.matches_target_triple(triple) {
                anyhow::bail!(
                    "目标 triple `{triple}` 与打包平台 `{expected_os:?}` 不匹配，拒绝生成错误架构产物"
                );
            }
        }
        None => {
            if BundleOs::host() != expected_os {
                anyhow::bail!(
                    "当前宿主机为 {:?}，不能在不指定 `--target` 的情况下直接打包 {:?} 分发包（防止将宿主机二进制错误打入目标包）",
                    BundleOs::host(),
                    expected_os
                );
            }
        }
    }
    Ok(())
}

fn build_workspace_bins(release: bool, target: Option<&str>) -> anyhow::Result<()> {
    let mut build = Command::new("cargo");
    build.args(["build", "-p", "coreflow-gui", "-p", "coreflow-service"]);
    if release {
        build.arg("--release");
    }
    if let Some(triple) = target.map(str::trim).filter(|t| !t.is_empty()) {
        build.args(["--target", triple]);
    }
    let status = build.status()?;
    if !status.success() {
        anyhow::bail!("cargo build 失败（退出码: {status}）");
    }
    Ok(())
}

fn matches_expected_binary_magic(bytes: &[u8], expected_os: BundleOs) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    match expected_os {
        BundleOs::Macos => {
            matches!(
                &bytes[..4],
                // Mach-O 32/64 (LE/BE) & Universal Fat binary (32/64)
                [0xfe, 0xed, 0xfa, 0xce]
                    | [0xce, 0xfa, 0xed, 0xfe]
                    | [0xfe, 0xed, 0xfa, 0xcf]
                    | [0xcf, 0xfa, 0xed, 0xfe]
                    | [0xca, 0xfe, 0xba, 0xbe]
                    | [0xbe, 0xba, 0xfe, 0xca]
                    | [0xca, 0xfe, 0xba, 0xbf]
                    | [0xbf, 0xba, 0xfe, 0xca]
            )
        }
        BundleOs::Linux => &bytes[..4] == b"\x7fELF",
        BundleOs::Windows => &bytes[..2] == b"MZ",
    }
}

fn file_matches_os_binary(path: &Path, expected_os: BundleOs) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    matches_expected_binary_magic(&magic, expected_os)
}

fn run_codesign(identity: &str, target: &Path) -> anyhow::Result<()> {
    let status = Command::new("codesign")
        .args(["--force", "--sign", identity])
        .arg(target)
        .status()?;
    if !status.success() {
        anyhow::bail!("codesign 签名失败: {} (status={status})", target.display());
    }
    Ok(())
}

fn bundle_macos(
    release: bool,
    dmg: bool,
    custom_cores_dir: Option<PathBuf>,
    target: Option<&str>,
    sign_identity: &str,
) -> anyhow::Result<()> {
    ensure_bundle_target_compatible(BundleOs::Macos, target)?;
    build_workspace_bins(release, target)?;

    let root = workspace_root();
    let artifact_dir = resolve_artifact_dir(&root, target, release);
    let bundle_root = cargo_target_base(&root).join("bundle");
    let app_dir = bundle_root.join("CoreFlow.app");
    let macos_dir = app_dir.join("Contents/MacOS");
    let res_dir = app_dir.join("Contents/Resources");
    let res_cores_dir = res_dir.join("cores");

    // Clean any stale previous app bundle so obsolete binaries/resources/signatures never linger
    if app_dir.exists() {
        fs::remove_dir_all(&app_dir)?;
    }
    fs::create_dir_all(&macos_dir)?;
    fs::create_dir_all(&res_cores_dir)?;

    fs::copy(
        root.join("platforms/macos/Info.plist"),
        app_dir.join("Contents/Info.plist"),
    )?;
    fs::copy(
        root.join("platforms/macos/com.coreflow.service.plist"),
        res_dir.join("com.coreflow.service.plist"),
    )?;
    fs::copy(
        root.join("platforms/macos/AppIcon.icns"),
        res_dir.join("AppIcon.icns"),
    )?;

    let gui_dst = macos_dir.join("coreflow-gui");
    let svc_dst = macos_dir.join("coreflow-service");
    copy_verified_executable(&artifact_dir.join("coreflow-gui"), &gui_dst, BundleOs::Macos)?;
    copy_verified_executable(
        &artifact_dir.join("coreflow-service"),
        &svc_dst,
        BundleOs::Macos,
    )?;

    let bundled_cores = copy_available_cores(
        &root,
        custom_cores_dir.as_deref(),
        &res_cores_dir,
        BundleOs::Macos,
    )?;

    if cfg!(target_os = "macos") {
        // Inside-out signing: sign embedded cores & helper binaries first, then main executable, then .app bundle
        for core_path in &bundled_cores {
            run_codesign(sign_identity, core_path)?;
        }
        run_codesign(sign_identity, &svc_dst)?;
        run_codesign(sign_identity, &gui_dst)?;
        run_codesign(sign_identity, &app_dir)?;

        let verify = Command::new("codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(&app_dir)
            .status()?;
        if !verify.success() {
            anyhow::bail!("codesign --verify --deep --strict 校验失败");
        }
    }

    println!(
        "macOS App Bundle 已生成: {}（内置内核数: {}）",
        app_dir.display(),
        bundled_cores.len()
    );

    if dmg {
        if !cfg!(target_os = "macos") {
            anyhow::bail!("生成 .dmg 镜像仅支持在 macOS 宿主机上使用 hdiutil 执行");
        }
        let dmg_path = bundle_root.join("CoreFlow.dmg");
        let stage_dir = bundle_root.join(".dmg-staging");
        if stage_dir.exists() {
            fs::remove_dir_all(&stage_dir)?;
        }
        fs::create_dir_all(&stage_dir)?;

        // Use ditto to preserve bundle permissions, extended attributes, and code signatures
        let ditto = Command::new("ditto")
            .arg(&app_dir)
            .arg(stage_dir.join("CoreFlow.app"))
            .status()?;
        if !ditto.success() {
            let _ = fs::remove_dir_all(&stage_dir);
            anyhow::bail!("ditto 复制 CoreFlow.app 到 DMG 暂存目录失败");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/Applications", stage_dir.join("Applications"))?;
        }

        let status = Command::new("hdiutil")
            .args(["create", "-volname", "CoreFlow", "-srcfolder"])
            .arg(&stage_dir)
            .args(["-ov", "-format", "UDZO"])
            .arg(&dmg_path)
            .status();
        let _ = fs::remove_dir_all(&stage_dir);

        let status = status?;
        if !status.success() {
            anyhow::bail!("hdiutil 创建 DMG 失败");
        }
        println!("macOS DMG 镜像已生成: {}", dmg_path.display());
    }

    Ok(())
}

fn bundle_linux(
    release: bool,
    custom_cores_dir: Option<PathBuf>,
    target: Option<&str>,
) -> anyhow::Result<()> {
    ensure_bundle_target_compatible(BundleOs::Linux, target)?;
    build_workspace_bins(release, target)?;

    let root = workspace_root();
    let artifact_dir = resolve_artifact_dir(&root, target, release);
    let out_dir = cargo_target_base(&root).join("bundle/coreflow-linux");
    if out_dir.exists() {
        fs::remove_dir_all(&out_dir)?;
    }
    let cores_dir = out_dir.join("cores");
    fs::create_dir_all(&cores_dir)?;

    copy_verified_executable(
        &artifact_dir.join("coreflow-gui"),
        &out_dir.join("coreflow-gui"),
        BundleOs::Linux,
    )?;
    copy_verified_executable(
        &artifact_dir.join("coreflow-service"),
        &out_dir.join("coreflow-service"),
        BundleOs::Linux,
    )?;
    let bundled = copy_available_cores(
        &root,
        custom_cores_dir.as_deref(),
        &cores_dir,
        BundleOs::Linux,
    )?;

    let systemd_unit = r#"[Unit]
Description=CoreFlow Privileged Proxy & TUN Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/coreflow/coreflow-service
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
"#;
    fs::write(out_dir.join("coreflow-service.service"), systemd_unit)?;

    let desktop_entry = r#"[Desktop Entry]
Type=Application
Name=CoreFlow
Comment=Cross-Platform Native Proxy Client
Exec=/opt/coreflow/coreflow-gui %u
Terminal=false
Categories=Network;Utility;
MimeType=x-scheme-handler/coreflow;x-scheme-handler/clash;x-scheme-handler/clashmeta;x-scheme-handler/flclash;
"#;
    fs::write(out_dir.join("coreflow.desktop"), desktop_entry)?;

    println!(
        "Linux 分发目录已生成: {}（内置内核数: {}）",
        out_dir.display(),
        bundled.len()
    );
    Ok(())
}

fn bundle_windows(
    release: bool,
    custom_cores_dir: Option<PathBuf>,
    target: Option<&str>,
) -> anyhow::Result<()> {
    ensure_bundle_target_compatible(BundleOs::Windows, target)?;
    build_workspace_bins(release, target)?;

    let root = workspace_root();
    let artifact_dir = resolve_artifact_dir(&root, target, release);
    let out_dir = cargo_target_base(&root).join("bundle/coreflow-windows");
    if out_dir.exists() {
        fs::remove_dir_all(&out_dir)?;
    }
    let cores_dir = out_dir.join("cores");
    fs::create_dir_all(&cores_dir)?;

    let ext = BundleOs::Windows.exe_suffix();
    let gui_name = format!("coreflow-gui{ext}");
    let svc_name = format!("coreflow-service{ext}");
    copy_verified_executable(
        &artifact_dir.join(&gui_name),
        &out_dir.join(&gui_name),
        BundleOs::Windows,
    )?;
    copy_verified_executable(
        &artifact_dir.join(&svc_name),
        &out_dir.join(&svc_name),
        BundleOs::Windows,
    )?;
    let bundled = copy_available_cores(
        &root,
        custom_cores_dir.as_deref(),
        &cores_dir,
        BundleOs::Windows,
    )?;

    // Copy optional wintun.dll next to coreflow-service.exe when pre-staged in cores_dir
    for dir in custom_cores_dir
        .iter()
        .cloned()
        .chain(std::iter::once(root.join("cores")))
    {
        let dll = dir.join("wintun.dll");
        if dll.is_file() && file_matches_os_binary(&dll, BundleOs::Windows) {
            fs::copy(&dll, out_dir.join("wintun.dll"))?;
            break;
        }
    }

    println!(
        "Windows 分发目录已生成: {}（内置内核数: {}）",
        out_dir.display(),
        bundled.len()
    );
    Ok(())
}

fn copy_available_cores(
    root: &Path,
    custom_dir: Option<&Path>,
    dst_cores_dir: &Path,
    expected_os: BundleOs,
) -> anyhow::Result<Vec<PathBuf>> {
    let mut candidate_dirs = Vec::new();
    if let Some(d) = custom_dir {
        candidate_dirs.push(d.to_path_buf());
    }
    candidate_dirs.push(root.join("cores"));

    // Only probe host local data directories when packaging for the same OS
    if BundleOs::host() == expected_os {
        if let Ok(home) = std::env::var("HOME") {
            let h = PathBuf::from(home);
            candidate_dirs.push(h.join("Library/Application Support/CoreFlow/cores"));
            candidate_dirs.push(h.join("Library/Application Support/CoreFlow/service/cores"));
            candidate_dirs.push(h.join(".local/share/coreflow/cores"));
        }
        candidate_dirs.push(PathBuf::from("/Library/Application Support/CoreFlow/cores"));
    }

    let ext = expected_os.exe_suffix();
    let mut copied = Vec::new();
    for bin_base in ["mihomo", "sing-box", "xray"] {
        let fname = format!("{bin_base}{ext}");
        for dir in &candidate_dirs {
            let src = dir.join(&fname);
            if src.is_file() && file_matches_os_binary(&src, expected_os) {
                let dst = dst_cores_dir.join(&fname);
                copy_executable(&src, &dst)?;
                copied.push(dst);
                break;
            }
        }
    }
    Ok(copied)
}

fn copy_verified_executable(
    src: &Path,
    dst: &Path,
    expected_os: BundleOs,
) -> anyhow::Result<()> {
    if !src.is_file() {
        anyhow::bail!("找不到编译产物: {}", src.display());
    }
    if !file_matches_os_binary(src, expected_os) {
        anyhow::bail!(
            "二进制格式校验失败: {} 不符合目标平台 {:?} 的可执行格式",
            src.display(),
            expected_os
        );
    }
    copy_executable(src, dst)
}

fn copy_executable(src: &Path, dst: &Path) -> anyhow::Result<()> {
    fs::copy(src, dst)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_magic_detection_separates_macos_linux_windows() {
        assert!(matches_expected_binary_magic(
            &[0xcf, 0xfa, 0xed, 0xfe],
            BundleOs::Macos
        ));
        assert!(matches_expected_binary_magic(
            &[0xca, 0xfe, 0xba, 0xbe],
            BundleOs::Macos
        ));
        assert!(!matches_expected_binary_magic(b"\x7fELF", BundleOs::Macos));
        assert!(matches_expected_binary_magic(b"\x7fELF", BundleOs::Linux));
        assert!(!matches_expected_binary_magic(
            &[0xcf, 0xfa, 0xed, 0xfe],
            BundleOs::Linux
        ));
        assert!(matches_expected_binary_magic(b"MZ\x90\x00", BundleOs::Windows));
        assert!(!matches_expected_binary_magic(
            &[0xcf, 0xfa, 0xed, 0xfe],
            BundleOs::Windows
        ));
    }

    #[test]
    fn target_triple_validation_prevents_cross_os_mismatch() {
        assert!(ensure_bundle_target_compatible(
            BundleOs::Linux,
            Some("x86_64-unknown-linux-gnu")
        )
        .is_ok());
        assert!(ensure_bundle_target_compatible(
            BundleOs::Linux,
            Some("aarch64-apple-darwin")
        )
        .is_err());
        assert!(ensure_bundle_target_compatible(
            BundleOs::Windows,
            Some("x86_64-pc-windows-msvc")
        )
        .is_ok());
        assert_eq!(BundleOs::Windows.exe_suffix(), ".exe");
        assert_eq!(BundleOs::Linux.exe_suffix(), "");
    }
}
