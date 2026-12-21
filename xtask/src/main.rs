use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "xtask",
    about = "CoreFlow 跨平台构建、内核内置封装与安装包打包工具"
)]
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
        /// 额外通过 dpkg-deb 生成 target/bundle/coreflow_<版本>_<架构>.deb
        #[arg(long)]
        deb: bool,
    },
    /// 重新生成 licenses/RUST_DEPENDENCIES.md（--check：仅校验是否与 Cargo.lock 一致）
    Licenses {
        #[arg(long)]
        check: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BundleArch {
    Aarch64,
    X86_64,
}

impl BundleArch {
    fn host() -> Option<Self> {
        if cfg!(target_arch = "aarch64") {
            Some(Self::Aarch64)
        } else if cfg!(target_arch = "x86_64") {
            Some(Self::X86_64)
        } else {
            None
        }
    }

    fn from_target_triple(triple: &str) -> Option<Self> {
        let arch = triple
            .trim()
            .split('-')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        match arch.as_str() {
            "aarch64" | "arm64" | "arm64e" => Some(Self::Aarch64),
            "x86_64" | "amd64" => Some(Self::X86_64),
            _ => None,
        }
    }

    fn macho_cputype(self) -> u32 {
        match self {
            Self::Aarch64 => 0x0100_000c, // CPU_TYPE_ARM64
            Self::X86_64 => 0x0100_0007,  // CPU_TYPE_X86_64
        }
    }

    fn elf_e_machine(self) -> u16 {
        match self {
            Self::Aarch64 => 0x00b7, // EM_AARCH64
            Self::X86_64 => 0x003e,  // EM_X86_64
        }
    }

    fn pe_machine(self) -> u16 {
        match self {
            Self::Aarch64 => 0xaa64, // IMAGE_FILE_MACHINE_ARM64
            Self::X86_64 => 0x8664,  // IMAGE_FILE_MACHINE_AMD64
        }
    }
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
            deb,
        } => bundle_linux(release, cores_dir, target.as_deref(), deb),
        Cmd::BundleWindows {
            release,
            cores_dir,
            target,
        } => bundle_windows(release, cores_dir, target.as_deref()),
        Cmd::Licenses { check } => generate_dependency_licenses(check),
    }
}

/// Renders the license table of every crate compiled into the shipped binaries (normal and build
/// dependencies of the workspace members across all targets).
fn render_dependency_licenses(metadata: &serde_json::Value) -> anyhow::Result<String> {
    use std::collections::{BTreeSet, HashMap, HashSet};

    let workspace: HashSet<&str> = metadata["workspace_members"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("cargo metadata: missing workspace_members"))?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let nodes: HashMap<&str, &serde_json::Value> = metadata["resolve"]["nodes"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("cargo metadata: missing resolve graph"))?
        .iter()
        .filter_map(|n| Some((n["id"].as_str()?, n)))
        .collect();
    let packages: HashMap<&str, &serde_json::Value> = metadata["packages"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("cargo metadata: missing packages"))?
        .iter()
        .filter_map(|p| Some((p["id"].as_str()?, p)))
        .collect();

    let mut seen: HashSet<&str> = HashSet::new();
    let mut stack: Vec<&str> = workspace.iter().copied().collect();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let Some(node) = nodes.get(id) else {
            continue;
        };
        for dep in node["deps"].as_array().into_iter().flatten() {
            let shipped = dep["dep_kinds"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|k| k["kind"].is_null() || k["kind"].as_str() == Some("build"));
            if shipped && let Some(pkg) = dep["pkg"].as_str() {
                stack.push(pkg);
            }
        }
    }

    let mut rows: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    for id in seen.iter().filter(|id| !workspace.contains(*id)) {
        let Some(pkg) = packages.get(id) else {
            continue;
        };
        let name = pkg["name"].as_str().unwrap_or_default().to_string();
        let license = pkg["license"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| "see crate license file".to_string());
        rows.insert((
            name.to_ascii_lowercase(),
            format!(
                "| {name} | {} | {license} | {} |",
                pkg["version"].as_str().unwrap_or_default(),
                pkg["repository"].as_str().unwrap_or_default()
            ),
            String::new(),
            String::new(),
        ));
    }

    let mut out = String::from(
        "# Rust dependencies\n\n\
Crates compiled into the CoreFlow binaries (normal and build dependencies of the workspace,\n\
all target platforms), with the SPDX license expression declared by each crate.\n\
Regenerate with `cargo xtask licenses` after changing `Cargo.lock`.\n\n\
| Crate | Version | License | Repository |\n|---|---|---|---|\n",
    );
    for (_, line, _, _) in rows {
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

fn generate_dependency_licenses(check: bool) -> anyhow::Result<()> {
    let root = workspace_root();
    let output = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string()))
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(&root)
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let rendered = render_dependency_licenses(&metadata)?;
    let path = root.join("licenses/RUST_DEPENDENCIES.md");
    if check {
        let current = fs::read_to_string(&path).unwrap_or_default();
        if current != rendered {
            anyhow::bail!(
                "{} is out of date; run `cargo xtask licenses`",
                path.display()
            );
        }
        println!("{} is up to date", path.display());
    } else {
        fs::write(&path, rendered)?;
        println!("Wrote {}", path.display());
    }
    Ok(())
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

fn ensure_bundle_target_compatible(
    expected_os: BundleOs,
    target: Option<&str>,
) -> anyhow::Result<BundleArch> {
    match target.map(str::trim).filter(|t| !t.is_empty()) {
        Some(triple) => {
            if !expected_os.matches_target_triple(triple) {
                anyhow::bail!(
                    "目标 triple `{triple}` 与打包平台 `{expected_os:?}` 不匹配，拒绝生成错误架构产物"
                );
            }
            BundleArch::from_target_triple(triple).ok_or_else(|| {
                anyhow::anyhow!(
                    "不支持的目标 CPU 架构 triple `{triple}`（仅支持 x86_64/amd64 与 aarch64/arm64）"
                )
            })
        }
        None => {
            if BundleOs::host() != expected_os {
                anyhow::bail!(
                    "当前宿主机为 {:?}，不能在不指定 `--target` 的情况下直接打包 {:?} 分发包（防止将宿主机二进制错误打入目标包）",
                    BundleOs::host(),
                    expected_os
                );
            }
            BundleArch::host().ok_or_else(|| {
                anyhow::anyhow!(
                    "无法识别当前宿主机 CPU 架构，请通过 `--target` 显式指定目标 triple"
                )
            })
        }
    }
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

fn read_u32_endian(bytes: &[u8], big_endian: bool) -> u32 {
    let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if big_endian {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    }
}

fn matches_macho_header(bytes: &[u8], expected_arch: BundleArch) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let target_cpu = expected_arch.macho_cputype();
    match &bytes[..4] {
        // 64-bit Mach-O little-endian (MH_CIGAM_64 on byte stream: cf fa ed fe)
        [0xcf, 0xfa, 0xed, 0xfe] => read_u32_endian(&bytes[4..8], false) == target_cpu,
        // 64-bit Mach-O big-endian (MH_MAGIC_64: fe ed fa cf)
        [0xfe, 0xed, 0xfa, 0xcf] => read_u32_endian(&bytes[4..8], true) == target_cpu,
        // Universal Fat Mach-O 32-bit offsets (`fat_arch` = 20 bytes) & 64-bit offsets (`fat_arch_64` = 32 bytes)
        [0xca, 0xfe, 0xba, 0xbe]
        | [0xbe, 0xba, 0xfe, 0xca]
        | [0xca, 0xfe, 0xba, 0xbf]
        | [0xbf, 0xba, 0xfe, 0xca] => {
            let big_endian = bytes[0] == 0xca;
            let stride = if matches!(bytes[3], 0xbf) || matches!(bytes[0], 0xbf) {
                32usize
            } else {
                20usize
            };
            let nfat_arch = read_u32_endian(&bytes[4..8], big_endian) as usize;
            // Reject empty headers and Java .class files (which share 0xcafebabe with major_version >= 45)
            if nfat_arch == 0 || nfat_arch > 32 {
                return false;
            }
            let Some(required_len) = nfat_arch.checked_mul(stride).and_then(|n| n.checked_add(8))
            else {
                return false;
            };
            if bytes.len() < required_len {
                return false;
            }
            (0..nfat_arch).any(|idx| {
                let off = 8 + idx * stride;
                read_u32_endian(&bytes[off..off + 4], big_endian) == target_cpu
            })
        }
        _ => false,
    }
}

fn matches_elf_header(bytes: &[u8], expected_arch: BundleArch) -> bool {
    if bytes.len() < 20 || &bytes[..4] != b"\x7fELF" {
        return false;
    }
    // Require 64-bit ELF (ELFCLASS64 = 2)
    if bytes[4] != 2 {
        return false;
    }
    let e_machine = match bytes[5] {
        1 => u16::from_le_bytes([bytes[18], bytes[19]]), // ELFDATA2LSB
        2 => u16::from_be_bytes([bytes[18], bytes[19]]), // ELFDATA2MSB
        _ => return false,
    };
    e_machine == expected_arch.elf_e_machine()
}

fn matches_pe_header(bytes: &[u8], expected_arch: BundleArch) -> bool {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    let Some(min_end) = pe_off.checked_add(6) else {
        return false;
    };
    if bytes.len() < min_end || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return false;
    }
    let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
    machine == expected_arch.pe_machine()
}

fn matches_expected_binary_header(
    bytes: &[u8],
    expected_os: BundleOs,
    expected_arch: BundleArch,
) -> bool {
    match expected_os {
        BundleOs::Macos => matches_macho_header(bytes, expected_arch),
        BundleOs::Linux => matches_elf_header(bytes, expected_arch),
        BundleOs::Windows => matches_pe_header(bytes, expected_arch),
    }
}

fn file_matches_os_binary(path: &Path, expected_os: BundleOs, expected_arch: BundleArch) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 4096];
    let mut filled = 0usize;
    while filled < header.len() {
        match f.read(&mut header[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    matches_expected_binary_header(&header[..filled], expected_os, expected_arch)
}

fn codesign_flag_args(identity: &str) -> Vec<&str> {
    let id = identity.trim();
    if id == "-" || id.is_empty() {
        // Ad-hoc signatures also enable the Hardened Runtime so the privileged daemon's CDHash pin
        // cannot be bypassed with `DYLD_INSERT_LIBRARIES` injection into a trusted client.
        vec!["--force", "--options", "runtime", "--sign", "-"]
    } else {
        vec![
            "--force",
            "--options",
            "runtime",
            "--timestamp",
            "--sign",
            id,
        ]
    }
}

fn run_codesign(identity: &str, target: &Path) -> anyhow::Result<()> {
    let args = codesign_flag_args(identity);
    let status = Command::new("codesign").args(&args).arg(target).status()?;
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
    let expected_arch = ensure_bundle_target_compatible(BundleOs::Macos, target)?;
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
    copy_verified_executable(
        &artifact_dir.join("coreflow-gui"),
        &gui_dst,
        BundleOs::Macos,
        expected_arch,
    )?;
    copy_verified_executable(
        &artifact_dir.join("coreflow-service"),
        &svc_dst,
        BundleOs::Macos,
        expected_arch,
    )?;

    let bundled_cores = copy_available_cores(
        &root,
        custom_cores_dir.as_deref(),
        &res_cores_dir,
        BundleOs::Macos,
        expected_arch,
    )?;
    copy_license_files(&root, &res_dir.join("licenses"))?;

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
        "macOS App Bundle 已生成: {}（架构: {:?}, 内置内核数: {}）",
        app_dir.display(),
        expected_arch,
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
    deb: bool,
) -> anyhow::Result<()> {
    let expected_arch = ensure_bundle_target_compatible(BundleOs::Linux, target)?;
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
        expected_arch,
    )?;
    copy_verified_executable(
        &artifact_dir.join("coreflow-service"),
        &out_dir.join("coreflow-service"),
        BundleOs::Linux,
        expected_arch,
    )?;
    let bundled = copy_available_cores(
        &root,
        custom_cores_dir.as_deref(),
        &cores_dir,
        BundleOs::Linux,
        expected_arch,
    )?;
    copy_license_files(&root, &out_dir.join("licenses"))?;

    // Bundle scalable SVG and high-DPI PNG icons for Linux desktop environments
    let svg_icon_src = root.join("platforms/macos/AppIcon.svg");
    if svg_icon_src.is_file() {
        fs::copy(&svg_icon_src, out_dir.join("coreflow.svg"))?;
    }
    let png_icon_src = root.join("platforms/macos/icon-1024.png");
    if png_icon_src.is_file() {
        fs::copy(&png_icon_src, out_dir.join("coreflow.png"))?;
    }

    // Same hardened template `coreflow-service --install-systemd` renders.
    let systemd_unit =
        fs::read_to_string(root.join("platforms/linux/coreflow-service.service.in"))?
            .replace("@BINARY_PATH@", "/opt/coreflow/coreflow-service")
            .replace("@DATA_DIR@", "/var/lib/coreflow")
            .replace("@NOFILE_LIMIT@", "65536");
    fs::write(out_dir.join("coreflow-service.service"), systemd_unit)?;

    let desktop_entry = r#"[Desktop Entry]
Type=Application
Name=CoreFlow
Comment=Cross-Platform Native Proxy Client
Exec=/opt/coreflow/coreflow-gui %u
Icon=/opt/coreflow/coreflow.svg
StartupWMClass=coreflow-gui
Terminal=false
Categories=Network;Utility;
MimeType=x-scheme-handler/coreflow;x-scheme-handler/clash;x-scheme-handler/clashmeta;x-scheme-handler/flclash;
"#;
    fs::write(out_dir.join("coreflow.desktop"), desktop_entry)?;

    println!(
        "Linux 分发目录已生成: {}（架构: {:?}, 内置内核数: {}）",
        out_dir.display(),
        expected_arch,
        bundled.len()
    );
    if deb {
        let deb_path = build_deb_package(&root, &out_dir, expected_arch)?;
        println!("Debian 安装包已生成: {}", deb_path.display());
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        let ty = entry.file_type()?;
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Debian `control` file for the CoreFlow package.
fn render_deb_control(version: &str, arch: BundleArch) -> String {
    let deb_arch = match arch {
        BundleArch::X86_64 => "amd64",
        BundleArch::Aarch64 => "arm64",
    };
    format!(
        "Package: coreflow\n\
Version: {version}\n\
Architecture: {deb_arch}\n\
Maintainer: CoreFlow maintainers <coreflow@users.noreply.github.com>\n\
Section: net\n\
Priority: optional\n\
Depends: libc6, libdbus-1-3, libfontconfig1, libxkbcommon0, libwayland-client0, pkexec | policykit-1\n\
Homepage: https://github.com/zhuhedong/cronflow\n\
Description: Cross-platform native proxy client\n \
CoreFlow manages sing-box, Mihomo and Xray-core with system proxy and TUN modes.\n \
The privileged TUN service is installed from the app through pkexec and is bound to the\n \
desktop user who authorized it.\n"
    )
}

/// Builds `coreflow_<version>_<arch>.deb` from the Linux bundle directory with `dpkg-deb`.
fn build_deb_package(root: &Path, bundle_dir: &Path, arch: BundleArch) -> anyhow::Result<PathBuf> {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    let version = env!("CARGO_PKG_VERSION");
    let stage = cargo_target_base(root).join("bundle/deb-stage");
    if stage.exists() {
        fs::remove_dir_all(&stage)?;
    }
    copy_dir_recursive(bundle_dir, &stage.join("opt/coreflow"))?;
    let apps = stage.join("usr/share/applications");
    fs::create_dir_all(&apps)?;
    fs::copy(
        bundle_dir.join("coreflow.desktop"),
        apps.join("coreflow.desktop"),
    )?;
    let svg = bundle_dir.join("coreflow.svg");
    if svg.is_file() {
        let icons = stage.join("usr/share/icons/hicolor/scalable/apps");
        fs::create_dir_all(&icons)?;
        fs::copy(&svg, icons.join("coreflow.svg"))?;
    }
    let debian = stage.join("DEBIAN");
    fs::create_dir_all(&debian)?;
    fs::write(debian.join("control"), render_deb_control(version, arch))?;
    // Stop the privileged service (installed from the app) before its files are removed.
    let prerm = "#!/bin/sh\nset -e\nif [ \"$1\" = remove ] && command -v systemctl >/dev/null 2>&1; then\n  systemctl disable --now coreflow-service >/dev/null 2>&1 || true\nfi\nexit 0\n";
    fs::write(debian.join("prerm"), prerm)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&debian, fs::Permissions::from_mode(0o755))?;
        fs::set_permissions(debian.join("prerm"), fs::Permissions::from_mode(0o755))?;
    }

    let deb_arch = match arch {
        BundleArch::X86_64 => "amd64",
        BundleArch::Aarch64 => "arm64",
    };
    let out = cargo_target_base(root).join(format!("bundle/coreflow_{version}_{deb_arch}.deb"));
    let status = Command::new("dpkg-deb")
        .args(["--build", "--root-owner-group"])
        .arg(&stage)
        .arg(&out)
        .status()
        .map_err(|e| anyhow::anyhow!("无法运行 dpkg-deb（请在 Debian/Ubuntu 上打包）: {e}"))?;
    if !status.success() {
        anyhow::bail!("dpkg-deb 打包失败 (status={status})");
    }
    Ok(out)
}

fn bundle_windows(
    release: bool,
    custom_cores_dir: Option<PathBuf>,
    target: Option<&str>,
) -> anyhow::Result<()> {
    let expected_arch = ensure_bundle_target_compatible(BundleOs::Windows, target)?;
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
        expected_arch,
    )?;
    copy_verified_executable(
        &artifact_dir.join(&svc_name),
        &out_dir.join(&svc_name),
        BundleOs::Windows,
        expected_arch,
    )?;
    let bundled = copy_available_cores(
        &root,
        custom_cores_dir.as_deref(),
        &cores_dir,
        BundleOs::Windows,
        expected_arch,
    )?;
    copy_license_files(&root, &out_dir.join("licenses"))?;

    // Copy optional wintun.dll both next to coreflow-service.exe (for WinTunSplitBackend) and into
    // cores/wintun.dll (next to sing-box.exe & mihomo.exe, which use LOAD_LIBRARY_SEARCH_APPLICATION_DIR).
    for dir in custom_cores_dir
        .iter()
        .cloned()
        .chain(std::iter::once(root.join("cores")))
    {
        let dll = dir.join("wintun.dll");
        if dll.is_file() && file_matches_os_binary(&dll, BundleOs::Windows, expected_arch) {
            fs::copy(&dll, out_dir.join("wintun.dll"))?;
            fs::copy(&dll, cores_dir.join("wintun.dll"))?;
            break;
        }
    }

    println!(
        "Windows 分发目录已生成: {}（架构: {:?}, 内置内核数: {}）",
        out_dir.display(),
        expected_arch,
        bundled.len()
    );
    Ok(())
}

/// Ships CoreFlow's license plus the licenses / source notices of the bundled third-party cores
/// (GPL-3.0 sing-box & mihomo, MPL-2.0 Xray-core, Wintun prebuilt binaries license).
fn copy_license_files(root: &Path, dst_dir: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dst_dir)?;
    fs::copy(root.join("LICENSE"), dst_dir.join("LICENSE"))?;
    fs::copy(
        root.join("THIRD_PARTY_NOTICES.md"),
        dst_dir.join("THIRD_PARTY_NOTICES.md"),
    )?;
    for entry in fs::read_dir(root.join("licenses"))? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            fs::copy(entry.path(), dst_dir.join(entry.file_name()))?;
        }
    }
    Ok(())
}

fn copy_available_cores(
    root: &Path,
    custom_dir: Option<&Path>,
    dst_cores_dir: &Path,
    expected_os: BundleOs,
    expected_arch: BundleArch,
) -> anyhow::Result<Vec<PathBuf>> {
    let mut candidate_dirs = Vec::new();
    if let Some(d) = custom_dir {
        candidate_dirs.push(d.to_path_buf());
    }
    candidate_dirs.push(root.join("cores"));

    // Only probe host local data directories when packaging for the exact same OS & CPU architecture
    if BundleOs::host() == expected_os && BundleArch::host() == Some(expected_arch) {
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
            if src.is_file() && file_matches_os_binary(&src, expected_os, expected_arch) {
                let dst = dst_cores_dir.join(&fname);
                copy_executable(&src, &dst)?;
                copied.push(dst);
                // Xray-core resolves `geoip:` / `geosite:` rules from data files next to its binary.
                if bin_base == "xray" {
                    for data in ["geoip.dat", "geosite.dat"] {
                        let data_src = dir.join(data);
                        if !data_src.is_file() {
                            anyhow::bail!(
                                "{} 缺少 Xray 规则数据文件 {data}（请与 xray 一同放入内核目录）",
                                dir.display()
                            );
                        }
                        fs::copy(&data_src, dst_cores_dir.join(data))?;
                    }
                }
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
    expected_arch: BundleArch,
) -> anyhow::Result<()> {
    if !src.is_file() {
        anyhow::bail!("找不到编译产物: {}", src.display());
    }
    if !file_matches_os_binary(src, expected_os, expected_arch) {
        anyhow::bail!(
            "二进制架构/格式校验失败: {} 不符合目标平台 {:?} ({:?}) 的可执行格式",
            src.display(),
            expected_os,
            expected_arch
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

    fn fake_macho_64_le(cputype: u32) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        out[4..8].copy_from_slice(&cputype.to_le_bytes());
        out
    }

    fn fake_fat_macho_be(cputypes: &[u32], fat64: bool) -> Vec<u8> {
        let stride = if fat64 { 32 } else { 20 };
        let mut out = vec![0u8; 8 + cputypes.len() * stride];
        out[..4].copy_from_slice(if fat64 {
            &[0xca, 0xfe, 0xba, 0xbf]
        } else {
            &[0xca, 0xfe, 0xba, 0xbe]
        });
        out[4..8].copy_from_slice(&(cputypes.len() as u32).to_be_bytes());
        for (i, &cpu) in cputypes.iter().enumerate() {
            let off = 8 + i * stride;
            out[off..off + 4].copy_from_slice(&cpu.to_be_bytes());
        }
        out
    }

    fn fake_elf64_le(e_machine: u16) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2; // ELFCLASS64
        out[5] = 1; // ELFDATA2LSB
        out[18..20].copy_from_slice(&e_machine.to_le_bytes());
        out
    }

    fn fake_pe64(machine: u16, pe_offset: u32) -> Vec<u8> {
        let off = pe_offset as usize;
        let mut out = vec![0u8; off + 16];
        out[..2].copy_from_slice(b"MZ");
        out[0x3c..0x40].copy_from_slice(&pe_offset.to_le_bytes());
        out[off..off + 4].copy_from_slice(b"PE\0\0");
        out[off + 4..off + 6].copy_from_slice(&machine.to_le_bytes());
        out
    }

    #[test]
    fn macho_arch_header_rejects_cross_arch_core_poisoning() {
        let arm64 = fake_macho_64_le(0x0100_000c);
        let x64 = fake_macho_64_le(0x0100_0007);

        assert!(matches_expected_binary_header(
            &arm64,
            BundleOs::Macos,
            BundleArch::Aarch64
        ));
        assert!(!matches_expected_binary_header(
            &arm64,
            BundleOs::Macos,
            BundleArch::X86_64
        ));
        assert!(matches_expected_binary_header(
            &x64,
            BundleOs::Macos,
            BundleArch::X86_64
        ));
        assert!(!matches_expected_binary_header(
            &x64,
            BundleOs::Macos,
            BundleArch::Aarch64
        ));

        // Universal Fat Mach-O (32-bit & 64-bit) containing both slices matches both targets
        let universal = fake_fat_macho_be(&[0x0100_0007, 0x0100_000c], false);
        assert!(matches_expected_binary_header(
            &universal,
            BundleOs::Macos,
            BundleArch::Aarch64
        ));
        assert!(matches_expected_binary_header(
            &universal,
            BundleOs::Macos,
            BundleArch::X86_64
        ));

        // Single-arch Fat Mach-O 64-bit with ARM64 only must NOT match X86_64
        let arm_only_fat64 = fake_fat_macho_be(&[0x0100_000c], true);
        assert!(matches_expected_binary_header(
            &arm_only_fat64,
            BundleOs::Macos,
            BundleArch::Aarch64
        ));
        assert!(!matches_expected_binary_header(
            &arm_only_fat64,
            BundleOs::Macos,
            BundleArch::X86_64
        ));

        // Java .class file (0xcafebabe, minor=0, major=61) must be rejected
        let java_class = [0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x3d, 0, 0, 0, 0];
        assert!(!matches_expected_binary_header(
            &java_class,
            BundleOs::Macos,
            BundleArch::Aarch64
        ));
    }

    #[test]
    fn elf_and_pe_headers_verify_exact_cpu_machine() {
        let elf_arm64 = fake_elf64_le(0x00b7);
        let elf_x64 = fake_elf64_le(0x003e);

        assert!(matches_expected_binary_header(
            &elf_arm64,
            BundleOs::Linux,
            BundleArch::Aarch64
        ));
        assert!(!matches_expected_binary_header(
            &elf_arm64,
            BundleOs::Linux,
            BundleArch::X86_64
        ));
        assert!(matches_expected_binary_header(
            &elf_x64,
            BundleOs::Linux,
            BundleArch::X86_64
        ));
        assert!(!matches_expected_binary_header(
            &elf_x64,
            BundleOs::Linux,
            BundleArch::Aarch64
        ));
        assert!(!matches_expected_binary_header(
            &elf_x64,
            BundleOs::Macos,
            BundleArch::X86_64
        ));

        let pe_x64 = fake_pe64(0x8664, 0x100);
        let pe_arm64 = fake_pe64(0xaa64, 0x180);

        assert!(matches_expected_binary_header(
            &pe_x64,
            BundleOs::Windows,
            BundleArch::X86_64
        ));
        assert!(!matches_expected_binary_header(
            &pe_x64,
            BundleOs::Windows,
            BundleArch::Aarch64
        ));
        assert!(matches_expected_binary_header(
            &pe_arm64,
            BundleOs::Windows,
            BundleArch::Aarch64
        ));
        assert!(!matches_expected_binary_header(
            &pe_arm64,
            BundleOs::Windows,
            BundleArch::X86_64
        ));
        assert!(!matches_expected_binary_header(
            b"MZ\x90\x00",
            BundleOs::Windows,
            BundleArch::X86_64
        ));
    }

    #[test]
    fn codesign_flags_enable_hardened_runtime_for_developer_id() {
        let control = render_deb_control("1.2.3", BundleArch::X86_64);
        assert!(control.contains("Package: coreflow\nVersion: 1.2.3\nArchitecture: amd64\n"));
        assert!(control.ends_with('\n'));
        assert_eq!(
            codesign_flag_args("-"),
            vec!["--force", "--options", "runtime", "--sign", "-"]
        );
        assert_eq!(
            codesign_flag_args("Developer ID Application: CoreFlow (TEAMID)"),
            vec![
                "--force",
                "--options",
                "runtime",
                "--timestamp",
                "--sign",
                "Developer ID Application: CoreFlow (TEAMID)",
            ]
        );
    }

    #[test]
    fn target_triple_validation_prevents_cross_os_and_resolves_arch() {
        assert_eq!(
            ensure_bundle_target_compatible(BundleOs::Linux, Some("x86_64-unknown-linux-gnu"))
                .unwrap(),
            BundleArch::X86_64
        );
        assert_eq!(
            ensure_bundle_target_compatible(BundleOs::Linux, Some("aarch64-unknown-linux-gnu"))
                .unwrap(),
            BundleArch::Aarch64
        );
        assert!(
            ensure_bundle_target_compatible(BundleOs::Linux, Some("aarch64-apple-darwin")).is_err()
        );
        assert_eq!(
            ensure_bundle_target_compatible(BundleOs::Windows, Some("x86_64-pc-windows-msvc"))
                .unwrap(),
            BundleArch::X86_64
        );
        assert_eq!(
            ensure_bundle_target_compatible(BundleOs::Windows, Some("aarch64-pc-windows-msvc"))
                .unwrap(),
            BundleArch::Aarch64
        );
        assert!(
            ensure_bundle_target_compatible(BundleOs::Linux, Some("riscv64gc-unknown-linux-gnu"))
                .is_err()
        );
        assert_eq!(BundleOs::Windows.exe_suffix(), ".exe");
        assert_eq!(BundleOs::Linux.exe_suffix(), "");
    }
}
