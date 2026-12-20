# CoreFlow

**全能型跨平台纯原生桌面代理客户端**（**Rust + GPUI / `gpui-kit` + 多内核 Sidecar 隔离**）：既完整兼容 **Clash / Mihomo 订阅生态**（无损导入多层嵌套策略组、Smart 智能优选组、远程规则集与分流规则，内置 Sub-Store 清洗与 JS 覆写引擎），又把**独立自建节点与多跳链式编排**作为原生一等公民，无需把单机节点硬塞进订阅文件即可与机场订阅无缝混用。

完整系统设计方案见 [docs/architecture.md](docs/architecture.md)。

## 核心特性与架构概览

- **`crates/coreflow-ir`**：Unified IR 统一中间表示，完整覆盖 **15 种主流与历史协议**（VLESS Reality/Vision、VMess、Hysteria2 含端口跳跃、Hysteria v1、TUIC v5、AnyTLS、Shadowsocks/SS-2022、ShadowsocksR、Snell v3–v5、Mieru、WireGuard、Trojan、SOCKS5、HTTP Proxy、SSH + `smux`/`tfo`/`mtls` 拨号增强）双向分享链接解析；**无损 Clash/Mihomo 订阅完整拓扑解析**（嵌套 `proxy-groups`、LightGBM `smart` 组、`rule-providers` 与 **16 类含 `AND`/`OR`/`NOT` 复合流量规则**）；内置 **Sub-Store 节点正则筛选、重命名、26 国/地区旗帜自动注入与去重管线**；VPS 服务端配置一键反推导出；SQLite WAL + 跨平台系统凭据库（macOS Keychain / Windows DPAPI / Linux Secret Service）信封加密与 `.cfbak`（Argon2id）加密备份。
- **`crates/coreflow-adapter`**：`sing-box` / `Mihomo` / `Xray-core` 三内核统一编译器、静态兼容性矩阵、**结构化 YAML Deep Merge**（支持 `prepend-rules` / `append-rules` 与 `PROXY` 占位符自动替换）+ **RFC 7396 JSON Merge Patch** + **JavaScript `function main(config, profileName)` 脚本覆写引擎**（内置 Override Hub 常用模板）、GitHub 镜像加速与自动回退、并发 TCPing / HTTP 204 测速与实时监控聚合。
- **`crates/coreflow-divert`**：跨平台透明拦截与系统代理后端 —— macOS 双栈 **IPv4 + IPv6 `utun` 分流**（`198.18.0.1/15` + `fc00::1/18` 防 IPv6 泄漏）与 Darwin `libproc` 应用识别、Windows **Wintun + WinINet 注册表系统代理**、Linux **`/dev/net/tun` + `/proc` 套接字归属 + `gsettings` 系统代理**。
- **`crates/coreflow-service`**：后台守护服务（支持 GUI 免 root 自动拉起普通用户模式 + 一键原生弹窗授权安装 LaunchDaemon 提权模式）、macOS `SCDynamicStore` 毫秒级切网监听 + IOKit 睡眠唤醒无缝重连、Fail-Safe 原子网络快照守卫、内置 `.app/Contents/Resources/cores` 内核自动发现与 SHA-256 校验更新。
- **`crates/coreflow-gui`**：基于 `gpui-kit` 的纯原生 GPU 渲染工作台（总览、节点/订阅/策略池、多跳链式编排、精细分流与 On-Demand、连接与审计监控、设置六大模块）、**动态系统菜单栏控制中心**（实时上下行网速显示 + 路由模式/内核模式/策略组与节点快捷切换菜单）、**Theme Hub 双模主题商店**（6 套日夜双模精选主题 + 自定义 `.json` 主题扩展）与多行代码覆写编辑器。
- **`xtask`**：跨平台分发打包工具（自动封装内置代理内核、一键生成 macOS `.app` 与 `.dmg` 磁盘镜像，以及 Linux / Windows 分发目录）。

## 平台支持

| | macOS | Windows | Linux |
| :--- | :--- | :--- | :--- |
| 系统代理模式（免提权） | 支持 | 支持（WinINet） | 支持（GNOME / KDE） |
| TUN 模式 | 支持（LaunchDaemon） | 支持（SCM 系统服务 + Wintun） | 支持（systemd + TUN） |
| 安装包 | 分架构 `.dmg` | `.zip` + 安装器 | `.tar.gz` + `.deb` |

Network Extension（方案 B）尚未实现。「HTTP 抓包」只记录明文 HTTP 请求与 HTTPS `CONNECT` 目标，不解密 HTTPS，也不需要安装根证书。

## 安全模型

- 系统服务（root / LocalSystem）只接受安装时授权的客户端：macOS 校验审计令牌对应代码签名（需 Hardened Runtime + Team ID 或登记的 CDHash），Linux 只接受授权安装的桌面用户 UID，Windows 的命名管道与令牌只授权给安装用户 SID。应用升级或重新编译后若被拒绝，客户端会提示重新执行「一键授权启用守护服务」并临时改用免提权的用户态服务。
- 系统服务以安全策略收口内核配置：日志 / 缓存 / 外部 UI 等文件路径不得逃出内核工作目录，禁止拉起外部程序的出站；JS 覆写在 `nobody` 沙箱（macOS / Linux）或无权限 Deno（Windows）中执行，绝不在 root / SYSTEM 进程内运行。
- 订阅拉取、WebDAV、出口检测、更新检查都在桌面客户端进程中完成，系统服务不处理这些网络请求。

## 快速开始

```bash
# 1. 运行全工作区编译与测试（工具链由 rust-toolchain.toml 固定为 1.100.1，MSRV 1.92）
cargo build --workspace
cargo test --workspace
# 使用真实内核做配置校验测试（目录内放 sing-box / mihomo / xray 与 geoip.dat / geosite.dat）
python3 scripts/ci/fetch_cores.py --os macos --arch arm64 --out cores
COREFLOW_TEST_CORES_DIR=$PWD/cores cargo test --workspace

# 2. 直接启动纯原生桌面客户端（未安装系统服务时将自动在后台拉起免 root 守护进程，系统代理即开即用；
#    如需 TUN 虚拟网卡全局分流，可在客户端内点击「一键授权启用 TUN 服务」弹窗完成安装）
cargo run -p coreflow-gui

# 3. 打包（自动内置 ./cores 中的内核与许可证文件）
cargo xtask bundle-macos --release --dmg --cores-dir ./cores
cargo xtask bundle-linux --release --cores-dir ./cores --deb     # 在 Linux 上执行
cargo xtask bundle-windows --release --cores-dir .\cores        # 在 Windows 上执行，再用 platforms/windows/coreflow.iss 生成安装器

# 4. 终端急救：任何异常情况下一键恢复宿主机 DNS、路由与系统代理
sudo ./target/release/coreflow-service --recover-network
```

## 开发约定

- 提交前执行 `cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace`；修改 `Cargo.lock` 后执行 `cargo xtask licenses` 更新 `licenses/RUST_DEPENDENCIES.md`。
- CI（`.github/workflows/ci.yml`）在 macOS、Linux、Windows 三平台全部通过后才会发布标签版本；更新检查使用的发布仓库由构建期 `COREFLOW_RELEASE_REPO` 决定（CI 自动设为当前仓库）。
- 许可证：CoreFlow 采用 Apache-2.0（`LICENSE`）；随包分发的第三方内核许可证见 `THIRD_PARTY_NOTICES.md` 与 `licenses/`。

