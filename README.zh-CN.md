<div align="center">
  <img src="platforms/macos/AppIcon.svg" width="96" height="96" alt="CoreFlow Logo" />
  <h1>CoreFlow</h1>
  <p><strong>跨平台纯原生桌面网络路由编排与流量诊断工作台</strong></p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/Rust-1.92%2B-orange.svg" alt="Rust MSRV: 1.92+" />
    <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-informational.svg" alt="Platforms" />
  </p>
  <p>
    <a href="README.md">English</a> | <strong>简体中文</strong>
  </p>
</div>

---

**CoreFlow** 是一款基于 **Rust** 与 **GPUI（`gpui-kit`）** 构建的跨平台纯原生桌面网络路由编排、分流策略管理与实时流量诊断工作台。

项目面向**企业混合办公与内网多网关接入、多环境研发测试联调、本地分流策略验证及进程级网络可观测性分析**等场景构建。系统采用“无特权 GPU 原生桌面端 + 按需授权后台守护服务 + 独立数据面子进程（Sidecar）”三层权限隔离架构，兼顾结构化拓扑配置管理（嵌套策略组、自适应延迟/负载均衡组与复合规则集）与独立网关端点及多跳链路编排能力。

> [!IMPORTANT]
> **合规提示**：本项目仅为通用本地网络路由配置、拓扑编排与流量诊断软件框架，**不内置、不提供、不托管、不出售亦不推广任何远程服务器、网关端点、外部配置源或任何形式的第三方网络接入服务**。使用前请务必阅读文末[合规与免责声明](#合规与免责声明)。

详细系统架构设计参见 [docs/architecture.zh-CN.md](docs/architecture.zh-CN.md)（[English](docs/architecture.md)）。

## 核心模块与工程架构

- **`crates/coreflow-ir`**：**统一中间表示（Unified IR）与安全存储层**。抽象标准网络代理与隧道端点（如 HTTP CONNECT、SOCKS5、SSH 隧道、WireGuard 及可扩展传输层安全封装）与多跳有向无环图（DAG）链路拓扑；无损解析结构化 YAML / JSON 路由拓扑（多层嵌套策略组、延迟优选/负载均衡组、远程规则集及 `AND` / `OR` / `NOT` 布尔复合分流规则）；内置端点正则筛选、标签规范化与去重流水线；采用 SQLite WAL 配合系统凭据库（macOS Keychain / Windows DPAPI / Linux Secret Service）实现信封加密存储，并支持 `.cfbak`（Argon2id）离线加密备份。
- **`crates/coreflow-adapter`**：**多后端统一配置编译器与遥测聚合层**。提供标准化配置编译管线与静态能力兼容性矩阵校验，将统一 IR 编译为外部独立数据面子进程（Sidecar）所需的运行时配置；内置结构化 **YAML Deep Merge**（支持规则前置/追加注入与策略占位符映射）、**RFC 7396 JSON Merge Patch** 以及沙箱化 **JavaScript `function main(config, profileName)` 脚本覆写引擎**；支持多源远程资源容灾拉取、并发连通性探测（TCP 握手 / HTTP 状态检测）与实时吞吐指标聚合。
- **`crates/coreflow-divert`**：**跨平台透明流量接管与系统代理后端**。支持 macOS 双栈 **IPv4 + IPv6 `utun` 虚拟网卡分流**（`198.18.0.1/15` + `fc00::1/18` 防路由泄漏）与 Darwin `libproc` 进程归属识别、Windows **Wintun 虚拟网卡 + WinINet 系统代理**、Linux **`/dev/net/tun` + `/proc` 套接字归属识别 + `gsettings` / KDE 系统代理**。
- **`crates/coreflow-service`**：**最小权限后台守护服务**。支持桌面端免 root 自动拉起普通用户态服务，以及按需原生弹窗授权安装系统级守护服务（macOS LaunchDaemon / Windows SCM / Linux systemd）；具备 macOS `SCDynamicStore` 毫秒级网络切换感知、IOKit 休眠唤醒无缝重连、Fail-Safe 原子网络快照守卫，以及内置数据面组件的自动发现与 SHA-256 完整性校验。
- **`crates/coreflow-gui`**：**基于 `gpui-kit` 的纯原生 GPU 渲染桌面工作台**。完全脱离 Electron 与系统 WebView，涵盖运行总览、端点与配置池、多跳链路编排、精细化分流与按需触发（On-Demand）、连接审计与日志观测、系统设置六大模块；提供**动态系统菜单栏控制中心**（实时上下行速率显示与路由模式/策略快捷切换）、**Theme Hub 双模主题系统**（内置 6 套日夜双模主题并支持自定义 `.json` 扩展）与多行代码覆写编辑器。
- **`xtask`**：**跨平台构建与分发工具链**。支持第三方依赖许可证清单生成，以及自动化封装 macOS（`.app` / `.dmg`）、Linux（`.tar.gz` / `.deb`）与 Windows 分发目录及安装包资源。

## 平台支持

| 能力项 | macOS | Windows | Linux |
| :--- | :--- | :--- | :--- |
| 系统代理模式（免提权） | 支持 | 支持（WinINet） | 支持（GNOME / KDE） |
| 虚拟网卡（TUN）模式 | 支持（LaunchDaemon） | 支持（SCM 系统服务 + Wintun） | 支持（systemd + TUN） |
| 分发格式 | 分架构 `.dmg` | `.zip` + 安装器 | `.tar.gz` + `.deb` |

*注*：macOS Network Extension 模式尚在规划中；内置「HTTP 抓包」功能仅记录明文 HTTP 请求元数据与 HTTPS `CONNECT` 目标主机名，**不解密 HTTPS 载荷，亦无需生成或安装系统根证书**。

## 安全模型

- **客户端身份强校验**：提权系统服务（`root` / `LocalSystem`）仅接受安装时授权的客户端连接——macOS 校验审计令牌（Audit Token）对应的代码签名（要求 Hardened Runtime + Team ID 或已登记的 CDHash），Linux 仅接受授权安装的桌面用户 UID，Windows 命名管道 ACL 与令牌仅授权给安装用户 SID。应用升级或本地重编译导致签名变更时，客户端将提示重新执行授权安装，并可平滑回退至免提权用户态服务。
- **配置边界与沙箱隔离**：系统服务通过安全策略（`coreflow-adapter::config_policy`）严格收口下发至数据面子进程的配置，日志、缓存、外部静态资源等文件路径严禁逃逸出受控工作目录，并禁止通过配置拉起外部程序；JavaScript 配置覆写脚本仅在低权限沙箱（macOS / Linux `nobody` 子进程或 Windows 无特权运行时）中执行，绝不在高权限服务进程内运行。
- **控制面与特权面职责分离**：远程配置同步、WebDAV 备份同步、网络出口诊断及版本更新检查均严格限定在普通用户权限的桌面客户端进程内完成，特权守护服务拒绝处理任何外部业务网络请求。

## 快速开始

```bash
# 1. 全工作区编译与单元测试（工具链由 rust-toolchain.toml 固定为 1.100.1，MSRV 1.92）
cargo build --workspace
cargo test --workspace

# 可选：拉取外部数据面组件并运行真实引擎配置契约校验测试
python3 scripts/ci/fetch_cores.py --os macos --arch arm64 --out cores
COREFLOW_TEST_CORES_DIR=$PWD/cores cargo test --workspace

# 2. 启动纯原生桌面客户端
#    未安装系统服务时将自动在后台拉起免提权用户态守护进程，系统代理模式即开即用；
#    如需启用 TUN 虚拟网卡接管，可在客户端内按提示完成原生授权安装。
cargo run -p coreflow-gui

# 3. 构建各平台分发包（自动封装 ./cores 目录下的组件及对应开源许可证）
cargo xtask bundle-macos --release --dmg --cores-dir ./cores
cargo xtask bundle-linux --release --cores-dir ./cores --deb     # 在 Linux 环境执行
cargo xtask bundle-windows --release --cores-dir .\cores        # 在 Windows 环境执行，随后使用 platforms/windows/coreflow.iss 生成安装器

# 4. 终端网络急救：异常情况下一键恢复宿主机原始 DNS、路由表与系统代理配置
sudo ./target/release/coreflow-service --recover-network
```

## 开发约定

- 提交代码前请依次执行 `cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace`；修改 `Cargo.lock` 后需执行 `cargo xtask licenses` 同步更新 `licenses/RUST_DEPENDENCIES.md`。
- 持续集成（`.github/workflows/ci.yml`）在 macOS、Linux、Windows 三端构建与测试全部通过后方可执行版本发布；客户端更新检查所读取的发布仓库地址由构建期环境变量 `COREFLOW_RELEASE_REPO` 决定。
- **开源许可**：CoreFlow 本体采用 Apache-2.0 许可证（详见 `LICENSE`）；随发行包独立分发的第三方组件遵循各自原始开源许可证，详见 `THIRD_PARTY_NOTICES.md` 与 `licenses/` 目录。

## 合规与免责声明

1. **项目定位与技术中立性**：CoreFlow 是一款开源的本地网络路由配置管理、多网关编排与流量观测技术软件。本仓库仅提供客户端框架源码与本地系统集成实现，**不包含、不提供、不出售、不推荐亦不内置任何远程服务器、网关端点、外部配置源或任何形式的网络接入服务**。
2. **合法用途限定**：本软件仅供企业内网互联、混合办公网关接入、跨环境软件研发联调、网络协议研究、本地流量诊断审计及教育科研等合法合规场景使用。
3. **中国大陆地区合规要求**：使用者必须严格遵守所在国家或司法管辖区的现行法律法规。若您在中华人民共和国境内（不含港澳台地区）使用本软件，必须严格遵守《中华人民共和国网络安全法》《中华人民共和国数据安全法》《中华人民共和国个人信息保护法》及《计算机信息网络国际联网管理暂行规定》等相关法律法规，**严禁使用本软件自行建立或租用非法定信道进行国际联网，严禁将其用于任何危害国家安全、公共安全、破坏计算机信息系统或侵犯他人合法权益的违法违规活动**。
4. **责任界定**：本软件按“原样”（AS IS）提供，作者与贡献者不对软件的特定用途适用性作任何明示或暗示担保，亦不对任何个人或组织因违反当地法律法规、不当配置或违规使用本软件所引发的任何直接或间接法律责任及损失承担责任。下载、编译、安装、分发或使用本软件即表示您已完整阅读、理解并同意遵守本声明。
