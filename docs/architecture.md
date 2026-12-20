# CoreFlow 完整系统设计方案（Rust + GPUI 全能原生代理架构）

> **文档状态**：v2.0（全生态兼容 + 自建并重架构版）  
> **目标形态**：全能型开源跨平台纯原生桌面代理客户端（完整兼容 Clash / Mihomo 订阅生态，同时原生支持独立自建节点与多跳链式编排）  
> **技术基座**：Rust + GPUI（`gpui-kit`） + 免 root 自拉起 / 一键弹窗提权守护服务 + 多内核 Sidecar 隔离  
> **平台覆盖**：macOS（Apple Silicon / Intel，双栈 `utun` + `SCDynamicStore` + IOKit + Keychain）、Windows（Wintun + WinINet 注册表代理 + DPAPI）与 Linux（`/dev/net/tun` + `/proc` 套接字归属 + `gsettings` + Secret Service）。

---

## 目录

1. [产品定位与核心架构原则](#一产品定位与核心架构原则)
2. [总体系统架构与模块划分](#二总体系统架构与模块划分)
3. [核心领域模型（Unified IR）与存储安全](#三核心领域模型unified-ir与存储安全)
4. [多内核适配与统一编译设计](#四多内核适配与统一编译设计)
5. [双模式应用级分流引擎与网络层设计（macOS 优先）](#五双模式应用级分流引擎与网络层设计macos-优先)
6. [本地 IPC 通信协议与安全鉴权](#六本地-ipc-通信协议与安全鉴权)
7. [原生桌面交互层（GPUI / gpui-kit）与六大业务页面](#七原生桌面交互层gpui--gpui-kit与六大业务页面)
8. [分享链接解析与 VPS 服务端配置一键反推](#八分享链接解析与-vps-服务端配置一键反推)
9. [故障安全（Fail-Safe）网络守卫与自愈机制](#九故障安全fail-safe网络守卫与自愈机制)
10. [工程目录、依赖选型与分阶段实施路线](#十工程目录依赖选型与分阶段实施路线)

---

## 一、产品定位与核心架构原则

CoreFlow 是一款**全能型跨平台纯原生桌面代理客户端**。系统基于 **Rust + GPUI（`gpui-kit`）** 构建纯原生 GPU 渲染界面，采用 **“无权桌面端 + 自拉起/提权双态守护服务 + 多内核 Sidecar 隔离”** 的三层多进程架构，原生支持 **sing-box / Mihomo / Xray-core** 三大内核热切换。它既无损兼容 **Clash / Mihomo 完整订阅拓扑**（嵌套策略组、Smart LightGBM 智能组、远程规则集、Sub-Store 清洗、YAML Deep Merge 与 JS `main(config)` 脚本覆写），又将 **独立自建单机节点与多跳串联链路** 作为一等公民存储与调度，无需将自建节点伪装成订阅格式即可与机场节点自由混排。

### 核心设计原则

1. **订阅生态无损兼容与独立节点双轨并重（Universal + Self-Hosted Native）**  
   一方面无损解析 Clash / Mihomo 远程订阅的完整拓扑（多层嵌套 `proxy-groups`、`smart` 组、`rule-providers` 与 16 类含 `AND`/`OR`/`NOT` 复合流量规则）并内置 Sub-Store 正则清洗流水线；另一方面原生支持 **15 种代理协议**（VLESS Reality/Vision、VMess、Hysteria2 端口跳跃、Hysteria v1、TUIC v5、AnyTLS、SS/SS-2022、SSR、Snell、Mieru、WireGuard、Trojan、SOCKS5、HTTP、SSH）独立加密入库、多跳链式编排及 VPS 服务端配置一键反推导出。
2. **纯原生无浏览器依赖（Metal-First GPU 渲染）**  
   界面层完全脱离 Electron 与系统 WebView（WKWebView / WebView2），依托 `gpui-kit`（Longbridge 基于 Zed GPUI 构建的组件体系）直接调用系统图形接口渲染（**macOS Metal** 优先，后续支持 Windows Direct3D / Linux Vulkan），兼顾极低常驻内存、瞬时冷启动与 macOS ProMotion 高刷屏幕下的流畅实时图表绘制。
3. **权限最小化隔离**  
   桌面 GUI 始终以普通登录用户权限运行，避免频繁弹出 macOS 管理员授权框（或 Windows UAC）、拖拽/通知/剪贴板异常等提权 GUI 顽疾；所有 `utun` 虚拟网卡创建、路由表与系统 DNS 修改、网络扩展桥接及内核子进程托管全部下沉至系统级提权守护服务。
4. **内核解耦与协议隔离**  
   代理内核不以源码或静态库形式编译进主程序，统一通过独立二进制子进程（Sidecar）运行。此举同时实现内核独立热更新、架构精准匹配（`arm64` / `x86_64`）、OOM/Panic 崩溃隔离，以及规避 GPL 开源协议传染。
5. **故障安全（Fail-Safe）网络守卫**  
   无论遇到应用异常崩溃、内核退出、macOS 盒盖休眠唤醒还是 Wi-Fi/热点切换，守护服务均能自动回收虚拟网卡、撤销路由表与 DNS 修改并还原宿主机原始网络快照，确保绝不导致宿主机“断网锁死”。
6. **macOS 优先落地，跨平台抽象内建**  
   一期工程围绕 macOS 原生能力（`launchd`、`utun`、Darwin Socket PCB 进程查表、`SystemConfiguration`、IOKit 电源事件、Keychain、`.app` Bundle 扫描与菜单栏托盘）做到体验极致；所有平台差异封装在明确的 Rust Trait 之后；Windows（Wintun 用户态分流 + WinINet 系统代理 + DPAPI + SCM 系统服务）与 Linux（`/dev/net/tun` + `/proc` 套接字归属 + GNOME/KDE 系统代理 + systemd）后端已落地，nftables/cgroup v2 与 Network Extension 仍为规划项（见第十二章实现状态）。

---

## 二、总体系统架构与模块划分

### 2.1 三进程协作模型

```mermaid
flowchart TB
    subgraph UserSpace["普通用户会话 (macOS 登录用户)"]
        GUI["coreflow-gui\n(GPUI / gpui-kit + Metal + 菜单栏托盘)\n配置管理 / 状态展示 / 实时图表"]
        KC["macOS Keychain\n(主密钥安全保管)"]
        DB[("SQLite WAL\n(Unified IR + 密文凭据)")]
        GUI <--> DB
        GUI <--> KC
    end

    IPC["Unix Domain Socket\n(/var/run/coreflow/service.sock)\nLOCAL_PEERCRED + 代码签名校验"]
    GUI <==> IPC

    subgraph RootSpace["系统提权层 (macOS LaunchDaemon / root)"]
        SVC["coreflow-service\n(网络守卫 / 进程扫描 / 内核托管 / IPC 服务端)"]
        DIV["coreflow-divert\n(utun + smoltcp / PCB 进程映射 / NE 桥接)"]
        ADAPT["coreflow-adapter\n(多内核编译 / 兼容性校验 / 测速 / 统一监控)"]
        SVC --- DIV
        SVC --- ADAPT
    end

    IPC <==> SVC

    subgraph Sidecar["受管子进程层 (独立进程组 + Pipe EOF 哨兵)"]
        CORE["代理内核 Sidecar\n(sing-box / Mihomo / Xray-core)\n协议加密 / 链路转发 / 规则路由"]
    end

    ADAPT -- "动态编译配置 + 控制 API" --> CORE
    DIV -- "动态 127.0.0.1 SOCKS5 入站映射" --> CORE
```

| 进程角色 | 运行权限（macOS 优先 / 跨平台） | 核心职责 | 生命周期管理 |
| :--- | :--- | :--- | :--- |
| **桌面界面进程 (`coreflow-gui`)** | 普通登录用户 | GPUI 原生界面渲染、本地配置编辑、macOS 菜单栏托盘交互、应用图标扫描展示、实时流量与连接视图；不直接触碰网卡、DNS 或路由表 | 随用户登录或手动启动；关闭主窗口默认最小化至菜单栏托盘（可选隐藏 Dock 图标） |
| **提权守护服务 (`coreflow-service`)** | macOS `root`（LaunchDaemon）<br/>*(Windows LocalSystem / Linux root)* | 托管内核子进程、创建与销毁 `utun` 网卡、维护系统 DNS/代理与路由快照、运行分流拦截引擎、查询系统进程与 Socket 归属、提供带鉴权的本地 IPC 服务 | macOS 注册为 `launchd` LaunchDaemon（正式版采用 `SMAppService.daemon`，开发/开源版支持一键提权安装 plist），开机后台静默运行 |
| **代理内核进程 (`sing-box` / `mihomo` / `xray`)** | 继承守护服务权限（受进程组与哨兵约束） | 仅负责代理协议加解密、多跳链路转发、DNS 解析与规则路由执行 | 由守护服务按需拉起、配置热重载与崩溃退避重启；守护服务退出时强制连带终止 |

### 2.2 工作区逻辑分层（Cargo Workspace 五大子模块）

采用单一代码仓库多 Crate（Cargo Workspace）组织，确保界面端、守护服务与编译适配层共享强类型 Rust 契约，零序列化胶水漂移：

| Crate | 职责定位 | 关键输出 |
| :--- | :--- | :--- |
| **`coreflow-ir`** | 领域模型、协议契约与本地加密存储层 | Unified IR 五大实体、IPC 指令/事件 Schema、7 协议分享链接双向解析器、VPS 服务端配置反推生成器、SQLite WAL 存储引擎与 `SecretVault` 加密抽象（macOS Keychain + AES-256-GCM） |
| **`coreflow-adapter`** | 多内核适配与统一可观测层 | `CoreCompiler` 契约、`sing-box` / `Mihomo` / `Xray-core` 三内核编译器、静态兼容性校验引擎、动态本地 SOCKS5 入站分配器、Sidecar 进程生命周期控制器、并发测速引擎（TCPing / HTTP 204）与统一监控聚合客户端 |
| **`coreflow-divert`** | 跨平台流量拦截与进程分流引擎层 | 统一 `TrafficInterceptor` 抽象、用户态 TCP/IP 协议栈（`smoltcp`）、macOS `utun` + Darwin Socket PCB 进程归属识别器、macOS System Proxy 控制器、Windows Wintun 用户态分流 + WinINet 系统代理、Linux TUN + GNOME/KDE 系统代理；macOS `NEAppProxy` 桥接仅保留接口桩（规划项） |
| **`coreflow-service`** | 提权守护服务二进制 | 整合 `coreflow-adapter` 与 `coreflow-divert`，暴露带对端身份鉴权的 UDS IPC 服务端，承担 LaunchDaemon 注册、Fail-Safe 网络快照与恢复、macOS 休眠/网络切换监听、内核二进制下载与 SHA256 校验 |
| **`coreflow-gui`** | 原生桌面客户端二进制 | 基于 `gpui-kit` 构建六大业务页面与 macOS 菜单栏托盘，内置 Tokio/GPUI 异步状态桥接层、高频图表渲染组件、macOS `.app` 扫描与图标缓存 |

---

## 三、核心领域模型（Unified IR）与存储安全

系统内部**严禁直接编辑或持久化任何特定内核的原生配置文件**。所有 UI 操作、链接导入、规则编辑均作用于强类型的 **Unified IR（统一中间表示）**，在启动或热更新时按目标内核动态编译输出到受保护的运行时临时目录。

### 3.1 五大核心实体

1. **自建单机节点 (`StandaloneNode`)**
   - **基础元数据**：`id (UUIDv7)`、`name`、`group`、`server`（域名或 IP）、`port`、`tags`、`notes`、`created_at`、`updated_at`。
   - **强类型协议配置 (`ProtocolConfig` 枚举)**：
     - `Vless`: `uuid`, `flow` (`xtls-rprx-vision` 等), `tls` (`Tls` / `Reality { public_key, short_id, server_name, fingerprint, spider_x }`), `transport` (`Tcp` / `Ws` / `Grpc` / `HttpUpgrade` / `Xhttp`)。
     - `Hysteria2`: `password`, `obfs` (`salamander`), `up_mbps`, `down_mbps`, `port_hopping` (`Option<PortRange>` + `hop_interval_secs`), `tls`。
     - `TuicV5`: `uuid`, `password`, `congestion_control` (`bbr` / `cubic` / `new_reno`), `udp_relay_mode` (`native` / `quic`), `zero_rtt`, `tls`。
     - `Shadowsocks`: `method`（含 `2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305` 及经典 AEAD）, `password`, `plugin`。
     - `WireGuard`: `private_key`, `peer_public_key`, `preshared_key`, `local_addresses`, `mtu`, `reserved: Option<[u8; 3]>`。
     - `Trojan`: `password`, `tls`, `transport`。
     - `Socks5`: `username`, `password`, `tls`。
   - **服务端反推扩展槽 (`ServerReverseHints`, 可选)**：仅用于 VPS 服务端配置一键反推导出（如 Reality `private_key`、WireGuard `server_private_key`、TLS 证书路径或 ACME 域名、服务端监听端口），**编译器严格忽略该字段，永不写入客户端出站配置，也永不随分享链接导出**。
   - **观测缓存**：最近一次 TCPing 延迟、真实代理 HTTP 204 延迟、出口落地 IP/地区与探测时间戳。

2. **链式代理编排 (`ProxyChain`)**
   - 由至少 2 个有序单机节点 ID 构成的转发链（`hops: Vec<NodeId>`，例如：`香港 CN2 中转机 → 日本住宅家宽落地机`）。
   - **有向无环图（DAG）强校验**：保存与编译前强制检查：长度 ≥ 2、所有节点存在、禁止重复节点与环路引用、校验相邻跳的协议与传输能力兼容性（例如 UDP-only 约束提醒）。

3. **应用级分流规则 (`AppRule`)**
   - `id`、`display_name`、`enabled`、`priority`（规则排序优先级）。
   - **匹配条件 (`AppMatcher`)**（针对 macOS 强化）：
     - `BundleId(String)`：macOS App 唯一标识（如 `com.apple.Safari`、`dev.zed.Zed`、`com.mitchellh.ghostty`），**macOS 首推匹配方式**，不受应用升级或安装目录移动影响；
     - `ProcessName(String)`：进程名（如 `curl`、`git`、`claude`、`node`），适合命令行工具；
     - `ExecutablePath(String)`：精确路径或前缀通配（如 `/Applications/Cursor.app/Contents/MacOS/*`、`/opt/homebrew/bin/*`）。
   - **绑定目标 (`OutboundTarget`)**：`DefaultOutbound` | `Node(NodeId)` | `Chain(ChainId)` | `Direct` | `Block`。
   - **附加策略**：`force_dns_hijack: bool`（是否强制劫持该进程 DNS 防止本地域名解析泄漏）、`include_child_processes: bool`（可选：对终端或启动器类应用向下传播规则）。

4. **全局运行配置 (`RuntimeConfig`)**
   - `active_core: CoreKind`（默认 `SingBox`）；
   - `default_outbound: OutboundTarget`；
   - `engine_mode: EngineMode`（见第 5 章：`UtunSplit` / `SystemProxy` / `NeAppProxy`（规划项，仅在守护服务报告已安装签名扩展时可选）/ `WinDivert`——历史命名，实际为 Windows **Wintun 用户态按进程分流**，序列化名保留以兼容已保存配置）；
   - `system_proxy_enabled: bool`、`system_proxy_bypass: Vec<String>`；
   - `mixed_port: u16`（本地混合 HTTP/SOCKS5 端口，默认 `7897`）、`control_api_port: u16`（仅绑定 `127.0.0.1` + 随机 Bearer Secret）；
   - `dns_config`：国内直连 DNS（DoH/UDP）、海外代理 DNS（DoH/DoT）、Fake-IP 网段（默认 `198.18.0.0/15`）及 Fake-IP 过滤域名列表（默认放行 `*.local`、`*.lan`、Apple 推送与 NTP 域名，防止 macOS 系统服务异常）；
   - `geo_routing`：中国大陆直连分流开关、私有局域网强制直连开关、广告拦截开关。

5. **内核资产清单 (`CoreBinary`)**
   - 记录本地已安装的 `sing-box`、`mihomo`、`xray` 的 `kind`、`version`、`arch`（`aarch64-apple-darwin` / `x86_64-apple-darwin`）、`binary_path`、`sha256`、`is_active` 与安装来源。启动前守护服务必须重算文件 SHA256 并校验文件权限（禁止被非授权用户篡改）。

### 3.2 存储安全与脱敏策略（macOS 优先实现）

1. **嵌入式持久化**  
   使用单文件 SQLite 数据库（位于 `~/Library/Application Support/CoreFlow/coreflow.db`），开启 `PRAGMA journal_mode = WAL;` 与 `PRAGMA foreign_keys = ON;`，拆分为 `nodes`、`proxy_chains`、`app_rules`、`core_binaries`、`runtime_settings` 与 `latency_history` 表，由内建版本化迁移器（Schema Migration）管理升级。

2. **分层信封加密（`SecretVault` 跨平台抽象）**  
   所有敏感凭据（UUID、密码、Reality 密钥、WireGuard 私钥、服务端反推私钥）**绝不以明文落盘**，采用**信封加密（Envelope Encryption）**设计：
   - **数据加密层**：使用统一 **AES-256-GCM** 对每条节点的敏感 JSON 子块加密，每次写入生成独立 96-bit 随机 Nonce，并将 `node_id + schema_version` 作为 AAD（附加认证数据），防止数据库记录被篡改或跨行替换。
   - **主密钥保管层（`MasterKeyProvider` Trait）**：
     - **macOS（一期默认）**：将 256-bit 主密钥（MEK）存入 **macOS Keychain Services**（`kSecClassGenericPassword`，服务名 `com.coreflow.vault`）。相比把每个节点密码都直接写入 Keychain，该方案只需初始化时读取一次主密钥，**彻底避免批量导入节点时反复弹出 macOS 钥匙串授权框**。
     - **Windows（后续兼容）**：通过 Windows DPAPI (`CryptProtectData`) 加密主密钥后持久化。
     - **Linux（后续兼容）**：通过 Secret Service API (`libsecret` / KWallet) 保管主密钥，无桌面密钥环环境降级为 Argon2id 口令派生。
   - **加密备份导出（`.cfbak`）**：支持用户输入导出密码，使用 `Argon2id` 派生临时密钥将全量 Unified IR 打包为可跨设备迁移的加密归档，摆脱本机 Keychain 绑定。

3. **展示与日志全链路脱敏**  
   - 节点池顶部提供一键**隐私模式（隐藏服务器 IP/域名与备注）**，适合录屏、远程协作与截图排障。
   - 日志环形缓冲区与诊断包导出器内置正则与结构化脱敏管道，自动将真实 VPS IP、UUID、密码、Reality Key 与鉴权 Token 掩码为 `[REDACTED_IP]` / `[REDACTED_SECRET]`。

---

## 四、多内核适配与统一编译设计

### 4.1 协议兼容性校验矩阵

在切换目标内核、保存节点或编排链路时，`coreflow-adapter` 先执行静态规则校验并输出分级诊断（`Error` 阻断级 / `Warning` 降级提示），前端据此高亮受影响节点，并提供“一键切换至推荐内核”入口：

| 协议 / 能力 | sing-box（主推默认） | Mihomo | Xray-core |
| :--- | :--- | :--- | :--- |
| **VLESS（Reality / Vision）** | 完整支持 | 完整支持 | 完整支持 |
| **Hysteria2（含端口跳跃）** | 完整支持 | 完整支持 | 不支持（阻断告警，建议切回 `sing-box`） |
| **TUIC v5** | 完整支持 | 完整支持 | 不支持（阻断告警，建议切回 `sing-box`） |
| **AnyTLS** | 完整支持（v1.12+） | 完整支持 | 不支持（阻断告警，建议切回 `sing-box`） |
| **Shadowsocks / SS-2022** | 完整支持 | 完整支持 | 完整支持 |
| **WireGuard** | 完整支持 | 完整支持 | 完整支持 |
| **Trojan / SOCKS5** | 完整支持 | 完整支持 | 完整支持 |
| **链式代理编译映射** | 出站 `detour` 字段串联 | 代理 `dialer-proxy` 字段串联 | `proxySettings.tag` 串联 |
| **macOS 原生进程路由** | 支持（`process_name` / `process_path`） | 支持（`PROCESS-NAME` / `PROCESS-PATH`） | 不支持（通过 4.2 动态入站映射补齐） |
| **运行时监控接口** | 内置兼容 Clash REST/WS API | 原生 Clash REST/WS API | 原生 gRPC `StatsService` + 日志流解析 |

### 4.2 面向“多应用独立出口”的跨内核动态入站映射机制

为了在**所有分流模式与全部三套内核**下都能一致实现“同一时刻 App A 走日本单机、App B 走香港→美国家宽链、其余应用完全直连”（尤其是针对本身不原生支持进程规则的 **Xray-core**，以及采用外置流拦截的 **方案 B**）：

1. **目标出口去重**：编译器扫描所有已启用 `AppRule`，提取出不重复的 `OutboundTarget` 集合（单机节点 ID、链式代理 ID、`DefaultOutbound`）。
2. **动态回环入站分配**：为每个目标出口在内核配置中声明一个仅监听 `127.0.0.1` 的专属本地 SOCKS5 入站（由操作系统在临时高位端口区分配或从无冲突保留段分配，并附带本次会话随机一次性鉴权令牌，防止本机无关进程嗅探直连）。
3. **最高优先级入站路由**：在内核路由表顶部为每个专属入站 Tag 生成精确匹配规则：`inbound_tag == "cf-in-<hash>" -> outbound_tag == "<node_or_chain_tag>"`。
4. **映射表原子同步**：编译产物同时返回给 `coreflow-divert` 一张只读 `TargetPortMap`（`OutboundTarget -> (127.0.0.1:port, session_token)`）。拦截引擎只需识别源进程归属并查表转发至对应本地端口，即可完全抹平三套内核的路由能力差异。

> **sing-box / Mihomo 方案 A 快速路径优化**：在 macOS 方案 A（全局 `utun`）且当前激活内核为 `sing-box` 或 `Mihomo` 时，若无需 `coreflow-divert` 介入用户态重组，编译器可直接把 `AppRule` 编译为内核原生 `process_path` / `process_name` 路由规则（并将 macOS `BundleId` 展开为 `.app` 对应的可执行路径集合），减少一次本地回环拷贝，进一步压低 CPU 与延迟；而当激活 **Xray-core** 或启用 **方案 B** 时，无缝切换为动态本地入站映射路径。

### 4.3 子进程托管、防孤儿进程与统一可观测性

1. **防孤儿进程机制（按平台最优原语）**
   - **macOS（一期核心）**：macOS 没有 Windows Job Object 或 Linux `PR_SET_PDEATHSIG`，因此采用四重组合防线：
     1. 启动内核子进程时调用 `setpgid(0, 0)` 放入独立进程组，停机时通过 `killpg(-pgid, SIGTERM)` → 超时 2s 升级 `SIGKILL` 彻底清理进程树；
     2. 守护服务通过 Tokio `Child::wait()` 异步感知子进程退出（内核运行在独立进程组中，macOS 另配 parent-death 看门进程，守护服务异常退出时连带清理内核）；
     3. 建立**匿名管道 EOF 哨兵**（守护服务持有写端、子进程启动器/轻包装器监听读端 EOF，若守护服务被 `kill -9` 强杀，内核立即回收管道写端触发 EOF 并自我终止内核进程）；
     4. 持久化运行时 PID 与启动时间戳（`/var/run/coreflow/core.pid`），守护服务重启时校验并清理上一次残留的同名内核进程。
   - **Windows（后续兼容）**：绑定启用了 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 Win32 Job Object。
   - **Linux（后续兼容）**：`prctl(PR_SET_PDEATHSIG, SIGKILL)` + 独立 systemd cgroup slice。

2. **崩溃自愈与熔断**
   - 守护服务严格区分“用户主动停机 / 配置热重载”与“内核异常退出（非零退出码或信号终止）”。
   - 发生异常退出时触发指数退避自愈（`1s -> 3s -> 8s`），若 60 秒内连续崩溃达到 3 次则触发熔断：立即执行 Fail-Safe 网络回滚（防止断网），并经由 IPC 向 `coreflow-gui` 推送高优告警与最近 50 行脱敏错误日志。

3. **统一可观测性模型**
   - `coreflow-adapter` 屏蔽 Clash WebSocket API（`sing-box`/`Mihomo`）与 Xray gRPC `StatsService` 差异，对外统一输出标准数据结构：
     - `TrafficTick`（1Hz）：`up_bytes_per_sec`、`down_bytes_per_sec`、`total_up_bytes`、`total_down_bytes`、`active_connections`；
     - `ConnectionSnapshot`（按需/2Hz 增量）：`id`、`pid`、`app_name`、`bundle_id`、`network (tcp/udp)`、`target_host`、`target_port`、`matched_rule`、`outbound_label`、`capture_mode (utun / ne_proxy / system_proxy)`、`up_bytes`、`down_bytes`、`started_at`；
     - `LogEntry`（环形缓冲区，默认保留最近 5,000 条已脱敏日志）。

---

## 五、双模式应用级分流引擎与网络层设计（macOS 优先）

在 Windows 上，方案 A 已由 Wintun 用户态分流实现（`EngineMode::WinDivert` 为历史命名，并未使用 WinDivert 驱动），方案 B 的 WFP 驱动版本仍为规划项。**在 macOS 上不存在 WinDivert 驱动**，因此 CoreFlow 在保留统一 `TrafficInterceptor` 抽象的前提下，针对 macOS Darwin 网络栈设计了真正工程可行、体验无割裂的双模式引擎（并附带免提权轻量模式）。

### 5.1 模式全景对比（macOS 优先与跨平台映射）

| 运行模式 | macOS 实现 | Windows 映射 | Linux 映射 | 适用场景与特点 |
| :--- | :--- | :--- | :--- | :--- |
| **方案 A：全局虚拟网卡应用分流（默认主推，P0 落地）** | **`utun` 虚拟网卡 + Darwin Socket PCB 进程归属识别 + `IP_BOUND_IF` 防环路** | Wintun 虚拟网卡 + IP Helper 进程查表（已实现） | Linux TUN + `/proc` / netlink（已实现） | **开源自编译即可零门槛运行**，支持所有 TCP/UDP 流量（含 CLI、游戏、Electron、不遵循系统代理的应用），支持白名单“仅选中 App 走代理，其余物理网卡直连”或黑名单全局模式 |
| **方案 B：零虚拟网卡单进程直通（进阶无入侵，P2 签名版）** | **macOS `NETransparentProxyProvider` / `NEAppProxyProvider`（Network Extension System Extension）** | WinDivert（WFP 驱动）+ `smoltcp` 用户态协议栈（规划中） | `nftables` + `cgroup v2` + TPROXY（规划中） | **完全不创建 `utun`、不修改宿主机默认路由表**，仅劫持指定 Bundle ID / 进程流量；天然兼容企业 VPN、AirDrop、iCloud Private Relay；*macOS 需 Apple Developer ID 签名与 Network Extension Entitlement* |
| **轻量备选：系统代理模式（免 Root / 零网卡，P0 落地）** | **`SystemConfiguration` HTTP/SOCKS5 系统代理 + Bypass 列表** | WinINet / 注册表系统代理（已实现） | GNOME / KDE（已实现） | 无需安装 LaunchDaemon 即可使用（适合初次体验或受限环境），覆盖浏览器及大多数 GUI 应用，但不接管无视系统代理的 CLI/UDP 流量 |

### 5.2 方案 A（macOS `utun` 应用级分流）核心链路详解

> **DNS 统一入隧道**：无论是用户态 `utun` 后端（Xray）还是 sing-box 原生 TUN，守护服务都会在网络快照后把所有已启用网络服务的 DNS 指向隧道内哨兵地址 `198.18.0.2`，由内核 `hijack-dns`（按协议嗅探 + 53 端口双规则）应答，避免发往局域网路由器的 DNS 走直连路由绕过隧道与 Fake-IP；停止或崩溃恢复时按快照还原。

```mermaid
flowchart LR
    APP["macOS 应用流量\n(Safari / Terminal / Zed)"] --> ROUTE["路由表接管\n(utunX + 物理网卡直连路由例外)"]
    ROUTE --> UTUN["utunX 虚拟网卡\n(MTU 1500 / 9000 可调, Fake-IP 198.18.0.0/15)"]
    UTUN --> CHECK{"内核是否原生支持\nmacOS 进程路由?"}
    CHECK -- "sing-box / Mihomo 快速路径" --> NATIVE["内核直接通过 sysctl PCB 表\n识别进程并按规则路由"]
    CHECK -- "Xray-core 或统一拦截路径" --> SMOL["coreflow-divert\n(smoltcp 用户态协议栈 + Darwin PCB 查表)"]
    SMOL --> MAP["查 TargetPortMap\n转发至 127.0.0.1:专属SOCKS5端口"]
    MAP --> CORE["代理内核 Sidecar"]
    NATIVE --> OUT["IP_BOUND_IF 绑定物理网卡 (如 en0)\n防回环发往 VPS / 直连目标"]
    CORE --> OUT
```

1. **物理出口防环路（关键稳定性设计）**  
   - 守护服务启动 `utun` 前，先通过 `SystemConfiguration` 动态查询当前主物理出口接口（如 `en0`）与默认网关 IP。
   - **出口套接字绑定**：代理内核与 `coreflow-divert` 发出的所有物理出站连接均设置 `IP_BOUND_IF`（IPv4）/ `IPV6_BOUND_IF`（IPv6）绑定至物理网卡，避免代理自身流量再次落入 `utun` 形成路由死循环。
   - **细粒度路由策略**：优先采用双半路由（`0.0.0.0/1` + `128.0.0.0/1`）或 `utun` 覆盖策略，同时为当前 VPS 服务器 IP、局域网网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、`224.0.0.0/4`）以及 mDNS/Bonjour 保留物理直连路由，确保 AirDrop、打印、局域网 SSH 与本机热点不受干扰。

2. **macOS 进程与 App Bundle 归属识别**  
   - 当 `coreflow-divert` 捕获新流（`src_ip:src_port`, `dst_ip:dst_port`, `proto`）时，通过 Darwin `sysctl`（`net.inet.tcp.pcblist_n` / `net.inet.udp.pcblist_n`）结合 `proc_pidpath(pid)` 反查发起该 Socket 的进程 PID 与完整可执行路径。
   - **App Bundle 归一化**：若可执行路径命中 `*.app/Contents/...`，向上解析该 `.app/Contents/Info.plist` 中的 `CFBundleIdentifier` 与 `CFBundleDisplayName`（并在内存 LRU 缓存中按 `(pid, proc_start_time)` 缓存，避免 PID 复用误判与高频系统调用开销）。
   - **白名单模式语义**：用户可将默认策略设为 `Direct`（仅命中 `AppRule` 的指定 App 走单机节点/链式代理），实现类似“单进程白名单代理”的清爽体验；未命中应用在内核或 `coreflow-divert` 中直接经由物理网卡直连放行。

3. **DNS 劫持与防泄漏（macOS 特有细节）**  
   - macOS 使用 `mDNSResponder` 统一管理域名解析，且不同网卡（Wi-Fi、雷雳网卡、iPhone USB）拥有独立 DNS 配置。
   - 开启 `utun` 模式时，守护服务通过 `SystemConfiguration`（`SCPreferences` / `SCDynamicStore`）记录当前活跃主服务的原始 DNS，并将该服务的 DNS 指向 `utun` 本地网关 IP（如 `198.18.0.1`）；所有 53 端口 UDP/TCP 流量由内核 DNS 模块分流解析（国内域名走直连 DoH，海外代理域名返回 Fake-IP 或经代理远程解析）。
   - 特别针对按应用强制 DNS 劫持（`AppRule.force_dns_hijack`）：当命中规则的应用直接向硬编码 DNS（如 `8.8.8.8:53`）发包时，拦截层将其透明劫持至内核 DNS 入站，杜绝 DNS 泄漏与污染。

### 5.3 方案 B（macOS Network Extension 零入侵单进程直通）架构预留

> **实现状态：未实现（规划中）。** 当前构建中 `MacNeAppProxyBackend` 只是接口桩，客户端仅在守护服务报告已安装签名扩展时才显示该模式。

针对正式签名的 macOS 发布版，方案 B 通过苹果官方 **Network Extension (`NETransparentProxyProvider` / `NEAppProxyProvider`)** 实现真正的“无虚拟网卡、零路由修改、按 App 精准劫持”：

- **极薄 Swift 桥接层**：在 `CoreFlow.app/Contents/Library/SystemExtensions/com.coreflow.netext.systemextension` 中仅包含负责接收 `NEAppProxyFlow`（TCP/UDP）回调的极简 Swift 代码；
- **Rust 核心逻辑复用**：通过本地受保护 XPC / UDS 或静态库 FFI，将 `NEAppProxyTCPFlow` / `NEAppProxyUDPFlow` 的源 App `auditToken`（获取 `BundleId` + 路径）与字节流直接桥接给 `coreflow-divert` 的分流路由器，再转发至 4.2 节的动态本地 SOCKS5 入站端口；
- **开源友好降级策略**：未配置 Apple Developer Network Extension Entitlement 的本地编译构建，UI 自动将方案 B 标注为“需官方签名版启用”，并默认无感使用方案 A（`utun` 白名单模式）与系统代理模式。

### 5.4 `TrafficInterceptor` 跨平台统一接口（Rust Trait 预览）

```rust
#[async_trait]
pub trait TrafficInterceptor: Send + Sync {
    /// 返回当前后端能力描述（是否需要 root、是否支持按 BundleId/PID 拦截、是否需要虚拟网卡）
    fn capabilities(&self) -> InterceptorCapabilities;

    /// 启动拦截引擎并绑定路由与入站端口映射表
    async fn start(&self, plan: InterceptionPlan) -> Result<(), InterceptError>;

    /// 热更新应用分流规则与动态端口映射表（不中断存量连接）
    async fn reload_rules(&self, plan: InterceptionPlan) -> Result<(), InterceptError>;

    /// 停止拦截引擎并释放网卡/驱动/系统代理资源
    async fn stop(&self) -> Result<(), InterceptError>;

    /// 响应物理出口网络变更（如 macOS Wi-Fi 切换或休眠唤醒）
    async fn on_network_change(&self, event: NetworkChangeEvent) -> Result<(), InterceptError>;
}
```

---

## 六、本地 IPC 通信协议与安全鉴权

### 6.1 传输层与帧格式

- **传输介质**：
  - **macOS（一期）**：Unix Domain Socket，路径 `/var/run/coreflow/service.sock`（所在目录归属 `root:wheel`，权限 `0755`，Socket 文件权限 `0666` 但**强制应用层对端凭证鉴权**，确保普通用户桌面端可连且拒绝未授权进程）。
  - **Windows**：Named Pipe `\\.\pipe\coreflow-service`。系统服务模式下管道与 `ipc.token` 的 SDDL 仅授权 SYSTEM、Administrators 与安装时授权的桌面用户 SID（`%ProgramData%\CoreFlow\authorized_clients.json`），服务端再用 `GetNamedPipeClientProcessId` 校验连接方的用户 SID；客户端用 `GetNamedPipeServerProcessId` 校验服务端是本用户的守护进程或 `%ProgramFiles%\CoreFlow` 下运行于 session 0 的系统服务，防止管道名被抢注。
- **帧封装**：`[4-byte Big-Endian u32 Payload Length][UTF-8 JSON Payload]`，鉴权前单帧上限 `4 KiB`、鉴权后上限 `32 MiB`（`MAX_IPC_FRAME_BYTES`），并有每连接在途请求数与全局 64 MiB 在途字节预算；基于 `tokio_util::codec::LengthDelimitedCodec` 实现。
- **双通道复用**：同一 UDS 长连接同时承载 **Request/Response（带 `request_id`）** 与 **Server-Push Event Stream（`event` 字段，如实时速率、连接增量、日志、状态变更、告警）**。

### 6.2 对端身份鉴权与特权边界

`coreflow-service` 以 root / LocalSystem 运行时，IPC 必须阻止本机任意进程借守护服务提权：

1. **内核级对端身份**：`accept` 后读取 `LOCAL_PEERCRED`（macOS）/ `SO_PEERCRED`（Linux）以及 macOS 的 `LOCAL_PEERTOKEN` 审计令牌；校验在独立任务中进行，不会阻塞 accept 循环，并发校验数有上限。
2. **macOS**：对端 UID 必须是当前控制台用户；以审计令牌（而非可复用的 PID）通过 `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` 取得代码对象，要求签名有效且启用 **Hardened Runtime**（防 `DYLD_*` 注入），再满足任一信任锚：Team ID + Bundle ID、安装时写入 root 所有的 `authorized_clients.json` 的 CDHash、或可执行文件及全部上级目录均为 root 所有。
3. **Linux**：只允许安装时经 `pkexec` / `sudo` 授权的桌面用户 UID（`/etc/coreflow/authorized_clients.json` 的 `allowed_uids`），且 `/proc/<pid>/exe` 位于受信任目录或其 SHA-256 已登记。
4. **Windows**：见 6.1，管道 / 令牌 ACL 与客户端 SID 双重校验。
5. **拒绝反馈**：未授权客户端会收到 `CLIENT_NOT_AUTHORIZED` 帧；GUI 停止重连该端点，改连用户态守护进程并提示重新执行一键授权（不会 350ms 循环重连）。协议版本（`IPC_PROTOCOL_VERSION`）不一致同样提示升级守护服务。
6. **特权守护服务不处理客户端任务**：订阅拉取与解析、WebDAV、出口 IP 检测、更新检查与任意目标 TCPing 由桌面客户端进程直接完成，特权守护服务对这些请求返回 `HANDLED_BY_CLIENT`。
7. **内核配置安全策略**（`coreflow-adapter::config_policy`）：特权模式下编译产物最后一步强制剥离 `log.output`、`external_ui`、`v2ray_api`、`debug`、Mihomo `external-controller-*`/`tls` 等指令，写入类路径（`cache_file.path`、数据/状态目录、HTTP provider 缓存）必须位于内核工作目录内，读取类路径（本地规则集、hosts、TLS/SSH 密钥）必须位于工作目录或为所有用户本就可读的普通文件，禁止 `tor` 出站与 `services`。
8. **JS 覆写沙箱**：特权守护服务从不在自身进程内执行 `main(config)`：macOS / Linux 以 `nobody` 身份、清空环境重新执行 `coreflow-service --js-sandbox-eval`（macOS 用 JavaScriptCore，Linux 只用无权限 Deno），Windows 只调用安装在管理员目录下、不授予任何 `--allow-*` 权限的 Deno。
9. **本地数据完整性**：`json_patch` / `yaml_append` / `js_script` 等覆写程序以保险库密钥 AEAD 封存在 `secret_kv`，编辑 SQLite 明文行无法替换覆写程序。

### 6.3 核心指令与事件契约表

| 类别 | 方法 / 事件名 | 方向 | 说明 |
| :--- | :--- | :--- | :--- |
| **握手鉴权** | `auth.hello` | GUI → Service | 校验协议版本、客户端身份与守护服务能力清单（`service_version`、`supported_modes`、`entitlements`） |
| **代理生命周期** | `proxy.start` / `proxy.stop` / `proxy.reload` | GUI → Service | 下发编译后的运行计划（含 Unified IR 派生配置、动态入站映射与分流模式），原子切换核心状态 |
| **内核资产** | `core.list` / `core.verify` / `core.download` / `core.switch` | GUI → Service | 校验本地二进制 SHA256、拉取官方 Release、热切换 `sing-box` / `mihomo` / `xray` |
| **连通测速** | `probe.tcping` / `probe.url_test` | GUI → Service | 并发批量节点 TCPing 测速与经临时隔离出站发起真实 HTTP 204 测速（支持单机与整条链式代理） |
| **应用发现** | `system.list_apps` / `system.list_processes` | GUI → Service | 扫描 macOS `/Applications`、`~/Applications` 与当前活跃网络进程，返回 `BundleId`、可执行路径与图标路径 |
| **连接控制** | `conn.close` / `conn.close_all` | GUI → Service | 按连接 ID 强制断开指定活跃连接或清空全部存量连接 |
| **网络急救** | `network.status` / `network.recover` | GUI → Service | 查询当前路由/DNS/快照状态，或手动触发 Fail-Safe 宿主机网络还原 |
| **事件推送** | `traffic_tick` / `connections_snapshot` / `log_batch` / `state_changed` / `alert`（`IpcEvent`） | Service → GUI | 服务端按订阅推送实时流量（1Hz）、连接全量快照、脱敏日志批（100ms 合并）及崩溃熔断告警；内核生命周期事件与日志走独立广播通道，日志洪峰不会挤掉熔断事件 |

---

## 七、原生桌面交互层（GPUI / gpui-kit）与六大业务页面

### 7.1 GPUI 线程模型与异步状态桥接

GPUI 的渲染与实体树操作运行在主线程（macOS AppKit Main Thread + Metal Render Pipeline），而 IPC、测速与持久化 IO 属于异步任务。为保证 120Hz 高刷屏下的顺滑与极低 CPU 占用，采用 **“Tokio 后台引擎 + 单向快照流 + 节流批更新”** 架构：

```mermaid
flowchart LR
    SVC["coreflow-service\n(UDS IPC)"] <--> TOKIO["后台 Tokio Runtime 线程\n(IpcClient / 心跳重连 / 节流聚合)"]
    TOKIO -- "Batch / Throttled Snapshot (flume)" --> BRIDGE["GPUI AsyncApp Bridge\n(cx.spawn 主线程消费)"]
    BRIDGE -- "原子更新 + cx.notify()" --> STORE["全局状态实体 AppStore\n(分片: ProxyState / TrafficRing / ConnTable / LogRing)"]
    STORE --> VIEWS["gpui-kit 业务视图\n(仅订阅对应分片局部重绘)"]
    VIEWS -- "UserAction 命令" --> TOKIO
```

- **渲染节流策略**：
  - 实时流量速率曲线：固定 `1Hz` 更新 60 点环形缓冲区，Metal 直接绘制矢量折线/面积图；
  - 活跃连接表：`2Hz` 增量合并更新，表格采用 `gpui-kit` 虚拟滚动列表（Virtual List），数千条连接下维持常数级 DOM/Element 开销；
  - 实时日志视图：每 `100ms` 批量写入一次，默认仅在“连接与日志”页面可见时订阅全量日志流，页面隐藏时降低推送频率，空闲后台 CPU 占用控制在 `< 1%`。

### 7.2 六大业务页面设计

| 页面 | 左侧导航入口 | 核心交互与信息架构 |
| :--- | :--- | :--- |
| **1. 仪表盘（Dashboard）** | 总览 | 核心代理开关与运行状态灯；当前内核（`sing-box`/`Mihomo`/`Xray`）与分流模式（macOS `utun` / 系统代理 / NE 直通）一键速切；当前默认出口拓扑预览（单机或中转→落地链图示）；实时上下行速率折线图 + 累计流量/延迟/活跃连接指标卡；网络健康自检与“一键恢复网络”快捷按钮 |
| **2. 节点池（Nodes）** | 节点 | 分组筛选与标签过滤；顶部**隐私掩码开关**（隐藏 IP/域名）；剪贴板分享链接自动识别导入与拖拽导入；批量并发 TCPing + 真实代理 HTTP 204 测速；单节点抽屉编辑器（按 15 种协议动态表单 + 实时内核兼容性角标）；节点操作菜单内置 **“导出 VPS 服务端配置”** 入口 |
| **3. 链式代理（Chains）** | 链式编排 | 可视化多跳节点编排画布（按顺序拖入/添加入口中转机与海外落地机）；实时 DAG 无环校验与跨内核兼容性提示（清晰展示对应内核的 `detour`/`dialer-proxy`/`proxySettings` 编译映射）；整条链路端到端连通性与延迟测试；一键设为默认出口或绑定给特定应用 |
| **4. 应用分流（App Rules）** | 应用分流 | **macOS 原生 App 选择器**：自动列出已安装 `.app`（含原生图标、名称与 `BundleId`）与运行中进程，也支持手动添加 Homebrew/CLI 可执行路径；规则列表支持拖拽调整优先级、启停开关、绑定出口（默认/单机/链/直连/阻断）与强制 DNS 劫持开关；顶栏明确展示当前引擎模式对规则的覆盖能力（如系统代理模式下对无代理感知 CLI 规则标注提醒） |
| **5. 连接与日志（Monitor）** | 监控日志 | 双标签切换：**活跃连接**（展示进程图标、应用名、协议、目标域名/IP、命中规则、出口、捕获方式、实时流量，支持关键词过滤与单条/全部断开）与 **实时日志**（按级别 `ERROR/WARN/INFO/DEBUG` 过滤、暂停滚屏、搜索与一键导出已脱敏诊断压缩包） |
| **6. 内核与设置（Settings）** | 设置 | **内核管理**：三内核版本清单、SHA256 校验状态、官方 Release 一键下载与热切换；**网络与 DNS**：本地端口、Fake-IP 网段与过滤列表、国内外分流 DNS、系统代理 Bypass；**系统与安全**：macOS LaunchDaemon 安装/状态检查、开机自启、菜单栏隐藏 Dock 设置、加密备份导出/恢复（`.cfbak`） |

### 7.3 macOS 菜单栏托盘（Menu Bar）与原生体验细节

- **常驻菜单栏图标**：通过状态变化区分“未连接（线性图标）/ 已连接（实心高亮）/ 异常告警（带红点）”，可选在菜单栏旁显示紧凑实时网速。
- **快捷弹出菜单**：
  - 总开关（开启 / 停止代理）；
  - 快速切换默认出口（最近使用的单机节点与链式代理）；
  - 快速切换运行模式（`utun` 应用分流 / 系统代理 / 方案 B 直通）；
  - **一键复制终端代理命令**（`export https_proxy=http://127.0.0.1:7897 http_proxy=http://127.0.0.1:7897 all_proxy=socks5://127.0.0.1:7897`）；
  - 打开主窗口 / 恢复宿主机网络 / 退出 CoreFlow（安全停服并还原网络）。
- **macOS 窗口原生契合**：支持统一标题栏（Unified Titlebar + Traffic Lights 留白适配）、深浅色模式自动跟随系统（`NSAppearance`）、标准快捷键（`⌘,` 打开设置、`⌘K` 快速切换节点/搜索、`⌘W` 隐藏至托盘、`⌘Q` 安全退出）。

---

## 八、分享链接解析与 VPS 服务端配置一键反推

### 8.1 15 种协议双向分享链接解析器（`coreflow-ir::uri`）

| 协议 | 支持格式 | 关键解析与容错要点 |
| :--- | :--- | :--- |
| **VLESS** | `vless://uuid@host:port?params#name` | 完整解析 `flow=xtls-rprx-vision`、`security=reality`（`pbk`/`sid`/`sni`/`fp`/`spx`）及各类传输层参数 |
| **Hysteria2** | `hysteria2://` 与 `hy2://` | 兼容 `mport` 端口跳跃范围解析、`obfs=salamander`、`pinSHA256`、`sni`、`insecure` |
| **TUIC v5** | `tuic://uuid:pass@host:port?params#name` | 识别 `congestion_control`、`udp_relay_mode`、`alpn`、`sni`、`disable_sni` |
| **Shadowsocks** | SIP002 (`ss://base64@host:port`) 与旧版全 Base64 | 精准识别 SS-2022 密钥格式（含多用户 `:` 分隔 PSK）与 SIP003 插件参数 |
| **WireGuard** | `wireguard://` / `wg://` 与标准 `.conf` 文本粘贴 | 同时支持 URI 导入与标准 `[Interface]`/`[Peer]` INI 配置粘贴导入，解析 `reserved` 三字节数组 |
| **Trojan** | `trojan://pass@host:port?params#name` | 解析 `sni`、`alpn`、`fp` 及 WS/gRPC 传输层 |
| **SOCKS5** | `socks5://[user:pass@]host:port#name` | 兼容无认证与用户名密码认证，可选 TLS 封装 |

> **导出脱敏约束**：导出分享链接时，自动剥离 `ServerReverseHints` 服务端私钥与内部备注，确保分享链接可安全自用备份且不泄露 VPS 服务端机密。

### 8.2 VPS 服务端配置一键反推导出（Standalone-First 特色能力）

面向自建 VPS 节点用户，选中任意 `StandaloneNode` 后，CoreFlow 可反向生成直接部署在 Linux VPS 上的服务端配置文件与运维指引：

1. **生成输入**：节点的 `ProtocolConfig`（端口、UUID、密码、Reality `short_id`/`server_name`、传输路径、Hysteria2 混淆密码与端口跳跃范围等）+ 节点中加密保存的可选 `ServerReverseHints`（如 Reality `private_key`；若缺失则可现场通过 Rust `x25519-dalek` 生成一对新的 Reality 密钥并可一键回填公钥到节点）。
2. **输出目标模板**：
   - `sing-box` 服务端 `config.json`（覆盖其支持的服务端协议，首推）；
   - `Xray-core` 服务端 `config.json`（覆盖 VLESS Reality/Vision、SS-2022、Trojan、WireGuard）；
   - 原生 `Hysteria2` 服务端 `server.yaml`（含 ACME / 自签证书模板）；
   - 配套 **Docker Compose + `systemd` 单元文件** 以及 **VPS 防火墙放行命令**（针对 Hysteria2 端口跳跃自动生成精确的 `nftables` / `iptables` UDP DNAT 映射命令）。
3. **预览与安全提示**：导出弹窗默认遮蔽私钥字符，提供“复制完整配置”与“导出到本地文件”按钮，并明确提示服务端最小权限运行与定期更新建议。

---

## 九、故障安全（Fail-Safe）网络守卫与自愈机制

宿主机不断网是代理客户端的底线。`coreflow-service` 内建独立于代理内核的 **Network Guard 状态机**，覆盖正常启停、异常崩溃、休眠唤醒与物理网络切换全部边界条件。

### 9.1 网络状态机与快照恢复

```mermaid
stateDiagram-v2
    [*] --> Clean: 启动检测无脏快照
    [*] --> Recovering: 启动检测到残留脏快照 (上次异常断电/强杀)
    Clean --> Snapshotted: 准备开启代理，原子写入 network_snapshot.json
    Snapshotted --> Active: utun/路由/DNS/系统代理 生效且内核就绪
    Active --> Reconciling: 监听到 macOS 休眠唤醒 / Wi-Fi 切换 / 默认网卡变更
    Reconciling --> Active: 刷新物理出口绑定与绕过路由成功
    Active --> Recovering: 正常停止 / 内核熔断 / 服务收到 SIGTERM
    Reconciling --> Recovering: 连续恢复失败触发熔断
    Recovering --> Clean: 卸载 utun + 清理路由 + 还原 DNS 与系统代理 + 删除快照
```

1. **原子网络快照（`network_snapshot.json`）**  
   每次修改系统网络前，守护服务将当前各活跃 macOS Network Service 的原始状态以 `write tmp -> fsync -> atomic rename` 方式写入 `/Library/Application Support/CoreFlow/state/network_snapshot.json`，包含：
   - 变更前的默认物理接口名（如 `en0`）与网关地址；
   - 每个 Network Service 变更前的 DNS 服务器列表（区分 DHCP 自动获取与用户手动配置）；
   - 变更前的 HTTP/HTTPS/SOCKS5 系统代理开关与端口配置；
   - 本次创建的 `utun` 名称与添加的路由条目清单。

2. **macOS 系统事件实时联动**
   - **网络拓扑变化**：监听 `SCDynamicStore` 的 `State:/Network/Global/IPv4`、`State:/Network/Global/IPv6`、`State:/Network/Global/DNS` 键变化（如从公司有线切到手机热点）。一旦主接口或网关变更，自动更新内核物理出口绑定（`IP_BOUND_IF`）与 VPS 直连路由，无需手动开关代理。
   - **休眠与唤醒**：通过 IOKit `IORegisterForSystemPower` 监听系统将要休眠（`kIOMessageSystemWillSleep`）与已唤醒（`kIOMessageSystemHasPoweredOn`）事件。休眠前暂停健康检查与测速避免误触发崩溃熔断；唤醒后等待物理网卡就绪（防抖 1.5s）再执行连通性校验与必要重建。

3. **脱壳命令行急救入口**  
   即使桌面 GUI 或配置文件严重损坏，用户也可在终端执行：
   ```bash
   sudo coreflow-service --recover-network
   ```
   守护服务二进制直接读取快照文件并执行确定性清理（拆除残留 `utun`、撤销 CoreFlow 添加的路由、还原所有 Network Service DNS 与系统代理），100% 保证宿主机网络恢复如初。

---

## 十、工程目录、依赖选型与分阶段实施路线

### 10.1 Cargo Workspace 工程目录布局

```text
CoreFlow/
├── Cargo.toml                         # Workspace 根配置与统一依赖版本锁
├── docs/
│   └── architecture.md                # 本文档：完整系统设计方案
├── crates/
│   ├── coreflow-ir/                   # 领域模型、Unified IR、7协议URI、VPS反推、SQLite+Keychain加密
│   │   └── src/
│   │       ├── model/                 # StandaloneNode / ProxyChain / AppRule / RuntimeConfig / CoreBinary
│   │       ├── uri/                   # 7协议分享链接双向解析器
│   │       ├── reverse/               # VPS 服务端配置与防火墙规则反推生成器
│   │       ├── ipc/                   # 强类型 IPC Request / Response / Event 协议定义
│   │       ├── vault/                 # SecretVault (AES-256-GCM + macOS Keychain / DPAPI 抽象)
│   │       └── storage/               # SQLite WAL 持久化、迁移与脱敏日志工具
│   ├── coreflow-adapter/              # 三内核编译、兼容性校验、Sidecar托管、并发测速、统一监控
│   │   └── src/
│   │       ├── compiler/              # singbox.rs / mihomo.rs / xray.rs / inbound_mapper.rs
│   │       ├── compat.rs              # 协议与链路静态兼容性校验矩阵
│   │       ├── sidecar.rs             # 进程组托管、Pipe EOF 哨兵、退避自愈与熔断
│   │       ├── probe.rs               # 并发 TCPing 与真实代理 HTTP 204 测速引擎
│   │       └── telemetry/             # Clash WS 与 Xray gRPC 统一可观测聚合器
│   ├── coreflow-divert/               # 跨平台流拦截与用户态协议栈
│   │   └── src/
│   │       ├── traits.rs              # TrafficInterceptor 统一抽象
│   │       ├── stack/                 # smoltcp / netstack-smoltcp TCP+UDP 流重组与 SOCKS5 转发
│   │       ├── macos/                 # utun 驱动、Darwin sysctl PCB 进程归属、Bundle 识别、SystemProxy、NE 桥接
│   │       ├── windows/               # Wintun 用户态分流 + WinINet 系统代理
│   │       └── linux/                 # (预留) TUN + nftables/cgroup v2 后端
│   ├── coreflow-service/              # 提权守护服务二进制 (macOS LaunchDaemon)
│   │   └── src/
│   │       ├── main.rs                # 守护主入口与 --recover-network 急救模式
│   │       ├── ipc_server.rs          # UDS IPC 服务端 + LOCAL_PEERCRED/签名鉴权
│   │       ├── network_guard/         # macOS 原子快照、SCDynamicStore 监听、IOKit 休眠唤醒处理
│   │       ├── core_manager.rs        # 内核二进制下载、SHA256 校验与版本管理
│   │       └── launchd.rs             # LaunchDaemon plist 生成与安装辅助
│   └── coreflow-gui/                  # GPUI 原生桌面客户端二进制
│       └── src/
│           ├── main.rs                # gpui-kit 应用入口与 macOS 窗口/托盘初始化
│           ├── bridge.rs              # Tokio 后台运行时 <-> GPUI AsyncApp 单向快照桥接
│           ├── store.rs               # 全局分片状态实体 AppStore
│           ├── tray.rs                # macOS 菜单栏托盘与快捷菜单
│           └── views/                 # 六大业务页面 (dashboard/nodes/chains/rules/monitor/settings)
├── platforms/
│   └── macos/
│       ├── Info.plist                 # CoreFlow.app 元数据
│       ├── com.coreflow.service.plist # LaunchDaemon 模板
│       └── (netext/ 规划中)           # NEAppProxyProvider Swift 桥接工程尚未加入仓库
└── xtask/                             # 打包：分架构 .app/.dmg（Hardened Runtime 签名）、Linux 目录 + .deb、Windows 目录、许可证清单 (`cargo xtask licenses`)
```

### 10.2 核心 Rust 依赖选型（macOS 优先基准）

| 能力域 | 推荐 Crate / 系统框架 | 选型理由 |
| :--- | :--- | :--- |
| **原生 GUI 渲染** | `gpui-kit`（Longbridge） | 单一依赖统一管理 `gpui` + 75+ 桌面组件 + 主题图标，原生 Metal 渲染，告别 Electron/WebView |
| **异步运行时** | `tokio` + `tokio-util` + `flume` | 成熟的高并发异步网络、UDS 编解码、跨线程无锁通道（桥接 Tokio 与 GPUI 主线程） |
| **持久化与加密** | `rusqlite`（bundled WAL）+ `aes-gcm` + `argon2` + `security-framework`（macOS Keychain） | 零外部数据库依赖，结合信封加密与系统钥匙串，安全且免频繁授权弹窗 |
| **网络协议栈与 TUN** | `tun-rs`（macOS `utun` 支持）+ `smoltcp` / `netstack-smoltcp` + `socket2` | 纯 Rust 用户态协议栈与跨平台 TUN 封装，`socket2` 支持 `IP_BOUND_IF` 物理网卡防环路绑定 |
| **macOS 系统集成** | `system-configuration` + `core-foundation` + `objc2` / `tray-icon` + Darwin `libproc`/`sysctl` | 原生读取主网卡、管理 DNS/系统代理、监听网络/电源事件、查询 Socket 所属 PID 与 `.app` 图标 |
| **HTTP / WS / gRPC** | `reqwest`（rustls）+ `tokio-tungstenite` + `h2`（手写最小 gRPC 帧） | 分别服务于真实代理 204 测速与内核下载、sing-box/Mihomo WS 监控、Xray StatsService 统计采集 |
| **密钥与校验** | `x25519-dalek` + `sha2` + `uuid` (v7) + `serde` | 本地生成 Reality 密钥对、强制校验内核二进制 SHA256 摘要、强类型序列化 |

### 10.3 分阶段实施路线（macOS 优先，渐进交付）

| 阶段 | 目标里程碑 | 核心交付物 | 验收标准 |
| :--- | :--- | :--- | :--- |
| **M0：骨架与领域核心** | 搭建 Cargo Workspace 与 Unified IR 基座 | 完成 `coreflow-ir` 全量实体定义、7 协议 URI 解析器、DAG 链校验、SQLite WAL + macOS Keychain 信封加密、IPC 协议 Schema | 单元测试覆盖 7 协议解析/序列化、环路拦截、加密落盘与脱敏输出 |
| **M1：守护服务与 sing-box 方案 A 闭环** | 跑通 macOS 最小可用代理引擎 | 完成 `coreflow-service`（UDS IPC + `LOCAL_PEERCRED` 鉴权）、`sing-box` 编译器、macOS `utun` 方案 A 与系统代理模式、Fail-Safe 快照恢复与休眠/切网守护 | 通过 CLI 客户端驱动守护服务启停 `sing-box`，验证单机与两跳链转发、按 App 分流、`kill -9` 后无孤儿进程且网络自动恢复 |
| **M2：GPUI 原生客户端 MVP** | 交付可日常使用的 macOS 原生客户端 | 完成 `coreflow-gui` 六大业务页面（基于 `gpui-kit`）、Tokio/GPUI 桥接、macOS 菜单栏托盘、`.app` 扫描与图标展示、并发测速与 VPS 配置反推导出 | Apple Silicon / Intel macOS 原生冷启动 `< 300ms`，空载常驻内存 `< 60MB`，实时图表流畅无掉帧，完整覆盖节点导入→链编排→应用分流→VPS 反推闭环 |
| **M3：三内核完整适配与发布打磨** | 实现三内核热切换与通用拦截路径 | 补全 `Mihomo` 与 `Xray-core` 编译器、兼容性矩阵静态告警、4.2 动态本地入站映射 + `coreflow-divert` (`smoltcp` + Darwin PCB 进程识别)、内核在线下载校验、DMG 打包 | 三套内核一键热切换且多应用独立出口表现一致；Xray 缺失 Hysteria2/TUIC 时精准拦截提示；脱敏诊断包一键导出 |
| **M4：macOS 方案 B 与多平台扩展** | 签名版零入侵直通 + 跨平台落地 | 接入 macOS `NEAppProxyProvider` System Extension（需 Apple Developer ID 签名与公证）；按既定 Trait 依次落地 Windows（Wintun + WinDivert + DPAPI + Job Object）与 Linux（TUN + nftables/cgroup v2 + systemd） | macOS 签名版支持零 `utun`、零路由改写的单进程直通并兼容企业 VPN；Windows/Linux 复用 85%+ 核心业务与 UI 代码 |

---

### 附录：macOS 优先架构关键工程风险与应对清单

1. **Apple Developer 签名与 Network Extension 门槛**：开源贡献者通常无付费开发者证书与 Network Extension Entitlement。**应对**：一期（M1–M3）以**完全免特殊 Entitlement 的方案 A（`utun` + Darwin PCB 白名单）+ 系统代理模式**作为默认交付，保证任意开发者 `cargo build` 即可完整运行；方案 B（System Extension）独立置于 `platforms/macos/netext/`，由正式发布流水线签名打包。
2. **macOS 无 `PR_SET_PDEATHSIG` 导致的孤儿内核风险**：仅靠 `Child::drop` 无法防御 `SIGKILL`。**应对**：采用独立进程组 + 匿名管道 EOF 哨兵 + PID 启动清理三重保障，确保任何崩溃路径均不残留端口占用。
3. **Fake-IP 与 macOS 系统服务冲突**：若将 `.local`、Bonjour、Apple Push 或企业内网域名解析为 Fake-IP，会导致 AirDrop、iMessage 或局域网设备失联。**应对**：内置 macOS 专属 `fake_ip_filter` 默认白名单与局域网直连路由例外。
4. **`gpui-kit` 版本迭代速度**：GPUI 生态处于高速演进期，API 变动频繁。**应对**：在根 `Cargo.toml` 严格锁定 `gpui-kit` 版本并通过 `Cargo.lock` 固定依赖，同时将业务状态逻辑全部收口于 `store.rs` / `bridge.rs`，视图层保持薄组件化，降低后续升级适配成本。

---

## 十二、实现状态与发布说明（v0.1.x）

| 能力 | macOS | Windows | Linux |
| :--- | :--- | :--- | :--- |
| 系统代理模式（免提权） | 已实现 | 已实现（WinINet） | 已实现（GNOME / KDE） |
| TUN 模式 | 已实现（LaunchDaemon，sing-box/Mihomo 原生 TUN 或 Xray + 用户态 utun） | 已实现（SCM 系统服务 + Wintun） | 已实现（systemd 服务 + `/dev/net/tun`） |
| 系统服务安装 | 一键授权（osascript） | 一键授权（UAC，按用户 SID 授权） | 一键授权（pkexec，按用户 UID 授权） |
| Network Extension（方案 B） | 规划中 | — | — |
| HTTPS 抓包 | 仅记录明文 HTTP 请求与 HTTPS `CONNECT` 目标，**不解密 HTTPS，不需要也不会自动生成根证书** | 同左 | 同左 |
| 安装包 | 分架构 `.dmg`（Hardened Runtime；配置 secrets 时 Developer ID 签名 + 公证） | 便携 `.zip` + Inno Setup 安装器 | `.tar.gz` + `.deb` |

- **发布流水线**：`.github/workflows/ci.yml` 先执行 `cargo fmt --check` 与许可证清单校验，再并行调用三个平台的可复用工作流（clippy `-D warnings`、使用真实 sing-box / Mihomo / Xray-core 二进制的测试、打包）；只有三平台全部成功才会发布标签版本。Actions 均以提交 SHA 固定，工作流默认只读权限，仅发布作业拥有 `contents: write`。
- **工具链**：`rust-toolchain.toml` 固定 1.100.1；MSRV（`rust-version`）为 1.92。
- **更新检查**：发布仓库由构建期环境变量 `COREFLOW_RELEASE_REPO`（CI 自动设为当前仓库）决定，默认 `zhuhedong/cronflow`；仓库为私有或不存在时提示错误而不是“已是最新”。
- **许可证**：CoreFlow 采用 Apache-2.0；随包分发的 sing-box、Mihomo（GPL-3.0）、Xray-core（MPL-2.0）与 Wintun 的许可证文本和源码说明位于安装包 `licenses/` 目录（`THIRD_PARTY_NOTICES.md`）。
