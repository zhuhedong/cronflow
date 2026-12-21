# CoreFlow 系统架构设计方案

[English](architecture.md) | **简体中文**

> **文档版本**：v2.0  
> **目标形态**：跨平台纯原生桌面网络路由编排、策略管理与流量诊断工作台  
> **技术基座**：Rust + GPUI（`gpui-kit`） + 免提权自拉起 / 按需授权双态守护服务 + 独立数据面子进程（Sidecar）隔离  
> **平台覆盖**：macOS（Apple Silicon / Intel：双栈 `utun` + `SCDynamicStore` + IOKit + Keychain）、Windows（Wintun + WinINet 系统代理 + DPAPI + SCM 系统服务）与 Linux（`/dev/net/tun` + `/proc` 套接字归属 + `gsettings`/KDE + Secret Service + systemd）。

> [!IMPORTANT]
> **合规说明**：CoreFlow 仅为通用本地网络路由配置、拓扑编译与流量观测软件框架，不内置、不托管、不提供任何远程服务器、网关端点或第三方网络接入服务。详情请参阅仓库根目录[合规与免责声明](../README.zh-CN.md#合规与免责声明)。

---

## 目录

1. [产品定位与核心架构原则](#一产品定位与核心架构原则)
2. [总体系统架构与模块划分](#二总体系统架构与模块划分)
3. [核心领域模型（Unified IR）与存储安全](#三核心领域模型unified-ir与存储安全)
4. [多引擎编译管线与统一可观测性](#四多引擎编译管线与统一可观测性)
5. [双模式应用级分流引擎与网络层设计](#五双模式应用级分流引擎与网络层设计)
6. [本地 IPC 通信协议与安全鉴权](#六本地-ipc-通信协议与安全鉴权)
7. [原生桌面交互层（GPUI / gpui-kit）与工作区设计](#七原生桌面交互层gpui--gpui-kit与工作区设计)
8. [端点 URI 序列化与自建网关配置模板生成](#八端点-uri-序列化与自建网关配置模板生成)
9. [故障安全（Fail-Safe）网络守卫与自愈机制](#九故障安全fail-safe网络守卫与自愈机制)
10. [工程目录与核心依赖选型](#十工程目录与核心依赖选型)
11. [实现状态与发布流水线](#十一实现状态与发布流水线)

---

## 一、产品定位与核心架构原则

CoreFlow 是一款面向**企业混合办公内网接入、多环境软件研发联调、本地复杂分流策略验证及进程级流量诊断**的跨平台纯原生桌面工作台。系统基于 **Rust + GPUI（`gpui-kit`）** 构建硬件加速原生界面，采用 **“无特权桌面端 + 用户态/提权双态守护服务 + 独立数据面子进程（Sidecar）”** 三层多进程隔离架构，支持外部可插拔转发引擎热切换，并将结构化 YAML/JSON 拓扑配置与独立自建网关端点及多跳链路编排融合于同一领域模型。

### 核心设计原则

1. **结构化拓扑与独立网关双轨统一**  
   无损解析结构化 YAML/JSON 路由配置（多层嵌套策略组、自适应延迟优选/负载均衡组、远程规则集与含 `AND`/`OR`/`NOT` 的布尔复合流量规则）并内置正则筛选与去重流水线；同时将独立网关端点（HTTP CONNECT、SOCKS5、SSH 隧道、WireGuard 及标准 TLS/QUIC 安全传输层）与多跳有向无环图（DAG）链路作为一等公民存储与调度。
2. **纯原生无浏览器依赖（GPU 硬件渲染）**  
   完全脱离 Electron 与系统 WebView（WKWebView / WebView2），依托 `gpui-kit` 直接调用底层图形接口（macOS Metal、Windows Direct3D、Linux Vulkan），兼顾低常驻内存、亚秒级冷启动与 120Hz 高刷屏幕下的流畅实时图表绘制。
3. **权限最小化隔离**  
   桌面 GUI 始终以普通登录用户权限运行，避免提权 GUI 引发的权限风险与拖拽/剪贴板异常；虚拟网卡创建（`utun` / Wintun / TUN）、路由表与系统 DNS 变更以及子进程托管全部下沉至后台守护服务。
4. **数据面解耦与开源许可证隔离**  
   外部数据面转发引擎不以源码或静态库形式编译进主程序，统一以未经修改的独立二进制子进程（Sidecar）运行，兼具独立完整性校验、OOM/崩溃隔离、架构精准匹配（`arm64` / `x86_64`）及清晰的开源许可证边界（见 `THIRD_PARTY_NOTICES.md`）。
5. **故障安全（Fail-Safe）宿主机网络守卫**  
   无论遇到异常崩溃、强杀信号、笔记本盒盖休眠唤醒还是 Wi-Fi/热点切换，守护服务均能自动协调物理网卡绑定或基于原子快照回滚虚拟网卡、路由表与系统 DNS，杜绝宿主机网络锁死。
6. **macOS 优先打磨，跨平台抽象内建**  
   平台差异（`launchd`、`utun`、Darwin Socket PCB 查表、`SystemConfiguration`、IOKit 电源事件、Keychain、Windows SCM/Wintun/DPAPI、Linux systemd/TUN/Secret Service）全部收敛在强类型 Rust Trait 之后。

---

## 二、总体系统架构与模块划分

### 2.1 三进程协作模型

```mermaid
flowchart TB
    subgraph UserSpace["普通用户会话层"]
        GUI["coreflow-gui (GPUI + Metal + 系统托盘控制中心)"]
        KC["系统凭据库 (Keychain / DPAPI / Secret Service)"]
        DB[("SQLite WAL (Unified IR + 信封加密密文)")]
        GUI <--> DB
        GUI <--> KC
    end

    IPC["本地 IPC 通道 (Unix Domain Socket / Named Pipe + 对端强鉴权)"]
    GUI <==> IPC

    subgraph ServiceSpace["后台守护服务层 (普通用户态 或 按需授权系统服务)"]
        SVC["coreflow-service (网络守卫 / 进程归属识别 / 子进程托管)"]
        DIV["coreflow-divert (utun / Wintun / TUN + smoltcp + 系统代理)"]
        ADAPT["coreflow-adapter (统一配置编译 / 安全策略收口 / 探测 / 监控聚合)"]
        SVC --- DIV
        SVC --- ADAPT
    end

    IPC <==> SVC

    subgraph SidecarSpace["受控独立子进程组 (匿名管道 EOF 哨兵)"]
        CORE["外部数据面 Sidecar 引擎 (协议封装 / 多跳链路转发 / 规则执行)"]
    end

    ADAPT -- "受限运行时配置 + 本地回环控制接口" --> CORE
    DIV -- "动态 127.0.0.1 SOCKS5 入站映射" --> CORE
```

| 进程角色 | 运行权限 | 核心职责 | 生命周期管理 |
| :--- | :--- | :--- | :--- |
| **桌面界面进程 (`coreflow-gui`)** | 普通桌面登录用户 | 原生 GPU 界面渲染、本地拓扑与端点编辑、系统托盘交互、实时流量与审计图表展示、远程配置拉取与 WebDAV 同步 | 随用户按需启动；关闭主窗口默认最小化至菜单栏/系统托盘 |
| **后台守护服务 (`coreflow-service`)** | 免提权用户态（默认）或系统服务（`root` / `LocalSystem`） | 托管数据面子进程、创建与销毁虚拟网卡、维护原子网络快照、查询系统套接字进程归属、提供带身份鉴权的本地 IPC 服务 | 默认由 GUI 自动拉起免提权用户态进程；开启 TUN 模式时按需一键授权注册为 LaunchDaemon / Windows SCM / systemd 服务 |
| **数据面子进程（Sidecar）** | 受控进程组（受安全策略与哨兵约束） | 仅负责底层隧道加解密、多跳链路转发、DNS 解析与已编译分流规则执行 | 由守护服务按需拉起、配置热重载与崩溃退避重启；守护服务退出时强制连带终止 |

### 2.2 Cargo Workspace 模块职责

| Crate | 职责定位 | 关键输出 |
| :--- | :--- | :--- |
| **`coreflow-ir`** | 领域模型、IPC 契约与本地加密存储层 | Unified IR 核心实体、IPC 指令/事件 Schema、URI/YAML/INI 解析器、自建网关模板生成器、SQLite WAL 存储引擎与 `SecretVault` 信封加密抽象 |
| **`coreflow-adapter`** | 多后端编译、安全策略与遥测聚合层 | `CoreCompiler` 契约、可插拔数据面配置编译器、`config_policy` 安全收口策略、动态回环 SOCKS5 入站分配器、并发连通性探测与统一监控客户端 |
| **`coreflow-divert`** | 跨平台流量接管与系统代理层 | `TrafficInterceptor` 统一抽象、用户态 TCP/IP 协议栈（`smoltcp`）、macOS 双栈 `utun` + Darwin PCB 归属识别 + 系统代理、Windows Wintun + WinINet、Linux TUN + `/proc` + GNOME/KDE 系统代理 |
| **`coreflow-service`** | 后台守护服务二进制 | 带对端代码签名/UID/SID 鉴权的 IPC 服务端、系统服务安装器、Fail-Safe 网络快照与 `--recover-network` 急救模式、休眠/切网监听器、二进制 SHA-256 校验及低权限 JS 覆写沙箱 |
| **`coreflow-gui`** | 原生桌面工作台二进制 | 基于 `gpui-kit` 的六大功能工作区、Tokio/GPUI 节流状态桥接器、动态系统托盘、Theme Hub 双模主题系统、`.app` 应用扫描与多行代码覆写编辑器 |

---

## 三、核心领域模型（Unified IR）与存储安全

系统内部不以特定转发引擎的原生配置文件作为持久化真值源。所有界面编辑、拓扑导入与规则编排均作用于强类型 **Unified IR（统一中间表示）**，在启动或热重载时按当前所选后端动态编译至受保护的运行时工作目录。

### 3.1 五大核心实体

1. **独立网关端点 (`StandaloneNode`)**
   - **基础元数据**：`id (UUIDv7)`、`name`、`group`、`server`（主机名或 IP）、`port`、`tags`、`notes`、`created_at`、`updated_at`。
   - **强类型传输配置 (`ProtocolConfig`)**：统一建模标准网络代理与安全隧道协议（`SOCKS5`、`HTTP/HTTPS CONNECT`、`SSH 隧道`、`WireGuard`、`TLS 多路复用流隧道`、`QUIC/UDP 拥塞控制隧道`等）及底层传输封装（`TCP` / `WebSocket` / `gRPC` / `HTTP Upgrade`）与拨号增强选项（`smux` / `tfo` / `mtls`）。
   - **自建对端提示槽 (`ServerReverseHints`, 可选)**：仅用于生成自建网关服务端配置模板（如服务端密钥对、证书路径、ACME 域名、监听端口）。**客户端编译器严格忽略该字段，绝不写入运行时客户端配置，亦绝不随分享 URI 导出**。
   - **探测缓存**：最近一次 TCP 握手延迟、端到端 HTTP 状态探测延迟及探测时间戳。

2. **多跳链路编排 (`ProxyChain`)**
   - 由至少 2 个有序端点 ID 构成的转发链（`hops: Vec<NodeId>`，例如：`边缘接入跳板网关 → 预发环境内网网关`）。
   - **有向无环图（DAG）强校验**：保存与编译前强制检查跳数 ≥ 2、端点存在性、无重复节点与环路引用，并校验相邻跳传输层能力兼容性。

3. **应用级分流规则 (`AppRule`)**
   - **匹配器 (`AppMatcher`)**：支持 macOS `BundleId`（应用升级或移动目录不失效）、`ProcessName`（适合 `curl`、`git`、`node` 等命令行进程）及 `ExecutablePath`（精确路径或前缀通配）。
   - **目标动作 (`OutboundTarget`)**：`DefaultOutbound` | `Node(NodeId)` | `Chain(ChainId)` | `Direct` | `Block`。
   - **附加策略**：`force_dns_hijack: bool`（拦截目标进程的硬编码 DNS 请求以防解析绕过）与 `include_child_processes: bool`（向子进程继承分流策略）。

4. **全局运行配置 (`RuntimeConfig`)**
   - 包含当前激活的数据面引擎类型、默认出口目标、拦截引擎模式（`UtunSplit` / `SystemProxy` / `WinDivert`［实际对应 Windows Wintun 用户态按进程分流］/ 规划中的 `NeAppProxy`）、本地混合代理端口（默认 `7897`）、仅绑定 `127.0.0.1` 的随机鉴权控制端口、分流 DNS 配置（本地/内网直连 DNS、远端隧道加密 DNS、Fake-IP 地址池 `198.18.0.0/15` 及 `.local` / `.lan` / 系统服务白名单过滤）与私有局域网直连开关。

5. **数据面资产清单 (`CoreBinary`)**
   - 记录本地已安装数据面组件的类别、版本、架构、路径与 `sha256` 摘要；拉起前强制重算 SHA-256 并校验原生可执行文件头（Mach-O / ELF / PE）。

### 3.2 存储安全与全链路脱敏

1. **嵌入式 SQLite WAL 持久化**：启用 `PRAGMA journal_mode = WAL;` 与外键约束，由内建版本化迁移器维护表结构演进。
2. **分层信封加密（`SecretVault`）**：
   - **数据加密层**：使用 **AES-256-GCM** 对每条端点的敏感字段独立加密，每次写入生成随机 96-bit Nonce，并以 `id + schema_version` 作为附加认证数据（AAD），防御跨行替换与篡改。
   - **主密钥托管层**：256-bit 主密钥（MEK）托管于系统级凭据库（macOS Keychain / Windows DPAPI / Linux Secret Service），单次读取即可解密全库密文，避免批量导入时反复触发系统钥匙串弹窗。
   - **离线加密备份（`.cfbak`）**：使用 **Argon2id** 从用户备份口令派生密钥，生成可跨平台安全迁移的加密归档。
3. **展示与日志脱敏**：界面提供一键**隐私模式**遮蔽服务器地址与备注；日志环形缓冲区与诊断导出器自动将服务器 IP、UUID、口令、密钥与鉴权令牌替换为 `[REDACTED_IP]` / `[REDACTED_SECRET]`。

---

## 四、多引擎编译管线与统一可观测性

### 4.1 静态能力兼容性矩阵

切换数据面引擎、保存端点或编排多跳链路时，`coreflow-adapter` 先执行静态兼容性校验并输出分级诊断（`Error` 阻断 / `Warning` 降级提示）：

| 能力维度 | 通用数据面引擎（默认） | 规则图数据面引擎 | 流式数据面引擎 |
| :--- | :--- | :--- | :--- |
| **标准代理与流式安全隧道（SOCKS5 / HTTP / TLS）** | 完整支持 | 完整支持 | 完整支持 |
| **WireGuard 三层隧道端点** | 完整支持 | 完整支持 | 完整支持 |
| **QUIC / UDP 拥塞控制隧道** | 完整支持 | 完整支持 | 阻断并提示切换至通用引擎 |
| **多跳链路编译映射** | 出站 `detour` 字段串联 | `dialer-proxy` 字段串联 | `proxySettings.tag` 串联 |
| **原生进程路由规则** | 支持（`process_name` / `process_path`） | 支持（`PROCESS-NAME` / `PROCESS-PATH`） | 通过 4.2 动态本地入站映射补齐 |
| **运行时遥测接口** | 本地回环 REST / WebSocket | 本地回环 REST / WebSocket | 本地回环 gRPC `StatsService` + 结构化日志流 |

### 4.2 跨引擎动态回环入站映射机制

为确保在**任意拦截模式与任意数据面引擎**下均能一致实现“应用 A 走测试网关 A、应用 B 走跳板→预发环境链路、其余应用直接走物理网卡”（尤其面向不具备原生进程路由规则的引擎）：

1. **出口目标去重**：扫描所有启用的 `AppRule`，提取唯一 `OutboundTarget` 集合。
2. **动态回环入站分配**：为每个目标在运行时配置中声明仅监听 `127.0.0.1` 的专属 SOCKS5 入站，并注入单次会话随机鉴权令牌，防止本机无关进程未授权接入。
3. **最高优先级入站路由**：在编译路由表顶端生成精确映射规则 `inbound_tag == "cf-in-<hash>" -> outbound_tag`。
4. **端口映射表原子同步**：将只读 `TargetPortMap` 同步至 `coreflow-divert`，拦截层识别源进程后按表转发即可抹平底层引擎差异。

### 4.3 子进程防孤儿机制与统一遥测

- **跨平台防孤儿进程**：macOS 采用“独立进程组（`setpgid` + `killpg`）+ 异步 `Child::wait()` + **匿名管道 EOF 哨兵**（守护进程被 `SIGKILL` 时内核立即关闭写端触发子进程自毁）+ 启动残留 PID 清理”四重防线；Windows 绑定 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 作业对象；Linux 使用 `prctl(PR_SET_PDEATHSIG, SIGKILL)` 与 `systemd` 服务单元约束。
- **崩溃自愈与熔断**：非预期退出触发指数退避重启（`1s -> 3s -> 8s`）；60 秒内连续崩溃 3 次立即触发熔断并执行 Fail-Safe 网络还原。
- **统一遥测输出**：屏蔽底层 REST/WebSocket 与 gRPC 协议差异，统一输出 `TrafficTick`（1Hz）、`ConnectionSnapshot`（2Hz 增量）与已脱敏 `LogEntry`（5,000 条环形缓冲）。

---

## 五、双模式应用级分流引擎与网络层设计

### 5.1 跨平台拦截模式矩阵

| 运行模式 | macOS 实现 | Windows 实现 | Linux 实现 | 适用场景与特点 |
| :--- | :--- | :--- | :--- | :--- |
| **方案 A：虚拟网卡应用级分流（已落地）** | 双栈 `utun` + Darwin Socket PCB 进程归属 + `IP_BOUND_IF` 防环路 | Wintun 虚拟网卡 + IP Helper 进程查表 | `/dev/net/tun` + `/proc` / netlink 归属识别 | 覆盖全部 TCP/UDP 流量（含不遵循系统代理的命令行工具与桌面程序），支持应用白名单分流与全局规则分流 |
| **方案 B：零虚拟网卡单进程透明代理（规划中）** | `NETransparentProxyProvider` / `NEAppProxyProvider` 系统扩展 | WFP 驱动拦截 | `nftables` + `cgroup v2` + TPROXY | 零虚拟网卡、不改宿主机路由表；macOS 需 Apple Developer Network Extension 专用签名授权 |
| **系统代理模式（已落地，免提权）** | `SystemConfiguration` HTTP/SOCKS5 系统代理 + Bypass 列表 | WinINet 注册表系统代理 | GNOME `gsettings` / KDE 系统代理 | 无需管理员提权即可即开即用，覆盖浏览器与主流桌面应用 |

### 5.2 方案 A（虚拟网卡应用级分流）核心数据链路

```mermaid
flowchart LR
    APP["桌面应用与命令行流量"] --> ROUTE["系统路由接管 (utun + 物理网卡直连例外路由)"]
    ROUTE --> UTUN["双栈虚拟网卡 (IPv4 198.18.0.1/15 + IPv6 fc00::1/18)"]
    UTUN --> CHECK{"当前引擎是否支持原生进程路由?"}
    CHECK -- "原生快速路径" --> NATIVE["引擎内建进程识别与规则匹配"]
    CHECK -- "通用用户态路径" --> SMOL["coreflow-divert (smoltcp 协议栈 + PCB/套接字归属查表)"]
    SMOL --> MAP["查询 TargetPortMap -> 127.0.0.1 专属 SOCKS5 入站"]
    MAP --> CORE["外部数据面 Sidecar"]
    NATIVE --> OUT["物理网卡绑定 (IP_BOUND_IF) -> 远端网关或本地直连"]
    CORE --> OUT
```

1. **物理出口防环路**：启动前动态探测主物理网卡（如 `en0`）与默认网关，对出站套接字强制设置 `IP_BOUND_IF` / `IPV6_BOUND_IF` 物理网卡绑定，并为远端网关地址、私有局域网网段（RFC1918 / 链路本地）及组播/mDNS 保留物理直连路由，确保局域网 SSH、打印与 AirDrop 正常通信。
2. **进程与 App Bundle 归属识别**：通过系统套接字表结合进程路径查询并归一化为 macOS `CFBundleIdentifier`（按 `(pid, proc_start_time)` 维护 LRU 缓存以防 PID 复用误判）。
3. **DNS 接管与防泄漏**：开启虚拟网卡前备份各活跃网络服务原始 DNS，运行期将 53 端口解析请求统一引导至隧道内哨兵地址 `198.18.0.2` 按策略分流解析，停止或异常恢复时按快照精确还原。

### 5.3 `TrafficInterceptor` 跨平台统一接口

```rust
#[async_trait]
pub trait TrafficInterceptor: Send + Sync {
    /// 返回当前后端能力描述（是否需提权、是否支持按 BundleId/PID 拦截、是否创建虚拟网卡）
    fn capabilities(&self) -> InterceptorCapabilities;

    /// 启动拦截引擎并应用路由计划与本地入站端口映射表
    async fn start(&self, plan: InterceptionPlan) -> Result<(), InterceptError>;

    /// 热更新应用分流规则与端口映射表（保持存量连接不断开）
    async fn reload_rules(&self, plan: InterceptionPlan) -> Result<(), InterceptError>;

    /// 停止拦截并释放虚拟网卡与系统代理资源
    async fn stop(&self) -> Result<(), InterceptError>;

    /// 响应宿主机网络切换或休眠唤醒事件
    async fn on_network_change(&self, event: NetworkChangeEvent) -> Result<(), InterceptError>;
}
```

---

## 六、本地 IPC 通信协议与安全鉴权

### 6.1 传输介质与帧协议

- **macOS / Linux**：Unix Domain Socket（提权模式位于 `/var/run/coreflow/service.sock`，用户态模式位于当前用户私有运行时目录）。
- **Windows**：命名管道 `\\.\pipe\coreflow-service`，系统服务模式下通过显式 SDDL ACL 仅向 `SYSTEM`、`Administrators` 与安装授权用户 SID 开放访问，并双向校验客户端/服务端会话身份。
- **帧封装**：基于 `LengthDelimitedCodec` 的 `[4 字节大端长度][UTF-8 JSON 载荷]`，鉴权前单帧上限 `4 KiB`，鉴权后上限 `32 MiB`，单连接复用请求/响应与服务端事件流推送。

### 6.2 对端强鉴权与特权安全边界

当 `coreflow-service` 以系统特权（`root` / `LocalSystem`）运行时，实施多重纵深防御以阻断本机未授权进程借道提权：

1. **内核级对端凭证读取**：读取 macOS `LOCAL_PEERCRED` + `LOCAL_PEERTOKEN` 审计令牌、Linux `SO_PEERCRED`、Windows 管道客户端令牌 SID。
2. **代码签名与信任锚绑定**：
   - **macOS**：基于不可复用的审计令牌调用 `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` 校验有效代码签名与 **Hardened Runtime**（阻断 `DYLD_*` 注入），并要求匹配受信 Team ID + Bundle ID、安装时登记在 root 专属 `authorized_clients.json` 中的 CDHash，或全路径归属 root。
   - **Linux**：仅允许 `/etc/coreflow/authorized_clients.json` 中经 `pkexec`/`sudo` 登记的桌面用户 UID 及受信可执行文件摘要。
   - **Windows**：管道 SDDL ACL、令牌文件与会话 SID 双重校验。
3. **特权服务拒绝客户端网络任务（`HANDLED_BY_CLIENT`）**：远程配置拉取、WebDAV 同步、出口网络诊断、版本更新检查与任意目标探测一律由普通权限桌面端执行，特权服务拒绝代发。
4. **编译产物安全收口（`coreflow-adapter::config_policy`）**：特权模式下强制剥离外部控制器、调试接口与任意日志输出指令，将所有可写缓存/状态路径严格约束在受管工作目录内，并禁止拉起外部程序。
5. **无特权 JS 覆写沙箱**：JavaScript `main(config, profileName)` 脚本绝不在高权限服务进程内运行，而是交由清空环境变量的 `nobody` 子进程（macOS/Linux）或零权限运行时（Windows）带超时限制执行；数据库中的覆写脚本自身采用保险库密钥 AEAD 封存防篡改。

---

## 七、原生桌面交互层（GPUI / gpui-kit）与工作区设计

### 7.1 Tokio 与 GPUI 异步节流桥接

```mermaid
flowchart LR
    SVC["coreflow-service (IPC)"] <--> TOKIO["后台 Tokio 运行时 (重连守护 / 节流聚合)"]
    TOKIO -- "节流快照流 (flume)" --> BRIDGE["GPUI AsyncApp 桥接层 (主线程消费)"]
    BRIDGE -- "分片原子更新 + cx.notify()" --> STORE["全局状态 AppStore (运行态 / 速率环 / 连接表 / 日志环)"]
    STORE --> VIEWS["gpui-kit 业务视图 (按需局部重绘)"]
    VIEWS -- "用户操作指令" --> TOKIO
```

- **渲染节流控制**：实时吞吐曲线按 `1Hz` 更新 60 点环形缓冲；活跃连接表按 `2Hz` 增量合并并配合虚拟滚动列表（Virtual List）支撑数千并发连接流畅滚动；日志流按 `100ms` 批处理并在页面隐藏时自动降频，后台空闲 CPU 占用保持在 `< 1%`。

### 7.2 六大功能工作区与菜单栏托盘

1. **总览（Dashboard）**：核心路由总开关、数据面引擎与拦截模式速切、当前拓扑链路预览、实时上下行速率图、网络健康自检与“一键恢复宿主机网络”按钮。
2. **端点与配置池（Nodes & Profiles）**：分组与标签筛选、顶部隐私掩码开关、URI/YAML/WireGuard `.conf` 导入、并发 TCP/HTTP 连通性检测、YAML/JSON/JS 配置覆写管理及自建网关对端模板导出。
3. **多跳链路编排（Chains）**：可视化多跳节点串联（如跳板网关→目标环境网关）、实时 DAG 无环与能力兼容性校验、整条链路端到端连通性验证。
4. **分流规则与按需触发（Rules & On-Demand）**：原生应用选择器（自动扫描已安装应用图标与 `BundleId`）、进程名/路径/域名复合规则、优先级调整、强制 DNS 接管开关，以及基于 Wi-Fi SSID / 有线网络环境的 On-Demand 自动切换策略。
5. **连接审计与日志（Monitor）**：活跃连接实时审计表（显示归属进程、命中规则、目标地址、实时速率并支持单条/全部断开）与分级过滤脱敏日志视图（支持一键导出脱敏诊断包）。
6. **系统设置（Settings）**：数据面组件完整性校验与版本管理、分流 DNS 与 Fake-IP 过滤列表、系统服务一键授权管理、WebDAV 与 `.cfbak` 加密备份恢复，以及 **Theme Hub**（6 套日夜双模精选主题 + 自定义 `.json` 主题扩展）。

---

## 八、端点 URI 序列化与自建网关配置模板生成

- **双向端点解析器（`coreflow-ir::uri`）**：支持标准代理与隧道配置（`socks5://`、`http://`、`ssh://`、`wireguard://` / 标准 `[Interface]`-`[Peer]` INI 文本及结构化安全隧道 URI）的双向解析与导出，内置严格长度与编码校验，并在导出时自动剥离 `ServerReverseHints` 服务端敏感字段。
- **自建网关对端配置模板生成器（`coreflow-ir::reverse`）**：面向企业测试环境或自托管基础设施运维场景，可基于本地端点参数联动生成配套的服务端配置模板、`systemd` 单元文件、Docker Compose 编排文件及宿主机防火墙放行规则，预览界面默认遮蔽私钥字符。

---

## 九、故障安全（Fail-Safe）网络守卫与自愈机制

```mermaid
stateDiagram-v2
    [*] --> Clean: 启动检查无残留快照
    [*] --> Recovering: 检测到残留脏快照 (上次断电或异常强杀)
    Clean --> Snapshotted: 原子写入 network_snapshot.json (fsync + rename)
    Snapshotted --> Active: 虚拟网卡、路由、DNS 与系统代理就绪
    Active --> Reconciling: 监听到系统休眠唤醒或主物理网卡切换
    Reconciling --> Active: 刷新物理出口绑定与直连例外路由成功
    Active --> Recovering: 正常停止、收到 SIGTERM 或触发子进程熔断
    Reconciling --> Recovering: 连续重协调失败触发保护回滚
    Recovering --> Clean: 卸载虚拟网卡、还原路由/DNS/系统代理并清理快照
```

1. **原子网络快照（`network_snapshot.json`）**：修改任何宿主机网络状态前，通过 `write tmp -> fsync -> atomic rename` 记录变更前的主物理接口与默认网关、各网络服务原始 DNS（区分 DHCP 与手动静态配置）、系统代理状态及注入路由清单。
2. **操作系统事件实时联动**：监听 macOS `SCDynamicStore` 网络状态键与 IOKit 电源休眠/唤醒事件，休眠前暂停健康探测避免误熔断，唤醒或切换热点后自动重绑物理出口网卡。
3. **命令行独立急救入口**：即使桌面客户端不可用，执行 `sudo coreflow-service --recover-network` 亦可直接读取快照完成确定性网络还原。

---

## 十、工程目录与核心依赖选型

### 10.1 Cargo Workspace 目录结构

```text
CoreFlow/
├── Cargo.toml                         # Workspace 根配置与统一依赖锁
├── README.md                          # 默认英文项目说明文档
├── README.zh-CN.md                    # 简体中文项目说明文档
├── docs/
│   ├── architecture.md                # 系统架构设计方案（英文默认版）
│   └── architecture.zh-CN.md          # 系统架构设计方案（简体中文版）
├── crates/
│   ├── coreflow-ir/                   # Unified IR、URI/YAML 解析器、网关模板生成、SQLite + SecretVault
│   ├── coreflow-adapter/              # 可插拔配置编译器、config_policy 安全策略、JS 覆写、探测与遥测聚合
│   ├── coreflow-divert/               # TrafficInterceptor、smoltcp 协议栈、macOS/Windows/Linux TUN 与系统代理
│   ├── coreflow-service/              # 守护服务宿主、对端强鉴权 IPC、NetworkGuard 快照守卫与低权限 JS 沙箱
│   └── coreflow-gui/                  # gpui-kit 原生桌面工作台、托盘控制中心、Theme Hub 与六大功能视图
├── platforms/                         # macOS 应用包模板/plist、Windows Inno Setup 脚本、Linux systemd 单元模板
└── xtask/                             # 跨平台打包与第三方依赖许可证清单生成工具
```

### 10.2 核心 Rust 依赖选型

| 能力域 | 核心 Crate | 选型依据 |
| :--- | :--- | :--- |
| **原生 GPU 界面** | `gpui-kit` + `tray-icon` | 纯原生硬件加速渲染，摆脱 Electron/WebView 内存与启动开销 |
| **异步运行时与通信** | `tokio` + `tokio-util` + `flume` | 异步高并发网络与定长帧 IPC 编解码、无锁跨线程状态同步 |
| **持久化与密码学** | `rusqlite`（bundled WAL）+ `aes-gcm` + `argon2` + `x25519-dalek` + `zeroize` | 零外部数据库依赖，配合系统凭据库信封加密与内存敏感数据清零 |
| **用户态网络栈与 TUN** | `tun-rs` + `smoltcp` + `socket2` | 纯 Rust 用户态 TCP/IP 协议栈、跨平台虚拟网卡管理及 `IP_BOUND_IF` 物理网卡防环路绑定 |
| **HTTP / WS / TLS** | `reqwest`（`rustls`）+ `tokio-tungstenite` | 纯 Rust 内存安全 TLS 实现，消除跨平台 OpenSSL 编译耦合 |

---

## 十一、实现状态与发布流水线

| 能力项 | macOS | Windows | Linux |
| :--- | :--- | :--- | :--- |
| 系统代理模式（免提权） | 已实现 | 已实现（WinINet） | 已实现（GNOME / KDE） |
| 虚拟网卡（TUN）模式 | 已实现（LaunchDaemon + `utun`） | 已实现（SCM 系统服务 + Wintun） | 已实现（`systemd` + `/dev/net/tun`） |
| 系统服务一键授权安装 | 已实现（`osascript`） | 已实现（UAC，绑定安装用户 SID） | 已实现（`pkexec`，绑定安装用户 UID） |
| Network Extension（方案 B） | 规划中 | — | — |
| HTTP 流量审计 | 仅记录明文 HTTP 元数据与 HTTPS `CONNECT` 目标域名（不解密 TLS，不生成根证书） | 同左 | 同左 |
| 发行安装包 | 分架构 `.dmg`（Hardened Runtime） | 便携 `.zip` + Inno Setup 安装器 | `.tar.gz` + `.deb` |

- **CI 与发布门禁**：`.github/workflows/ci.yml` 先执行 `cargo fmt --check` 与 `cargo xtask licenses --check`，随后并行执行 macOS、Linux、Windows 三平台构建、Clippy 零警告检查、端到端配置契约测试与打包；仅当三端全部通过时才执行标签发布。GitHub Actions 全部通过提交 SHA 固定，默认只读权限。
- **工具链版本**：`rust-toolchain.toml` 固定为 `1.100.1`，最低支持 Rust 版本（MSRV）为 `1.92`。
- **许可证合规**：CoreFlow 本体采用 Apache-2.0 许可证（`LICENSE`）；随发行包独立分发的第三方可执行组件保留各自原始开源许可证，详见 `THIRD_PARTY_NOTICES.md` 与 `licenses/`。
