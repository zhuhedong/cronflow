# CoreFlow System Architecture

**English** | [简体中文](architecture.zh-CN.md)

> **Document Version**: v2.0  
> **Target Form**: Cross-Platform Pure-Native Desktop Network Routing, Policy Orchestration & Traffic Diagnostics Workbench  
> **Core Stack**: Rust + GPUI (`gpui-kit`) + Unprivileged Auto-Spawn / On-Demand Privileged Background Daemon + Isolated Data-Plane Sidecars  
> **Platform Coverage**: macOS (Apple Silicon / Intel: dual-stack `utun` + `SCDynamicStore` + IOKit + Keychain), Windows (Wintun + WinINet system proxy + DPAPI + SCM service), and Linux (`/dev/net/tun` + `/proc` socket attribution + `gsettings`/KDE + Secret Service + systemd).

> [!IMPORTANT]
> **Compliance Note**: CoreFlow is a general-purpose local network routing, configuration compilation, and diagnostics software framework. It does not bundle, host, or provide any remote servers, gateway endpoints, or network access services. See the [Compliance & Legal Disclaimer](../README.md#compliance--legal-disclaimer).

---

## Table of Contents

1. [Positioning & Architectural Principles](#1-positioning--architectural-principles)
2. [Overall System Architecture & Workspace Modules](#2-overall-system-architecture--workspace-modules)
3. [Domain Model (Unified IR) & Storage Security](#3-domain-model-unified-ir--storage-security)
4. [Multi-Engine Compilation & Unified Telemetry](#4-multi-engine-compilation--unified-telemetry)
5. [Dual-Mode Per-Application Traffic Routing Engine](#5-dual-mode-per-application-traffic-routing-engine)
6. [Local IPC Protocol & Security Boundaries](#6-local-ipc-protocol--security-boundaries)
7. [Native Desktop UI (GPUI / gpui-kit) & Workspaces](#7-native-desktop-ui-gpui--gpui-kit--workspaces)
8. [Endpoint URI Serialization & Self-Hosted Gateway Templates](#8-endpoint-uri-serialization--self-hosted-gateway-templates)
9. [Fail-Safe Network Guard & Self-Healing](#9-fail-safe-network-guard--self-healing)
10. [Workspace Layout, Crate Selection & Milestones](#10-workspace-layout-crate-selection--milestones)
11. [Implementation Status & Release Pipeline](#11-implementation-status--release-pipeline)

---

## 1. Positioning & Architectural Principles

CoreFlow is a cross-platform pure-native desktop workbench for programmable local traffic routing, multi-gateway orchestration, and real-time network diagnostics. Built with **Rust** and **GPUI (`gpui-kit`)**, it adopts a three-tier multi-process architecture: **Unprivileged Desktop Client + Dual-Mode (User / Privileged) Background Service + Isolated Data-Plane Sidecar Processes**. It supports hot-switching across pluggable external data-plane engines while unifying structured YAML/JSON routing topologies with standalone self-hosted gateway endpoints and multi-hop relay chains.

### Core Design Principles

1. **Unified Structured Topologies & Standalone Endpoints**  
   Losslessly parses structured YAML/JSON routing profiles (nested policy groups, adaptive latency/load-balancing groups, remote rule sets, and composite boolean `AND` / `OR` / `NOT` traffic rules) alongside regex filtering and normalization pipelines, while treating standalone gateway endpoints (HTTP CONNECT, SOCKS5, SSH, WireGuard, and TLS/QUIC tunnel transports) and multi-hop DAG chains as first-class citizens.
2. **Pure Native GPU Rendering (Zero WebView / Electron)**  
   Renders directly via OS graphics APIs (**macOS Metal**, Windows Direct3D, Linux Vulkan) through `gpui-kit`, delivering sub-second cold startups, low resident memory footprint, and smooth 120Hz ProMotion telemetry charts.
3. **Strict Least-Privilege Separation**  
   The GUI always runs under the standard logged-in desktop user—avoiding repeated elevation prompts or broken drag-and-drop/clipboard integration. Virtual adapter creation (`utun` / Wintun / TUN), route and DNS mutations, and sidecar lifecycle management are isolated inside the background daemon.
4. **Data-Plane Decoupling & License Isolation**  
   External forwarding engines are never statically linked into CoreFlow; they execute strictly as unmodified child processes (sidecars). This provides independent binary verification, crash/OOM containment, architecture matching (`arm64` / `x86_64`), and clean license boundaries (see `THIRD_PARTY_NOTICES.md`).
5. **Fail-Safe Host Network Guard**  
   Across crashes, unexpected signals, laptop sleep/wake cycles, or Wi-Fi/hotspot transitions, the daemon automatically reconciles interfaces or rolls back virtual adapters, routing tables, and DNS settings from an atomic pre-flight snapshot—preventing host network lockouts.
6. **macOS-First Polish with Cross-Platform Traits**  
   Platform-specific mechanics (`launchd`, `utun`, Darwin socket PCB attribution, `SystemConfiguration`, IOKit power events, Keychain, `.app` bundle discovery, Windows SCM/Wintun/DPAPI, Linux systemd/TUN/Secret Service) are cleanly encapsulated behind Rust traits.

---

## 2. Overall System Architecture & Workspace Modules

### 2.1 Three-Process Collaboration Model

```mermaid
flowchart TB
    subgraph UserSpace["Unprivileged User Session"]
        GUI["coreflow-gui (GPUI + Metal + System Tray)"]
        KC["OS Credential Vault (Keychain / DPAPI / Secret Service)"]
        DB[("SQLite WAL (Unified IR + Encrypted Secrets)")]
        GUI <--> DB
        GUI <--> KC
    end

    IPC["Local IPC (Unix Domain Socket / Named Pipe + Peer Auth)"]
    GUI <==> IPC

    subgraph ServiceSpace["Background Service Layer (User Mode or Privileged Daemon)"]
        SVC["coreflow-service (Network Guard / Process Attribution / Sidecar Host)"]
        DIV["coreflow-divert (utun / Wintun / TUN + smoltcp + System Proxy)"]
        ADAPT["coreflow-adapter (Config Compiler / Policy Guard / Probes / Telemetry)"]
        SVC --- DIV
        SVC --- ADAPT
    end

    IPC <==> SVC

    subgraph SidecarSpace["Isolated Child Process Group (Pipe EOF Sentinel)"]
        CORE["Data-Plane Sidecar Engine (Packet Forwarding / Tunneling / Rule Execution)"]
    end

    ADAPT -- "Compiled Config + Loopback Control API" --> CORE
    DIV -- "Dynamic 127.0.0.1 SOCKS5 Inbound Mapping" --> CORE
```

| Process Role | Privilege Level | Core Responsibilities | Lifecycle |
| :--- | :--- | :--- | :--- |
| **Desktop Client (`coreflow-gui`)** | Standard desktop user | Native GPU UI rendering, local profile/endpoint editing, tray control center, app discovery display, live telemetry charts, remote profile sync & WebDAV | Launched by user or login item; closing main window minimizes to menu bar / system tray |
| **Background Service (`coreflow-service`)** | Unprivileged user mode (default) or `root` / `LocalSystem` (TUN mode) | Manages sidecar child processes, creates/tears down virtual TUN adapters, maintains atomic DNS/proxy/route snapshots, attributes sockets to processes, serves authenticated IPC | Auto-spawned in user mode on demand, or registered as macOS `LaunchDaemon`, Windows SCM service, or Linux `systemd` unit |
| **Data-Plane Sidecar** | Inherits service confinement (isolated process group + config policy) | Executes transport encryption, multi-hop relay forwarding, DNS resolution, and compiled routing rules | Spawned on demand, hot-reloaded on policy changes, and deterministically terminated when the parent service exits |

### 2.2 Cargo Workspace Layering

| Crate | Responsibility | Key Outputs |
| :--- | :--- | :--- |
| **`coreflow-ir`** | Domain models, IPC contracts & encrypted storage | Unified IR entities, IPC request/response/event schemas, URI/YAML/INI parsers, gateway template generator, SQLite WAL engine, and `SecretVault` (AES-256-GCM + OS credential store) |
| **`coreflow-adapter`** | Multi-engine compilation, security policy & telemetry | `CoreCompiler` trait, pluggable sidecar compilers, `config_policy` confinement, dynamic loopback SOCKS5 inbound allocator, sidecar watchdog, concurrent TCP/HTTP probes, and unified telemetry client |
| **`coreflow-divert`** | Cross-platform traffic interception & system proxy | `TrafficInterceptor` trait, user-space TCP/IP stack (`smoltcp`), macOS dual-stack `utun` + Darwin PCB attribution + System Proxy, Windows Wintun + WinINet, Linux TUN + `/proc` + GNOME/KDE proxy |
| **`coreflow-service`** | Background daemon executable | Authenticated UDS / Named Pipe server, service registration helpers, Fail-Safe network snapshot & `--recover-network` CLI, sleep/network event monitors, sidecar SHA-256 verification, and JS sandbox runner |
| **`coreflow-gui`** | Native desktop workbench executable | Six `gpui-kit` workspaces, Tokio-to-GPUI throttled state bridge, system tray controller, Theme Hub, `.app` scanner, and override code editor |

---

## 3. Domain Model (Unified IR) & Storage Security

CoreFlow never directly mutates or persists raw engine-specific configuration files as its source of truth. All UI edits, profile imports, and routing rules operate on strongly-typed **Unified IR**, which is compiled into an isolated temporary runtime directory upon startup or reload.

### 3.1 Core Domain Entities

1. **Standalone Gateway Endpoint (`StandaloneNode`)**
   - **Metadata**: `id (UUIDv7)`, `name`, `group`, `server` (FQDN or IP), `port`, `tags`, `notes`, `created_at`, `updated_at`.
   - **Strongly-Typed Transport Configuration (`ProtocolConfig`)**: Models standard proxy and tunnel protocols (`SOCKS5`, `HTTP/HTTPS CONNECT`, `SSH`, `WireGuard`, `TLS Stream Tunnels`, and `QUIC/UDP Multiplexed Tunnels`) alongside transport framing (`TCP`, `WebSocket`, `gRPC`, `HTTP Upgrade`), congestion control, and dialer options (`smux`, `tfo`, `mtls`).
   - **Self-Hosted Peer Hints (`ServerReverseHints`, optional)**: Stores optional server-side parameters used solely for generating self-hosted gateway templates (e.g., server keypairs, TLS certificate paths, ACME domains, listen ports). **Compilers strictly ignore this field—it is never emitted into client configurations or exported share URIs.**
   - **Telemetry Cache**: Latest TCP handshake latency, end-to-end HTTP probe latency, and probe timestamp.

2. **Multi-Hop Relay Chain (`ProxyChain`)**
   - An ordered sequence of at least two standalone endpoints (`hops: Vec<NodeId>`, e.g., `Edge Bastion Gateway → Staging Intranet Gateway`).
   - **DAG Validation**: Enforces length ≥ 2, node existence, cycle/duplicate rejection, and adjacent-hop transport capability compatibility prior to persistence and compilation.

3. **Per-Application Split Rule (`AppRule`)**
   - **Matchers (`AppMatcher`)**:
     - `BundleId(String)`: Primary macOS identifier (e.g., `com.apple.Safari`, `dev.zed.Zed`), resilient across app updates and directory moves;
     - `ProcessName(String)`: Process executable name (e.g., `curl`, `git`, `node`) for CLI workflows;
     - `ExecutablePath(String)`: Exact path or prefix glob (e.g., `/opt/homebrew/bin/*`).
   - **Target (`OutboundTarget`)**: `DefaultOutbound` | `Node(NodeId)` | `Chain(ChainId)` | `Direct` | `Block`.
   - **Options**: `force_dns_hijack: bool` (prevents hardcoded DNS bypass for matched processes) and `include_child_processes: bool`.

4. **Global Runtime Configuration (`RuntimeConfig`)**
   - Active data-plane engine selection, default outbound target, interception mode (`UtunSplit` / `SystemProxy` / `WinDivert` [Wintun user-space split] / planned `NeAppProxy`), mixed local HTTP/SOCKS5 port (default `7897`), loopback control API port with ephemeral Bearer token, split DNS configuration (primary local/intranet direct DNS, upstream encrypted tunnel DNS, Fake-IP pool `198.18.0.0/15` with `.local` / `.lan` / OS service bypass filters), and private-LAN / intranet direct routing switches.

5. **Data-Plane Asset Manifest (`CoreBinary`)**
   - Tracks installed sidecar binaries (`kind`, `version`, `arch`, `binary_path`, `sha256`). Before spawning any sidecar, `coreflow-service` recomputes its SHA-256 digest and validates native executable headers (Mach-O / ELF / PE) and file ownership.

### 3.2 Storage Security & Redaction

1. **Embedded SQLite WAL**: Single-file SQLite database with `PRAGMA journal_mode = WAL;` and `PRAGMA foreign_keys = ON;`, managed via versioned schema migrations.
2. **Envelope Encryption (`SecretVault`)**:
   - **Data Layer**: Sensitive endpoint fields (passwords, tokens, private keys, override scripts) are encrypted per record with **AES-256-GCM**, unique 96-bit random nonces, and `id + schema_version` as Associated Authenticated Data (AAD) to prevent row-swapping or tampering.
   - **Master Key Layer (`MasterKeyProvider`)**: A single 256-bit Master Encryption Key (MEK) is stored in **macOS Keychain Services**, **Windows DPAPI (`CryptProtectData`)**, or **Linux Secret Service (`libsecret` / KWallet)**—avoiding repetitive keychain prompts during bulk profile imports.
   - **Portable Encrypted Backups (`.cfbak`)**: Derives an export key from a user passphrase via **Argon2id** to produce host-independent encrypted backup archives.
3. **End-to-End Privacy Redaction**:
   - One-click UI **Privacy Mode** masks server addresses and notes during screen sharing or troubleshooting.
   - The ring-buffer logger and diagnostic bundle exporter scrub gateway IPs, UUIDs, credentials, keys, and tokens into `[REDACTED_IP]` / `[REDACTED_SECRET]`.

---

## 4. Multi-Engine Compilation & Unified Telemetry

### 4.1 Static Capability Compatibility Matrix

When switching data-plane engines, saving endpoints, or building chains, `coreflow-adapter` runs static capability checks and emits graded diagnostics (`Error` blocking / `Warning` fallback):

| Capability Dimension | Universal Engine (Default) | Rule-Graph Engine | Stream-Oriented Engine |
| :--- | :--- | :--- | :--- |
| **Standard Proxies (SOCKS5 / HTTP / TLS)** | Full support | Full support | Full support |
| **WireGuard L3 Endpoints** | Full support | Full support | Full support |
| **QUIC / UDP Congestion-Controlled Tunnels** | Full support | Full support | Blocked with diagnostic prompt to switch engine |
| **Multi-Hop Chain Compilation** | Outbound `detour` chaining | `dialer-proxy` chaining | `proxySettings.tag` chaining |
| **Native Per-Process Routing** | Supported (`process_name` / `process_path`) | Supported (`PROCESS-NAME` / `PROCESS-PATH`) | Bridged via Dynamic Loopback Inbound Mapping (§4.2) |
| **Telemetry Interface** | Loopback REST / WebSocket | Loopback REST / WebSocket | Loopback gRPC `StatsService` + structured log stream |

### 4.2 Cross-Engine Dynamic Loopback Inbound Mapping

To guarantee consistent **per-application independent egress** across every interception mode and every sidecar engine (e.g., routing *App A* via *Gateway A*, *App B* via *Bastion → Staging Chain*, and all other apps directly over the physical NIC—even on engines without native process rules):

1. **Target Deduplication**: Extracts the unique set of active `OutboundTarget` entries referenced by enabled `AppRule` items.
2. **Ephemeral Loopback SOCKS5 Allocation**: Allocates a dedicated `127.0.0.1`-only SOCKS5 inbound per target with a per-session random authentication token.
3. **Deterministic Top-Priority Routing**: Injects exact-match rules (`inbound_tag == "cf-in-<hash>" -> outbound_tag`) at the top of the compiled routing table.
4. **Atomic Port Map Handoff**: Supplies `coreflow-divert` with a read-only `TargetPortMap` (`OutboundTarget -> (127.0.0.1:port, session_token)`), normalizing behavior across all sidecar backends.

### 4.3 Sidecar Containment, Orphan Prevention & Telemetry

1. **Orphan Process Prevention**:
   - **macOS**: Combines isolated process groups (`setpgid(0, 0)` + `killpg` escalation), async `Child::wait()` monitoring, an **anonymous pipe EOF sentinel** (terminating the child immediately if `coreflow-service` receives `SIGKILL`), and stale PID cleanup on startup.
   - **Windows**: Binds sidecars to a Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
   - **Linux**: Applies `prctl(PR_SET_PDEATHSIG, SIGKILL)` within a dedicated `systemd` unit lifecycle.
2. **Crash Self-Healing & Circuit Breaker**: Unexpected exits trigger exponential backoff restarts (`1s -> 3s -> 8s`). Three crashes within 60 seconds trip the circuit breaker, immediately executing a Fail-Safe host network rollback and pushing a high-priority redacted alert to the GUI.
3. **Normalized Telemetry Stream**: Abstracts engine-specific REST/WebSocket and gRPC stats into unified `TrafficTick` (1Hz), `ConnectionSnapshot` (2Hz incremental), and redacted `LogEntry` ring buffers (5,000 entries).

---

## 5. Dual-Mode Per-Application Traffic Routing Engine

### 5.1 Interception Modes Across Platforms

| Mode | macOS | Windows | Linux | Characteristics |
| :--- | :--- | :--- | :--- | :--- |
| **Mode A: Virtual Adapter Split Routing (Implemented)** | Dual-stack `utun` + Darwin socket PCB attribution + `IP_BOUND_IF` loop prevention | Wintun adapter + IP Helper process attribution | `/dev/net/tun` + `/proc` / netlink attribution | Captures all TCP/UDP traffic (including CLI tools and apps ignoring system proxy); supports allowlist ("selected apps only") and global split rules |
| **Mode B: Zero-TUN Per-App Transparent Proxy (Planned)** | `NETransparentProxyProvider` / `NEAppProxyProvider` System Extension | WFP callout driver | `nftables` + `cgroup v2` + TPROXY | Zero virtual NIC and zero route-table changes; requires platform driver/extension entitlements |
| **System Proxy Mode (Implemented, Unprivileged)** | `SystemConfiguration` HTTP/SOCKS5 proxy + bypass list | WinINet registry proxy | GNOME `gsettings` / KDE proxy | Runs without administrator privileges; covers browsers and standard GUI apps |

### 5.2 Mode A (`utun` / TUN Split Routing) Data Path

```mermaid
flowchart LR
    APP["Desktop & CLI Applications"] --> ROUTE["Route Table Capture (utun + Physical Bypass Routes)"]
    ROUTE --> UTUN["Virtual TUN Interface (IPv4 198.18.0.1/15 + IPv6 fc00::1/18)"]
    UTUN --> CHECK{"Engine Supports Native Process Rules?"}
    CHECK -- "Fast Path" --> NATIVE["Native PCB Process Matching & Rule Evaluation"]
    CHECK -- "Universal Path" --> SMOL["coreflow-divert (smoltcp Stack + Socket Attribution)"]
    SMOL --> MAP["TargetPortMap Lookup -> 127.0.0.1 Dedicated SOCKS5"]
    MAP --> CORE["Data-Plane Sidecar"]
    NATIVE --> OUT["Physical Interface Binding (IP_BOUND_IF) -> Upstream / Direct"]
    CORE --> OUT
```

1. **Physical Interface Loop Prevention**: Queries the active primary physical interface (e.g., `en0`) and binds upstream sockets via `IP_BOUND_IF` / `IPV6_BOUND_IF`, while maintaining explicit physical bypass routes for active gateway IPs, RFC1918/link-local LAN subnets, and multicast/mDNS traffic (preserving AirDrop, local printing, and LAN SSH).
2. **Process & macOS App Bundle Attribution**: Resolves `(src_ip:src_port, dst_ip:dst_port, proto)` via Darwin `sysctl` PCB tables + `proc_pidpath(pid)`, normalizing `*.app/Contents/...` executables to their `CFBundleIdentifier` with `(pid, start_time)` LRU caching.
3. **DNS Hijack & Leak Prevention**: Snapshots active network service DNS settings and routes port-53 queries to the in-tunnel DNS responder (`198.18.0.2`), restoring original DHCP or static DNS configurations atomically on stop or recovery.

### 5.3 Unified `TrafficInterceptor` Trait

```rust
#[async_trait]
pub trait TrafficInterceptor: Send + Sync {
    /// Reports backend capabilities (privilege requirements, per-BundleId/PID granularity, virtual NIC usage).
    fn capabilities(&self) -> InterceptorCapabilities;

    /// Starts interception with the compiled routing plan and loopback port map.
    async fn start(&self, plan: InterceptionPlan) -> Result<(), InterceptError>;

    /// Hot-reloads application rules and port mappings without dropping active flows.
    async fn reload_rules(&self, plan: InterceptionPlan) -> Result<(), InterceptError>;

    /// Stops interception and releases virtual interfaces and system proxy settings.
    async fn stop(&self) -> Result<(), InterceptError>;

    /// Reconciles physical interface bindings on Wi-Fi transitions or sleep/wake events.
    async fn on_network_change(&self, event: NetworkChangeEvent) -> Result<(), InterceptError>;
}
```

---

## 6. Local IPC Protocol & Security Boundaries

### 6.1 Transport & Framing

- **macOS / Linux**: Unix Domain Socket (`/var/run/coreflow/service.sock` in privileged mode or user runtime directory in unprivileged mode).
- **Windows**: Named Pipe `\\.\pipe\coreflow-service` protected by explicit SDDL ACLs granting access only to `SYSTEM`, `Administrators`, and the authorized installing user's SID.
- **Framing**: `[4-byte Big-Endian u32 Length][UTF-8 JSON Payload]` via `LengthDelimitedCodec`, capped at `4 KiB` pre-authentication and `32 MiB` post-authentication, multiplexing request/response pairs with server-push telemetry events.

### 6.2 Peer Authentication & Privilege Confinement

When `coreflow-service` runs with elevated privileges (`root` / `LocalSystem`), strict defenses prevent local privilege escalation:

1. **Kernel-Verified Peer Credentials**: Reads `LOCAL_PEERCRED` + `LOCAL_PEERTOKEN` on macOS, `SO_PEERCRED` on Linux, and pipe client SIDs on Windows.
2. **Code Signature & Identity Pinning**:
   - **macOS**: Evaluates `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` against the non-reusable audit token, requiring a valid signature with **Hardened Runtime** (blocking `DYLD_*` injection) plus a trusted Team ID + Bundle ID, a pinned CDHash in root-owned `authorized_clients.json`, or root-owned executable ancestry.
   - **Linux**: Requires a UID authorized via `pkexec`/`sudo` in `/etc/coreflow/authorized_clients.json` with verified `/proc/<pid>/exe` path/SHA-256.
   - **Windows**: Dual-verifies SDDL ACLs, token validation, and client/server session SIDs.
3. **Control-Plane Task Rejection (`HANDLED_BY_CLIENT`)**: Remote profile fetching, WebDAV synchronization, egress IP diagnostics, update checks, and arbitrary target probes are never executed by the privileged daemon.
4. **Configuration Policy Guard (`coreflow-adapter::config_policy`)**: Strips dangerous output/controller/debug directives, confines all writable paths strictly inside the managed sidecar working directory, validates readable asset paths, and blocks external process spawning.
5. **Unprivileged JS Override Sandbox**: JavaScript `main(config, profileName)` overrides never execute inside `root` / `SYSTEM`; they run in a stripped-environment `nobody` subprocess (macOS/Linux) or zero-permission runtime (Windows) with strict execution timeouts, and override programs are AEAD-sealed in `secret_kv`.

---

## 7. Native Desktop UI (GPUI / gpui-kit) & Workspaces

### 7.1 Asynchronous Tokio-to-GPUI State Bridge

```mermaid
flowchart LR
    SVC["coreflow-service (IPC)"] <--> TOKIO["Background Tokio Runtime (Reconnect / Throttling)"]
    TOKIO -- "Throttled Snapshots (flume)" --> BRIDGE["GPUI AsyncApp Bridge (Main Thread)"]
    BRIDGE -- "Atomic Slice Update + cx.notify()" --> STORE["AppStore (ProxyState / TrafficRing / ConnTable / LogRing)"]
    STORE --> VIEWS["gpui-kit Views (Selective Re-render)"]
    VIEWS -- "User Commands" --> TOKIO
```

- **Render Throttling**: 1Hz 60-point vector ring buffer for throughput charts; 2Hz virtualized list updates for thousands of active connections; 100ms batched log streaming (paused or throttled when hidden to keep idle background CPU usage `< 1%`).

### 7.2 Six Core Workspaces & System Tray

1. **Dashboard**: Master routing toggle, engine & mode quick-switchers, active topology preview, live up/down throughput chart, health self-check, and one-click network recovery.
2. **Endpoints & Profiles**: Grouped gateway management, privacy masking toggle, URI/YAML/WireGuard `.conf` import, concurrent TCP/HTTP health probes, structured/JS profile overrides, and self-hosted gateway template export.
3. **Multi-Hop Chains**: Visual DAG chain builder (`Entry Gateway → Target Gateway`), real-time cycle/capability validation, and end-to-end chain latency verification.
4. **Split Rules & On-Demand**: Native macOS `.app` picker (with icon & `BundleId`), process/path/domain rules, priority ordering, target binding (`Default` / `Endpoint` / `Chain` / `Direct` / `Block`), forced DNS hijack per app, and Wi-Fi SSID / network-environment On-Demand triggers.
5. **Monitor & Audit**: Dual-tab live connection inspector (with process attribution, matched rule, throughput, and per-flow close) and level-filtered redacted log viewer with diagnostic archive export.
6. **Settings**: Data-plane binary integrity verification, split DNS & Fake-IP bypass configuration, system service authorization, WebDAV & `.cfbak` encrypted backups, and **Theme Hub** (6 dual-mode themes + custom `.json` themes).

---

## 8. Endpoint URI Serialization & Self-Hosted Gateway Templates

- **Bidirectional Endpoint Parsers (`coreflow-ir::uri`)**: Parses and serializes standard proxy and tunnel formats (`socks5://`, `http://`, `ssh://`, `wireguard://` / standard `[Interface]`-`[Peer]` INI configs, and structured TLS/QUIC tunnel URIs) with strict input size bounds, URL-encoding normalization, and automatic stripping of `ServerReverseHints` private keys on export.
- **Self-Hosted Gateway Template Generator (`coreflow-ir::reverse`)**: For authorized self-hosted infrastructure (e.g., lab gateways or corporate bastion nodes), generates matching server-side configuration templates, `systemd` service units, Docker Compose manifests, and host firewall rules while masking private keys in the preview UI by default.

---

## 9. Fail-Safe Network Guard & Self-Healing

```mermaid
stateDiagram-v2
    [*] --> Clean: No stale snapshot on startup
    [*] --> Recovering: Stale snapshot detected (post-crash / power loss)
    Clean --> Snapshotted: Persist atomic network_snapshot.json (fsync + rename)
    Snapshotted --> Active: Virtual NIC, routes, DNS & proxy active
    Active --> Reconciling: Sleep/wake or primary NIC transition detected
    Reconciling --> Active: Physical interface binding & bypass routes refreshed
    Active --> Recovering: Normal stop, SIGTERM, or sidecar circuit breaker
    Reconciling --> Recovering: Repeated reconciliation failure
    Recovering --> Clean: Tear down TUN, restore routes/DNS/proxy & remove snapshot
```

1. **Atomic Pre-Flight Snapshot (`network_snapshot.json`)**: Written via `write tmp -> fsync -> atomic rename` before mutating any host network state, recording primary interface/gateway, per-service DNS servers (distinguishing DHCP vs. static), system proxy flags, and injected routes.
2. **Real-Time OS Event Reconciliation**: Monitors macOS `SCDynamicStore` (`IPv4` / `IPv6` / `DNS` state keys) and IOKit `IORegisterForSystemPower` (`WillSleep` / `HasPoweredOn`) to pause health checks during sleep and seamlessly rebind physical interfaces across network switches.
3. **Standalone CLI Emergency Recovery**: Running `sudo coreflow-service --recover-network` deterministically restores host DNS, routing tables, and system proxy settings directly from the snapshot even if the GUI is unavailable.

---

## 10. Workspace Layout, Crate Selection & Milestones

### 10.1 Cargo Workspace Structure

```text
CoreFlow/
├── Cargo.toml                         # Workspace manifest & pinned dependency versions
├── README.md                          # Default English documentation
├── README.zh-CN.md                    # Simplified Chinese documentation
├── docs/
│   ├── architecture.md                # System architecture (English)
│   └── architecture.zh-CN.md          # System architecture (Simplified Chinese)
├── crates/
│   ├── coreflow-ir/                   # Unified IR, URI/YAML parsers, gateway templates, SQLite + SecretVault
│   ├── coreflow-adapter/              # Pluggable compilers, config_policy, JS overrides, probes & telemetry
│   ├── coreflow-divert/               # TrafficInterceptor, smoltcp stack, macOS/Windows/Linux TUN & system proxy
│   ├── coreflow-service/              # Daemon host, peer-authenticated IPC, NetworkGuard & JS sandbox
│   └── coreflow-gui/                  # Native gpui-kit workbench, tray controller, Theme Hub & 6 workspaces
├── platforms/                         # macOS bundle/plist assets, Windows Inno Setup script, Linux systemd unit
└── xtask/                             # Cross-platform packaging & third-party license manifest generator
```

### 10.2 Key Rust Dependencies

| Domain | Crates | Rationale |
| :--- | :--- | :--- |
| **Native GPU UI** | `gpui-kit` + `tray-icon` | Hardware-accelerated native rendering without Electron or WebView |
| **Async & IPC** | `tokio` + `tokio-util` + `flume` | High-concurrency async I/O, length-delimited IPC framing, lock-free UI bridge |
| **Storage & Crypto** | `rusqlite` (bundled WAL) + `aes-gcm` + `argon2` + `x25519-dalek` + `zeroize` | Embedded ACID storage with envelope encryption, key derivation, and memory zeroization |
| **User-Space Networking** | `tun-rs` + `smoltcp` + `socket2` | Pure-Rust TCP/IP stream reassembly, cross-platform TUN management, and `IP_BOUND_IF` binding |
| **HTTP / WS / TLS** | `reqwest` (`rustls`) + `tokio-tungstenite` | Memory-safe TLS without OpenSSL build dependencies |

---

## 11. Implementation Status & Release Pipeline

| Capability | macOS | Windows | Linux |
| :--- | :--- | :--- | :--- |
| System Proxy Mode (Unprivileged) | Implemented | Implemented (WinINet) | Implemented (GNOME / KDE) |
| Virtual Adapter (TUN) Mode | Implemented (LaunchDaemon + `utun`) | Implemented (SCM Service + Wintun) | Implemented (`systemd` + `/dev/net/tun`) |
| One-Click Service Authorization | Implemented (`osascript`) | Implemented (UAC, per-user SID) | Implemented (`pkexec`, per-user UID) |
| Network Extension (Mode B) | Planned | — | — |
| HTTP Inspection | Metadata & `CONNECT` hostnames only (no TLS decryption, no Root CA) | Same | Same |
| Release Artifacts | Arch-specific `.dmg` (Hardened Runtime) | Portable `.zip` + Inno Setup `.exe` | `.tar.gz` + `.deb` |

- **CI & Release Gate**: `.github/workflows/ci.yml` enforces `cargo fmt --check`, `cargo xtask licenses --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and end-to-end test suites across macOS, Linux, and Windows before publishing tagged releases, with GitHub Actions pinned by commit SHA and read-only default permissions.
- **Toolchain**: Pinned to Rust `1.100.1` via `rust-toolchain.toml` (MSRV `1.92`).
- **Licensing**: CoreFlow is distributed under Apache-2.0 (`LICENSE`); unmodified third-party sidecar components and Wintun carry their respective upstream licenses in `THIRD_PARTY_NOTICES.md` and `licenses/`.
