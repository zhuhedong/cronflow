<div align="center">
  <img src="platforms/macos/AppIcon.svg" width="96" height="96" alt="CoreFlow Logo" />
  <h1>CoreFlow</h1>
  <p><strong>Cross-Platform Native Network Routing, Policy Orchestration &amp; Traffic Diagnostics Workbench</strong></p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/Rust-1.92%2B-orange.svg" alt="Rust MSRV: 1.92+" />
    <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-informational.svg" alt="Platforms" />
  </p>
  <p>
    <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
  </p>
</div>

---

**CoreFlow** is a pure-native desktop network routing, split-tunneling orchestration, and real-time traffic diagnostics workbench built with **Rust** and **GPUI (`gpui-kit`)**.

Designed for **enterprise hybrid-work intranet connectivity, multi-environment R&D testing, local routing policy verification, and per-process network observability**, CoreFlow employs a strict three-tier privilege-separated architecture: an unprivileged GPU-accelerated desktop client, an on-demand privileged background service, and isolated external data-plane sidecar processes. It seamlessly unifies structured YAML/JSON routing topologies (nested policy groups, adaptive latency/load-balancing groups, and composite rule sets) with standalone gateway endpoints and multi-hop relay chains.

> [!IMPORTANT]
> **Compliance Notice**: CoreFlow is a general-purpose local network configuration, routing orchestration, and diagnostics framework. It **does not** bundle, provide, host, sell, or promote any remote servers, gateway endpoints, subscription feeds, or network access services. Please read the [Compliance & Legal Disclaimer](#compliance--legal-disclaimer) carefully before use.

For the complete system design, see [docs/architecture.md](docs/architecture.md) ([简体中文](docs/architecture.zh-CN.md)).

## Architecture & Workspace Crates

- **`crates/coreflow-ir`** — **Unified Intermediate Representation (Unified IR) & Secure Storage**: Strongly-typed domain models for standard proxy and tunnel endpoints (HTTP CONNECT, SOCKS5, SSH tunnels, WireGuard, and extensible TLS/QUIC transport layers) and multi-hop DAG relay chains; lossless parser for structured YAML/JSON routing topologies (nested policy groups, latency/load-balancing groups, remote rule providers, and boolean `AND` / `OR` / `NOT` composite traffic rules); built-in regex filtering, label normalization, and deduplication pipeline; SQLite WAL persistence with OS credential vault envelope encryption (macOS Keychain, Windows DPAPI, Linux Secret Service) and Argon2id-encrypted `.cfbak` archives.
- **`crates/coreflow-adapter`** — **Multi-Backend Configuration Compiler & Telemetry Aggregator**: Unified compilation pipeline and static capability compatibility matrix translating Unified IR into runtime configurations for isolated external data-plane sidecars; structured **YAML Deep Merge** (rule prepending/appending and policy placeholder mapping), **RFC 7396 JSON Merge Patch**, and a sandboxed **JavaScript `function main(config, profileName)` override engine**; resilient multi-source remote asset fetching, concurrent connectivity probes (TCP handshake / HTTP status checks), and unified real-time throughput telemetry.
- **`crates/coreflow-divert`** — **Cross-Platform Transparent Interception & System Proxy Backend**: Dual-stack macOS **IPv4 + IPv6 `utun` split routing** (`198.18.0.1/15` + `fc00::1/18` leak prevention) with Darwin `libproc` process attribution; Windows **Wintun virtual adapter + WinINet system proxy**; Linux **`/dev/net/tun` + `/proc` socket attribution + `gsettings` / KDE system proxy**.
- **`crates/coreflow-service`** — **Least-Privilege Background Daemon**: Supports zero-privilege user-mode auto-spawn from the GUI as well as one-click native authorization for system-service installation (macOS LaunchDaemon, Windows SCM, Linux systemd); millisecond-level macOS `SCDynamicStore` network transition handling, IOKit sleep/wake reconciliation, Fail-Safe atomic network snapshot recovery, and SHA-256 binary integrity verification for data-plane sidecars.
- **`crates/coreflow-gui`** — **Native GPU-Rendered Desktop Workbench (`gpui-kit`)**: Zero Electron or WebView overhead; features six core workspaces (Dashboard, Endpoints & Profiles, Multi-Hop Chains, Per-App & Domain Split Rules with On-Demand triggers, Live Connection & Audit Monitor, and Settings), a **Dynamic System Tray / Menu Bar Control Center** (live throughput readout and quick mode/policy switching), **Theme Hub** (6 curated dual-mode themes plus custom `.json` extensions), and a multi-line configuration override editor.
- **`xtask`** — **Cross-Platform Packaging & Compliance Tooling**: Generates third-party dependency license manifests and builds distributable bundles for macOS (`.app` / `.dmg`), Linux (`.tar.gz` / `.deb`), and Windows.

## Platform Support

| Capability | macOS | Windows | Linux |
| :--- | :--- | :--- | :--- |
| System Proxy Mode (Unprivileged) | Supported | Supported (WinINet) | Supported (GNOME / KDE) |
| Virtual Adapter (TUN) Mode | Supported (LaunchDaemon) | Supported (SCM Service + Wintun) | Supported (systemd + TUN) |
| Distribution Formats | Arch-specific `.dmg` | Portable `.zip` + Installer | `.tar.gz` + `.deb` |

*Note*: macOS Network Extension mode is planned and not yet active. The built-in HTTP inspection feature records only plaintext HTTP request metadata and HTTPS `CONNECT` target hostnames; it does **not** decrypt TLS payloads and neither requires nor installs a system root CA certificate.

## Security Model

- **Strict Client Identity Verification**: When running as a privileged system service (`root` / `LocalSystem`), the daemon accepts IPC connections exclusively from the client authorized at install time—verifying audit-token code signatures on macOS (Hardened Runtime + Team ID or pinned CDHash), authorized desktop UIDs on Linux, and named-pipe ACLs + user SIDs on Windows. If a binary update or local rebuild invalidates the signature, the GUI prompts for re-authorization and gracefully falls back to the unprivileged user-mode daemon.
- **Configuration Policy Confinement & Sandboxing**: Privileged configurations pass through `coreflow-adapter::config_policy`, confining all log, cache, and asset paths strictly within the managed working directory and blocking external command execution. JavaScript overrides execute inside an unprivileged sandbox (`nobody` subprocess on macOS/Linux or unprivileged runtime on Windows), never inside the `root` / `SYSTEM` process.
- **Control-Plane / Privileged-Plane Separation**: Remote profile synchronization, WebDAV backup sync, egress diagnostics, and update checks execute strictly inside the unprivileged desktop client process; the privileged daemon refuses external application-layer network tasks.

## Quick Start

```bash
# 1. Build and run workspace unit tests (toolchain pinned to 1.100.1 via rust-toolchain.toml, MSRV 1.92)
cargo build --workspace
cargo test --workspace

# Optional: Fetch external data-plane binaries and run end-to-end configuration contract tests
python3 scripts/ci/fetch_cores.py --os macos --arch arm64 --out cores
COREFLOW_TEST_CORES_DIR=$PWD/cores cargo test --workspace

# 2. Launch the native desktop workbench
#    Automatically spawns an unprivileged user-mode daemon when no system service is installed;
#    System Proxy mode works out of the box, and TUN mode can be authorized on demand from the UI.
cargo run -p coreflow-gui

# 3. Package platform distributions (bundles components in ./cores alongside third-party license notices)
cargo xtask bundle-macos --release --dmg --cores-dir ./cores
cargo xtask bundle-linux --release --cores-dir ./cores --deb     # Run on Linux
cargo xtask bundle-windows --release --cores-dir .\cores        # Run on Windows, then build installer via platforms/windows/coreflow.iss

# 4. Emergency CLI network recovery: atomically restore host DNS, routes, and system proxy settings
sudo ./target/release/coreflow-service --recover-network
```

## Development Conventions

- Before submitting changes, run `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`. After modifying `Cargo.lock`, run `cargo xtask licenses` to regenerate `licenses/RUST_DEPENDENCIES.md`.
- Continuous Integration (`.github/workflows/ci.yml`) gates tagged releases on green builds and test suites across macOS, Linux, and Windows. Update checks read the target repository from the compile-time `COREFLOW_RELEASE_REPO` variable.
- **License**: CoreFlow is licensed under the Apache License 2.0 (`LICENSE`). Separate third-party executables distributed in release packages remain under their respective upstream open-source licenses; see `THIRD_PARTY_NOTICES.md` and `licenses/`.

## Compliance & Legal Disclaimer

1. **Technical Neutrality & Software Scope**: CoreFlow is an open-source local network routing, multi-gateway orchestration, and traffic diagnostics tool. This repository provides client-side source code and local system integration only. It **does not** contain, provide, sell, recommend, or bundle any remote servers, gateway nodes, subscription feeds, or network access services of any kind.
2. **Permitted Lawful Use**: This software is intended strictly for legitimate and authorized use cases, including enterprise intranet access, hybrid-work gateway routing, multi-environment software development and testing, network protocol research, local traffic auditing, and academic education.
3. **Regulatory Compliance (Including Mainland China)**: Users are solely responsible for complying with all applicable laws and regulations in their local jurisdiction. Users located within the territory of the People's Republic of China (excluding Hong Kong, Macao, and Taiwan) must strictly abide by the *Cybersecurity Law of the PRC*, the *Data Security Law of the PRC*, the *Personal Information Protection Law of the PRC*, and the *Interim Provisions on the Administration of International Networking of Computer Information Networks*, and **are strictly prohibited from using this software to establish or lease unauthorized channels for international networking or to engage in any activity that endangers national security, public interest, or the lawful rights of others**.
4. **Limitation of Liability**: This software is provided "AS IS", without warranty of any kind, express or implied. The authors, maintainers, and contributors assume no liability for any direct or indirect legal consequences, damages, or losses arising from improper configuration, regulatory violation, or unlawful use of this software by any individual or organization. By downloading, compiling, installing, distributing, or using this software, you acknowledge that you have read, understood, and agreed to abide by this disclaimer in full.
