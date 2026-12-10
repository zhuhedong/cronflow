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

## 快速开始

```bash
# 1. 运行全工作区编译与测试
cargo build --workspace
cargo test --workspace

# 2. 直接启动纯原生桌面客户端（未安装系统服务时将自动在后台拉起免 root 守护进程，系统代理即开即用；
#    如需 TUN 虚拟网卡全局分流，可在客户端内点击「一键授权启用 TUN 服务」弹窗完成安装）
cargo run -p coreflow-gui

# 3. 打包 CoreFlow.app 及 CoreFlow.dmg 安装镜像（自动内置可用代理内核）
cargo run -p xtask -- bundle-macos --release --dmg

# 4. 终端急救：任何异常情况下一键恢复宿主机 DNS、路由与系统代理
sudo ./target/release/coreflow-service --recover-network
```
