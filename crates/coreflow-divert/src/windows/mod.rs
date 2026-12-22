//! Windows platform traffic interception backends:
//! - `WinTunSplitBackend` (Plan A: Wintun async virtual NIC + dual-stack `netsh` split routes + `smoltcp` + PID lookup)
//! - `WinSystemProxyBackend` (Lightweight zero-driver WinINet / `HKCU` + `HKU\<SID>` registry proxy)
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "windows")]
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use coreflow_ir::{EngineMode, RunningProcessInfo};
use parking_lot::{Mutex, RwLock};
use tokio::sync::Mutex as AsyncMutex;
#[cfg(target_os = "windows")]
use tokio::sync::mpsc;

use crate::macos::resolve_host_ips;
#[cfg(target_os = "windows")]
use crate::macos::resolve_host_ips_batch;
use crate::stack::{DivertTelemetry, NetstackControl, is_routable_public_vps_ip};
#[cfg(target_os = "windows")]
use crate::stack::{NetstackConfig, ParentResolverFn, ProcessResolverFn, SmoltcpNetstack};
use crate::traits::InstalledRoute;
use crate::{
    DivertError, InterceptionPlan, InterceptorCapabilities, NetworkChangeEvent, ProcessFlowRouter,
    Result, TrafficInterceptor,
};

pub mod win_net;
pub use win_net::{
    detect_windows_primary_ipv6_gateway, detect_windows_primary_ipv6_gateway_for_interface,
    detect_windows_primary_route, notify_wininet_proxy_changed,
};

#[cfg(target_os = "windows")]
fn hidden_win_command(program: &str) -> Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// Resolves an explicit, trusted absolute path to `wintun.dll` so `tun-rs` never depends on the
/// Windows service working directory (`C:\Windows\System32`) or DLL search-order hijacking.
#[cfg(target_os = "windows")]
fn resolve_windows_wintun_dll() -> Option<String> {
    use std::path::PathBuf;

    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("wintun.dll"));
        candidates.push(dir.join("cores").join("wintun.dll"));
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        candidates.push(PathBuf::from(pf).join("CoreFlow").join("wintun.dll"));
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        candidates.push(
            PathBuf::from(pd)
                .join("CoreFlow")
                .join("cores")
                .join("wintun.dll"),
        );
    }
    for cand in candidates {
        if cand.is_file() {
            return Some(coreflow_ir::strip_windows_verbatim_prefix_str(
                &cand.to_string_lossy(),
            ));
        }
    }
    None
}

/// Backwards-compatible alias kept for cross-crate imports.
pub type WinDivertPlaceholderBackend = WinTunSplitBackend;

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub struct WinTunSplitBackend {
    lifecycle_lock: AsyncMutex<()>,
    router: Arc<ProcessFlowRouter>,
    telemetry: Arc<DivertTelemetry>,
    active_tun: Mutex<Option<String>>,
    shared_outbound_iface: Arc<RwLock<Option<String>>>,
    shared_dns_hijack_addr: Arc<RwLock<Option<SocketAddr>>>,
    bypass_pids: Arc<RwLock<HashSet<u32>>>,
    primary_gateway: Mutex<Option<String>>,
    primary_gateway_v6: Mutex<Option<String>>,
    vps_targets: Mutex<Vec<String>>,
    installed_routes: Arc<Mutex<Vec<InstalledRoute>>>,
    netstack_control: Mutex<Option<NetstackControl>>,
    installed_cmds: Mutex<Vec<Vec<String>>>,
    worker_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Default for WinTunSplitBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl WinTunSplitBackend {
    pub fn new() -> Self {
        let mut initial_bypass = HashSet::new();
        initial_bypass.insert(std::process::id());
        Self {
            lifecycle_lock: AsyncMutex::new(()),
            router: Arc::new(ProcessFlowRouter::new()),
            telemetry: DivertTelemetry::new(),
            active_tun: Mutex::new(None),
            shared_outbound_iface: Arc::new(RwLock::new(None)),
            shared_dns_hijack_addr: Arc::new(RwLock::new(None)),
            bypass_pids: Arc::new(RwLock::new(initial_bypass)),
            primary_gateway: Mutex::new(None),
            primary_gateway_v6: Mutex::new(None),
            vps_targets: Mutex::new(Vec::new()),
            installed_routes: Arc::new(Mutex::new(Vec::new())),
            netstack_control: Mutex::new(None),
            installed_cmds: Mutex::new(Vec::new()),
            worker_tasks: Mutex::new(Vec::new()),
        }
    }

    pub fn telemetry(&self) -> Arc<DivertTelemetry> {
        Arc::clone(&self.telemetry)
    }

    pub fn netstack_control(&self) -> Option<NetstackControl> {
        self.netstack_control.lock().clone()
    }

    pub fn set_bypass_pids(&self, extra_pids: &[u32]) {
        let mut set = self.bypass_pids.write();
        set.clear();
        set.insert(std::process::id());
        for &pid in extra_pids {
            if pid > 0 {
                set.insert(pid);
            }
        }
    }

    /// Generates paired `(add_args, delete_args)` `netsh` commands for dual-stack Wintun routing.
    /// Rejects non-routable bogon / loopback / RFC1918 / Fake-IP (`198.18.0.0/15`, `fc00::/7`) VPS targets.
    pub fn build_windows_route_commands(
        tun_name: &str,
        plan: &InterceptionPlan,
    ) -> Vec<(Vec<String>, Vec<String>)> {
        let mut v4_set = HashSet::new();
        let mut v6_set = HashSet::new();
        let mut v4s = Vec::new();
        let mut v6s = Vec::new();
        for host in &plan.vps_server_ips {
            let (r4, r6) = resolve_host_ips(host);
            for ip in r4 {
                if is_routable_public_vps_ip(IpAddr::V4(ip)) && v4_set.insert(ip) {
                    v4s.push(ip);
                }
            }
            for ip in r6 {
                if is_routable_public_vps_ip(IpAddr::V6(ip)) && v6_set.insert(ip) {
                    v6s.push(ip);
                }
            }
        }
        Self::build_windows_route_commands_with_resolved_dual(tun_name, plan, &v4s, &v6s)
    }

    pub fn build_windows_route_commands_with_resolved(
        tun_name: &str,
        plan: &InterceptionPlan,
        resolved_v4s: &[Ipv4Addr],
    ) -> Vec<(Vec<String>, Vec<String>)> {
        Self::build_windows_route_commands_with_resolved_dual(tun_name, plan, resolved_v4s, &[])
    }

    pub fn build_windows_route_commands_with_resolved_dual(
        tun_name: &str,
        plan: &InterceptionPlan,
        resolved_v4s: &[Ipv4Addr],
        resolved_v6s: &[Ipv6Addr],
    ) -> Vec<(Vec<String>, Vec<String>)> {
        let mut pairs = Vec::new();
        let gw6 = plan
            .primary_gateway_v6
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if let Some(iface) = plan
            .primary_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(gw) = plan
                .primary_gateway
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                // 1. Direct `/32` bypass routes for public IPv4 VPS endpoints
                for &v4 in resolved_v4s {
                    if !is_routable_public_vps_ip(IpAddr::V4(v4)) {
                        continue;
                    }
                    let prefix = format!("{v4}/32");
                    pairs.push((
                        vec![
                            "interface".into(),
                            "ipv4".into(),
                            "add".into(),
                            "route".into(),
                            prefix.clone(),
                            iface.to_string(),
                            gw.to_string(),
                            "metric=1".into(),
                        ],
                        vec![
                            "interface".into(),
                            "ipv4".into(),
                            "delete".into(),
                            "route".into(),
                            prefix,
                            iface.to_string(),
                        ],
                    ));
                }

                // 2. RFC1918 private intranet bypass routes so `0.0.0.0/1` + `128.0.0.0/1` do not swallow LAN subnets
                for lan_cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
                    pairs.push((
                        vec![
                            "interface".into(),
                            "ipv4".into(),
                            "add".into(),
                            "route".into(),
                            lan_cidr.into(),
                            iface.to_string(),
                            gw.to_string(),
                            "metric=1".into(),
                        ],
                        vec![
                            "interface".into(),
                            "ipv4".into(),
                            "delete".into(),
                            "route".into(),
                            lan_cidr.into(),
                            iface.to_string(),
                        ],
                    ));
                }
            }

            // 3. Link-local IPv4 & IPv6 bypass routes on physical NIC
            pairs.push((
                vec![
                    "interface".into(),
                    "ipv4".into(),
                    "add".into(),
                    "route".into(),
                    "169.254.0.0/16".into(),
                    iface.to_string(),
                    "metric=1".into(),
                ],
                vec![
                    "interface".into(),
                    "ipv4".into(),
                    "delete".into(),
                    "route".into(),
                    "169.254.0.0/16".into(),
                    iface.to_string(),
                ],
            ));
            pairs.push((
                vec![
                    "interface".into(),
                    "ipv6".into(),
                    "add".into(),
                    "route".into(),
                    "fe80::/10".into(),
                    iface.to_string(),
                    "metric=1".into(),
                ],
                vec![
                    "interface".into(),
                    "ipv6".into(),
                    "delete".into(),
                    "route".into(),
                    "fe80::/10".into(),
                    iface.to_string(),
                ],
            ));

            // 4. Direct `/128` bypass routes for public IPv6 VPS endpoints via physical IPv6 gateway
            if let Some(ref g6) = gw6 {
                for &v6 in resolved_v6s {
                    if !is_routable_public_vps_ip(IpAddr::V6(v6)) {
                        continue;
                    }
                    let prefix6 = format!("{v6}/128");
                    pairs.push((
                        vec![
                            "interface".into(),
                            "ipv6".into(),
                            "add".into(),
                            "route".into(),
                            prefix6.clone(),
                            iface.to_string(),
                            g6.clone(),
                            "metric=1".into(),
                        ],
                        vec![
                            "interface".into(),
                            "ipv6".into(),
                            "delete".into(),
                            "route".into(),
                            prefix6,
                            iface.to_string(),
                        ],
                    ));
                }
            }
        }

        // 5. Split default routes (`0.0.0.0/1`, `128.0.0.0/1` for IPv4; `::/1`, `8000::/1` for IPv6
        // ONLY when `gw6.is_some()` so IPv4-only hosts never blackhole IPv6 into Wintun)
        for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
            pairs.push((
                vec![
                    "interface".into(),
                    "ipv4".into(),
                    "add".into(),
                    "route".into(),
                    cidr.into(),
                    tun_name.into(),
                    "198.18.0.1".into(),
                    "metric=2".into(),
                ],
                vec![
                    "interface".into(),
                    "ipv4".into(),
                    "delete".into(),
                    "route".into(),
                    cidr.into(),
                    tun_name.into(),
                ],
            ));
        }

        if gw6.is_some() {
            for cidr6 in ["::/1", "8000::/1"] {
                pairs.push((
                    vec![
                        "interface".into(),
                        "ipv6".into(),
                        "add".into(),
                        "route".into(),
                        cidr6.into(),
                        tun_name.into(),
                        "fc00::1".into(),
                        "metric=2".into(),
                    ],
                    vec![
                        "interface".into(),
                        "ipv6".into(),
                        "delete".into(),
                        "route".into(),
                        cidr6.into(),
                        tun_name.into(),
                    ],
                ));
            }
        }

        pairs
    }
}

#[async_trait]
impl TrafficInterceptor for WinTunSplitBackend {
    fn capabilities(&self) -> InterceptorCapabilities {
        InterceptorCapabilities {
            mode: EngineMode::WinDivert,
            requires_root: true,
            supports_bundle_id: false,
            supports_process_matching: true,
            creates_virtual_nic: true,
            description: coreflow_ir::i18n::tr(
                "Windows Wintun 双栈虚拟网卡 + smoltcp 进程级分流引擎",
                "Windows Wintun dual-stack interface + smoltcp per-process split engine",
            )
            .to_string(),
        }
    }

    async fn start(&self, plan: InterceptionPlan) -> Result<()> {
        #[cfg(not(target_os = "windows"))]
        {
            let _ = plan;
            return Err(DivertError::Unavailable(
                coreflow_ir::i18n::tr("Windows Wintun 拦截后端仅在 Windows 系统运行，当前平台请使用对应原生模式", "The Windows Wintun backend only runs on Windows; use this platform's native mode")
                    .to_string(),
            ));
        }

        #[cfg(target_os = "windows")]
        {
            let _lifecycle = self.lifecycle_lock.lock().await;
            let primary_iface = plan
                .primary_interface
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .ok_or_else(|| {
                    DivertError::NetworkConfig(
                        coreflow_ir::i18n::tr("无法识别活动物理网卡 (primary_interface)，拒绝启动 Windows Wintun 分流以防止代理回环死锁", "Cannot identify the active physical interface (primary_interface); refusing to start Wintun to avoid a proxy routing loop")
                            .to_string(),
                    )
                })?;

            self.stop_locked().await?;
            self.router.update_plan(&plan);
            self.set_bypass_pids(&plan.bypass_pids);

            let effective_gw6 = plan
                .primary_gateway_v6
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    detect_windows_primary_ipv6_gateway_for_interface(Some(&primary_iface))
                });

            *self.shared_outbound_iface.write() = Some(primary_iface.clone());
            *self.primary_gateway.lock() = plan.primary_gateway.clone();
            *self.primary_gateway_v6.lock() = effective_gw6.clone();
            *self.vps_targets.lock() = plan.vps_server_ips.clone();

            let (raw_v4, raw_v6) = resolve_host_ips_batch(&plan.vps_server_ips).await;
            let resolved_v4: Vec<Ipv4Addr> = raw_v4
                .into_iter()
                .filter(|&ip| is_routable_public_vps_ip(IpAddr::V4(ip)))
                .collect();
            let resolved_v6: Vec<Ipv6Addr> = raw_v6
                .into_iter()
                .filter(|&ip| is_routable_public_vps_ip(IpAddr::V6(ip)))
                .collect();

            let (primary_v4, primary_v6) = if plan.primary_vps_ips.is_empty() {
                (HashSet::new(), HashSet::new())
            } else {
                let (pv4, pv6) = resolve_host_ips_batch(&plan.primary_vps_ips).await;
                (
                    pv4.into_iter().collect::<HashSet<_>>(),
                    pv6.into_iter().collect::<HashSet<_>>(),
                )
            };

            let wintun_dll_path = resolve_windows_wintun_dll();
            let dev = Arc::new(
                tun_rs::DeviceBuilder::new()
                    .name("CoreFlowTun")
                    .ipv4(Ipv4Addr::new(198, 18, 0, 1), 15, None)
                    .ipv6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1), 18)
                    .mtu(1500)
                    .with(|opt| {
                        if let Some(dll) = &wintun_dll_path {
                            opt.wintun_file(dll.clone());
                        }
                    })
                    .build_async()
                    .map_err(|e| {
                        DivertError::NetworkConfig(coreflow_ir::trf!(
                            "创建 Windows Wintun 虚拟网卡失败（请确认以管理员运行且包含 wintun.dll）: {e}",
"Failed to create the Wintun interface (run as administrator and make sure wintun.dll is present): {e}"
                        ))
                    })?,
            );

            let tun_name = dev.name().unwrap_or_else(|_| "CoreFlowTun".to_string());
            let mut effective_plan = plan.clone();
            effective_plan.primary_interface = Some(primary_iface.clone());
            effective_plan.primary_gateway_v6 = effective_gw6.clone();

            let cmds = Self::build_windows_route_commands_with_resolved_dual(
                &tun_name,
                &effective_plan,
                &resolved_v4,
                &resolved_v6,
            );

            let mut fatal_prefixes: HashSet<String> = primary_v4
                .iter()
                .map(|ip| format!("{ip}/32"))
                .chain(["0.0.0.0/1", "128.0.0.0/1"].map(str::to_string))
                .collect();
            if effective_gw6.is_some() {
                fatal_prefixes.extend(primary_v6.iter().map(|ip| format!("{ip}/128")));
                fatal_prefixes.extend(["::/1", "8000::/1"].map(str::to_string));
            }

            let gw4_snapshot = effective_plan.primary_gateway.clone();
            let gw6_snapshot = effective_gw6.clone();
            let tun_for_routes = tun_name.clone();
            let iface_for_routes = primary_iface.clone();

            let route_res = tokio::task::spawn_blocking(
                move || -> Result<(Vec<Vec<String>>, Vec<InstalledRoute>)> {
                    let mut teardowns: Vec<Vec<String>> = Vec::new();
                    let mut installed: Vec<InstalledRoute> = Vec::new();
                    for (add_args, del_args) in cmds {
                        let cidr = add_args.get(4).cloned().unwrap_or_default();
                        let is_v6 = add_args.get(1).is_some_and(|s| s == "ipv6");
                        let via_tun = add_args.get(5).is_some_and(|s| s == &tun_for_routes);
                        let ok = hidden_win_command("netsh")
                            .args(&add_args)
                            .status()
                            .map(|s| s.success())
                            .unwrap_or(false);
                        if ok {
                            installed.push(InstalledRoute {
                                dest_cidr: cidr,
                                is_ipv6: is_v6,
                                via_interface: Some(if via_tun {
                                    tun_for_routes.clone()
                                } else {
                                    iface_for_routes.clone()
                                }),
                                via_gateway: if via_tun {
                                    None
                                } else if is_v6 {
                                    gw6_snapshot.clone()
                                } else {
                                    gw4_snapshot.clone()
                                },
                            });
                            teardowns.push(del_args);
                        } else if fatal_prefixes.contains(&cidr) {
                            for prev_del in teardowns.into_iter().rev() {
                                let _ = hidden_win_command("netsh").args(&prev_del).status();
                            }
                            return Err(DivertError::NetworkConfig(coreflow_ir::trf!(
                                "安装关键 Windows Wintun 分流路由 `{cidr}` 失败，已回滚路由表",
"Failed to install critical Wintun route `{cidr}`; the routing table was rolled back"
                            )));
                        }
                    }
                    Ok((teardowns, installed))
                },
            )
            .await
            .map_err(|e| DivertError::NetworkConfig(coreflow_ir::trf!("Windows 路由安装任务异常: {e}",
"The Windows route installation task failed: {e}")))??;

            *self.installed_cmds.lock() = route_res.0;
            *self.installed_routes.lock() = route_res.1;
            *self.active_tun.lock() = Some(tun_name);

            let dns_hijack_addr: Option<SocketAddr> = plan.dns_hijack_addr.parse().ok();
            *self.shared_dns_hijack_addr.write() = dns_hijack_addr;
            let netstack = SmoltcpNetstack::new(
                NetstackConfig {
                    mtu: 1500,
                    outbound_interface: Some(primary_iface),
                    shared_outbound_interface: Some(Arc::clone(&self.shared_outbound_iface)),
                    dns_hijack_addr,
                    shared_dns_hijack_addr: Some(Arc::clone(&self.shared_dns_hijack_addr)),
                    bypass_pids: Some(Arc::clone(&self.bypass_pids)),
                    parent_resolver: Some(
                        Arc::new(win_net::lookup_windows_parent_process) as ParentResolverFn
                    ),
                },
                Arc::clone(&self.router),
                Arc::new(lookup_windows_process_by_port) as ProcessResolverFn,
                Arc::clone(&self.telemetry),
            );
            *self.netstack_control.lock() = Some(netstack.control());

            let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(4096);
            let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(4096);

            let stack_task = tokio::spawn(async move {
                netstack.run_loop(inbound_rx, outbound_tx).await;
            });
            let dev_rx = Arc::clone(&dev);
            let rx_task = tokio::spawn(async move {
                let mut rx_buf = vec![0u8; 65535];
                loop {
                    match dev_rx.recv(&mut rx_buf).await {
                        Ok(n) if n > 0 => {
                            if inbound_tx.send(rx_buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
            });
            let dev_tx = Arc::clone(&dev);
            let tx_task = tokio::spawn(async move {
                while let Some(pkt) = outbound_rx.recv().await {
                    let _ = dev_tx.send(&pkt).await;
                }
            });

            *self.worker_tasks.lock() = vec![rx_task, tx_task, stack_task];
            Ok(())
        }
    }

    async fn reload_rules(&self, plan: InterceptionPlan) -> Result<()> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let mut routes_dirty = false;
        if let Some(iface) = plan
            .primary_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let mut cur_if = self.shared_outbound_iface.write();
            if cur_if.as_deref() != Some(iface) {
                *cur_if = Some(iface.to_string());
                routes_dirty = true;
            }
        }
        if let Some(ref gw) = plan.primary_gateway {
            let mut cur_gw = self.primary_gateway.lock();
            if cur_gw.as_ref() != Some(gw) {
                *cur_gw = Some(gw.clone());
                routes_dirty = true;
            }
        }
        if let Some(ref gw6) = plan.primary_gateway_v6 {
            let mut cur_gw6 = self.primary_gateway_v6.lock();
            if cur_gw6.as_ref() != Some(gw6) {
                *cur_gw6 = Some(gw6.clone());
                routes_dirty = true;
            }
        }
        *self.shared_dns_hijack_addr.write() = plan.dns_hijack_addr.parse().ok();
        self.set_bypass_pids(&plan.bypass_pids);
        {
            let mut vps = self.vps_targets.lock();
            if *vps != plan.vps_server_ips {
                *vps = plan.vps_server_ips.clone();
                routes_dirty = true;
            }
        }
        self.router.update_plan(&plan);
        if let Some(ctrl) = self.netstack_control() {
            ctrl.notify_reload().await;
        }

        #[cfg(target_os = "windows")]
        {
            let active_tun = self.active_tun.lock().clone();
            if let Some(tun_name) = active_tun
                && routes_dirty
            {
                self.reapply_windows_routes_locked(&tun_name).await;
            }
        }
        #[cfg(not(target_os = "windows"))]
        let _ = routes_dirty;

        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_locked().await
    }

    async fn on_network_change(&self, event: NetworkChangeEvent) -> Result<()> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let (detected_if, detected_gw) = detect_windows_primary_route();
        let next_if = event
            .new_interface
            .filter(|s| {
                !s.trim().is_empty() && !win_net::is_virtual_tun_alias(s, Ipv4Addr::UNSPECIFIED)
            })
            .or(detected_if);
        let next_gw = event
            .new_gateway
            .filter(|s| !s.trim().is_empty())
            .or(detected_gw);
        let next_gw6 = detect_windows_primary_ipv6_gateway_for_interface(next_if.as_deref());

        if let Some(ref iface) = next_if {
            *self.shared_outbound_iface.write() = Some(iface.clone());
        }
        if next_gw.is_some() {
            *self.primary_gateway.lock() = next_gw;
        }
        *self.primary_gateway_v6.lock() = next_gw6;

        #[cfg(target_os = "windows")]
        {
            let active_tun = self.active_tun.lock().clone();
            if let Some(tun_name) = active_tun {
                self.reapply_windows_routes_locked(&tun_name).await;
            }
        }

        Ok(())
    }

    async fn close_connection(&self, conn_id: &str) -> bool {
        let ctrl = self.netstack_control.lock().clone();
        if let Some(ctrl) = ctrl {
            ctrl.close_connection(conn_id).await
        } else {
            false
        }
    }

    async fn close_all_connections(&self) -> usize {
        let ctrl = self.netstack_control.lock().clone();
        if let Some(ctrl) = ctrl {
            ctrl.close_all_connections().await
        } else {
            0
        }
    }

    fn installed_routes_snapshot(&self) -> Vec<InstalledRoute> {
        self.installed_routes.lock().clone()
    }

    fn update_bypass_pids(&self, bypass_pids: &[u32]) {
        self.set_bypass_pids(bypass_pids);
    }
}

impl WinTunSplitBackend {
    async fn stop_locked(&self) -> Result<()> {
        *self.netstack_control.lock() = None;
        let tasks = std::mem::take(&mut *self.worker_tasks.lock());
        for h in tasks {
            h.abort();
            let _ = h.await;
        }
        let teardowns = std::mem::take(&mut *self.installed_cmds.lock());
        self.installed_routes.lock().clear();
        #[cfg(target_os = "windows")]
        let _ = tokio::task::spawn_blocking(move || {
            for del_args in teardowns.into_iter().rev() {
                let _ = hidden_win_command("netsh").args(&del_args).status();
            }
        })
        .await;
        #[cfg(not(target_os = "windows"))]
        let _ = teardowns;

        self.telemetry.clear();
        *self.active_tun.lock() = None;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    async fn reapply_windows_routes_locked(&self, tun_name: &str) {
        let Some(iface) = self.shared_outbound_iface.read().clone() else {
            return;
        };
        let gw4 = self.primary_gateway.lock().clone();
        let gw6 = self.primary_gateway_v6.lock().clone();
        let vps_targets = self.vps_targets.lock().clone();

        let (raw_v4, raw_v6) = resolve_host_ips_batch(&vps_targets).await;
        let resolved_v4: Vec<Ipv4Addr> = raw_v4
            .into_iter()
            .filter(|&ip| is_routable_public_vps_ip(IpAddr::V4(ip)))
            .collect();
        let resolved_v6: Vec<Ipv6Addr> = raw_v6
            .into_iter()
            .filter(|&ip| is_routable_public_vps_ip(IpAddr::V6(ip)))
            .collect();

        let synthetic_plan = InterceptionPlan {
            primary_interface: Some(iface.clone()),
            primary_gateway: gw4.clone(),
            primary_gateway_v6: gw6.clone(),
            vps_server_ips: vps_targets,
            ..Default::default()
        };
        let cmds = Self::build_windows_route_commands_with_resolved_dual(
            tun_name,
            &synthetic_plan,
            &resolved_v4,
            &resolved_v6,
        );
        let prev_teardowns = std::mem::take(&mut *self.installed_cmds.lock());
        let tun_owned = tun_name.to_string();

        if let Ok((new_teardowns, new_installed)) = tokio::task::spawn_blocking(move || {
            for del_args in prev_teardowns.into_iter().rev() {
                if del_args.get(5).is_some_and(|s| s == &tun_owned)
                    && (gw6.is_some() || del_args.get(1).is_none_or(|f| f != "ipv6"))
                {
                    continue;
                }
                let _ = hidden_win_command("netsh").args(&del_args).status();
            }
            let mut teardowns = Vec::new();
            let mut installed = Vec::new();
            for (add_args, del_args) in cmds {
                let cidr = add_args.get(4).cloned().unwrap_or_default();
                let is_v6 = add_args.get(1).is_some_and(|s| s == "ipv6");
                let via_tun = add_args.get(5).is_some_and(|s| s == &tun_owned);
                let ok = if via_tun {
                    // Wintun `0.0.0.0/1` / `::/1` routes were kept intact above
                    true
                } else {
                    hidden_win_command("netsh")
                        .args(&add_args)
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false)
                };
                if ok {
                    installed.push(InstalledRoute {
                        dest_cidr: cidr,
                        is_ipv6: is_v6,
                        via_interface: Some(if via_tun {
                            tun_owned.clone()
                        } else {
                            iface.clone()
                        }),
                        via_gateway: if via_tun {
                            None
                        } else if is_v6 {
                            gw6.clone()
                        } else {
                            gw4.clone()
                        },
                    });
                    teardowns.push(del_args);
                }
            }
            (teardowns, installed)
        })
        .await
        {
            *self.installed_cmds.lock() = new_teardowns;
            *self.installed_routes.lock() = new_installed;
        }
    }
}

type AppliedWinProxyState = (u16, Vec<String>, Vec<String>);

/// Windows WinINet Registry System Proxy controller (`HKCU` + `HKU\<InteractiveSID>` when running as `LocalSystem`).
pub struct WinSystemProxyBackend {
    applied: Mutex<Option<AppliedWinProxyState>>,
}

impl Default for WinSystemProxyBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl WinSystemProxyBackend {
    pub fn new() -> Self {
        Self {
            applied: Mutex::new(None),
        }
    }

    pub fn build_enable_reg_commands(port: u16, bypass: &[String]) -> Vec<Vec<String>> {
        Self::build_enable_reg_commands_for_root("HKCU", port, bypass)
    }

    pub fn build_enable_reg_commands_for_root(
        hive_root: &str,
        port: u16,
        bypass: &[String],
    ) -> Vec<Vec<String>> {
        let key =
            format!(r"{hive_root}\Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let server = format!("127.0.0.1:{port}");
        let mut clean_items: Vec<String> = Vec::new();
        for raw in bypass {
            for part in raw.split(';') {
                let trimmed = part.trim();
                if trimmed.is_empty()
                    || trimmed
                        .chars()
                        .any(|c| c.is_control() || matches!(c, '"' | '\'' | '\n' | '\r'))
                {
                    continue;
                }
                if !clean_items.iter().any(|e| e.eq_ignore_ascii_case(trimmed)) {
                    clean_items.push(trimmed.to_string());
                }
            }
        }
        if !clean_items
            .iter()
            .any(|e| e.eq_ignore_ascii_case("<local>"))
        {
            clean_items.push("<local>".to_string());
        }
        let override_list = clean_items.join(";");

        vec![
            vec![
                "add".into(),
                key.clone(),
                "/v".into(),
                "ProxyEnable".into(),
                "/t".into(),
                "REG_DWORD".into(),
                "/d".into(),
                "1".into(),
                "/f".into(),
            ],
            vec![
                "add".into(),
                key.clone(),
                "/v".into(),
                "ProxyServer".into(),
                "/t".into(),
                "REG_SZ".into(),
                "/d".into(),
                server,
                "/f".into(),
            ],
            vec![
                "add".into(),
                key,
                "/v".into(),
                "ProxyOverride".into(),
                "/t".into(),
                "REG_SZ".into(),
                "/d".into(),
                override_list,
                "/f".into(),
            ],
        ]
    }

    pub fn build_disable_reg_command() -> Vec<String> {
        Self::build_disable_reg_command_for_root("HKCU")
    }

    pub fn build_disable_reg_command_for_root(hive_root: &str) -> Vec<String> {
        vec![
            "add".into(),
            format!(r"{hive_root}\Software\Microsoft\Windows\CurrentVersion\Internet Settings"),
            "/v".into(),
            "ProxyEnable".into(),
            "/t".into(),
            "REG_DWORD".into(),
            "/d".into(),
            "0".into(),
            "/f".into(),
        ]
    }
}

/// Parses `reg query <Internet Settings>` output and verifies exact `ProxyEnable == 0x1` and
/// exact `ProxyServer` match (preventing substring false positives like `:789` matching `:7890`).
pub fn parse_windows_reg_proxy_status(text: &str, expected_srv: &str) -> bool {
    let mut enabled = false;
    let mut srv_ok = false;

    for line in text.lines() {
        let mut cols = line.split_whitespace();
        let Some(name) = cols.next() else {
            continue;
        };
        let Some(_reg_type) = cols.next() else {
            continue;
        };
        let val = cols.collect::<Vec<_>>().join(" ");
        if name.eq_ignore_ascii_case("ProxyEnable") {
            enabled = val.eq_ignore_ascii_case("0x1") || val == "1";
        } else if name.eq_ignore_ascii_case("ProxyServer") {
            srv_ok = val == expected_srv
                || val.split(';').any(|entry| {
                    entry.trim() == expected_srv
                        || entry
                            .trim()
                            .strip_prefix("http=")
                            .is_some_and(|v| v == expected_srv)
                });
        }
    }
    enabled && srv_ok
}

/// Extracts loaded interactive user SIDs (`HKU\S-1-5-21-...`, excluding `_Classes`) from `reg query HKU`
/// so a `LocalSystem` (`S-1-5-18`) Windows service can apply WinINet proxy settings to the desktop user.
pub fn parse_windows_interactive_user_sids(text: &str) -> Vec<String> {
    let mut roots = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let sid = trimmed
            .strip_prefix(r"HKEY_USERS\")
            .or_else(|| trimmed.strip_prefix(r"HKU\"));
        let Some(sid) = sid else {
            continue;
        };
        if sid.starts_with("S-1-5-21-") && !sid.ends_with("_Classes") && !sid.contains('\\') {
            let root = format!(r"HKU\{sid}");
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
    }
    roots
}

#[cfg(target_os = "windows")]
fn target_windows_proxy_roots() -> Vec<String> {
    let is_system = std::env::var("USERNAME")
        .map(|u| u.eq_ignore_ascii_case("SYSTEM"))
        .unwrap_or(false)
        || std::env::var("USERPROFILE")
            .map(|p| p.to_ascii_lowercase().contains("systemprofile"))
            .unwrap_or(false);

    let mut roots = Vec::new();
    if is_system
        && let Ok(out) = hidden_win_command("reg").args(["query", "HKU"]).output()
        && out.status.success()
    {
        roots = parse_windows_interactive_user_sids(&String::from_utf8_lossy(&out.stdout));
    }
    if roots.is_empty() {
        roots.push("HKCU".to_string());
    }
    roots
}

#[async_trait]
impl TrafficInterceptor for WinSystemProxyBackend {
    fn capabilities(&self) -> InterceptorCapabilities {
        InterceptorCapabilities {
            mode: EngineMode::SystemProxy,
            requires_root: false,
            supports_bundle_id: false,
            supports_process_matching: false,
            creates_virtual_nic: false,
            description: coreflow_ir::i18n::tr(
                "Windows WinINet 系统代理模式（免管理员权限）",
                "Windows WinINet system proxy (no administrator rights)",
            )
            .to_string(),
        }
    }

    async fn start(&self, plan: InterceptionPlan) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            let http_port = plan.http_port.unwrap_or(plan.mixed_port);
            let bypass = plan.bypass_domains.clone();
            if let Some((prev_port, prev_bypass, _)) = self.applied.lock().as_ref()
                && *prev_port == http_port
                && *prev_bypass == bypass
            {
                return Ok(());
            }
            let bypass_for_task = bypass.clone();
            let roots = tokio::task::spawn_blocking(move || -> Result<Vec<String>> {
                let roots = target_windows_proxy_roots();
                for root in &roots {
                    for args in
                        Self::build_enable_reg_commands_for_root(root, http_port, &bypass_for_task)
                    {
                        let status = hidden_win_command("reg").args(&args).status()?;
                        if !status.success() {
                            return Err(DivertError::NetworkConfig(coreflow_ir::trf!(
                                "写入 Windows 注册表系统代理失败 ({root})",
                                "Writing the system proxy to the Windows registry failed ({root})"
                            )));
                        }
                    }
                }
                notify_wininet_proxy_changed();
                Ok(roots)
            })
            .await
            .map_err(|e| {
                DivertError::NetworkConfig(coreflow_ir::trf!(
                    "配置 Windows 系统代理异常: {e}",
                    "Configuring the Windows system proxy failed: {e}"
                ))
            })??;
            *self.applied.lock() = Some((http_port, bypass, roots));
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = plan;
            Err(DivertError::Unavailable(
                coreflow_ir::i18n::tr(
                    "Windows 系统代理后端仅支持 Windows 平台",
                    "The Windows system proxy backend only runs on Windows",
                )
                .to_string(),
            ))
        }
    }

    async fn reload_rules(&self, plan: InterceptionPlan) -> Result<()> {
        self.start(plan).await
    }

    async fn stop(&self) -> Result<()> {
        let prev = self.applied.lock().take();
        #[cfg(target_os = "windows")]
        if let Some((_, _, roots)) = prev {
            let _ = tokio::task::spawn_blocking(move || {
                for root in &roots {
                    let _ = hidden_win_command("reg")
                        .args(Self::build_disable_reg_command_for_root(root))
                        .status();
                }
                notify_wininet_proxy_changed();
            })
            .await;
        }
        #[cfg(not(target_os = "windows"))]
        let _ = prev;
        Ok(())
    }

    async fn health_check(&self) -> Result<bool> {
        #[cfg(target_os = "windows")]
        {
            let Some((http_port, bypass, roots)) = self.applied.lock().clone() else {
                return Ok(false);
            };
            let repaired = tokio::task::spawn_blocking(move || {
                let expected_srv = format!("127.0.0.1:{http_port}");
                let mut any_drifted = false;
                for root in &roots {
                    let key = format!(
                        r"{root}\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
                    );
                    let out = hidden_win_command("reg")
                        .args(["query", &key])
                        .output()
                        .ok();
                    let ok = out.filter(|o| o.status.success()).is_some_and(|o| {
                        parse_windows_reg_proxy_status(
                            &String::from_utf8_lossy(&o.stdout),
                            &expected_srv,
                        )
                    });
                    if !ok {
                        any_drifted = true;
                        for args in
                            Self::build_enable_reg_commands_for_root(root, http_port, &bypass)
                        {
                            if hidden_win_command("reg")
                                .args(&args)
                                .status()
                                .map(|s| !s.success())
                                .unwrap_or(true)
                            {
                                return false;
                            }
                        }
                    }
                }
                if any_drifted {
                    notify_wininet_proxy_changed();
                }
                any_drifted
            })
            .await
            .unwrap_or(false);
            Ok(repaired)
        }
        #[cfg(not(target_os = "windows"))]
        {
            Ok(false)
        }
    }

    async fn on_network_change(&self, _event: NetworkChangeEvent) -> Result<()> {
        Ok(())
    }
}

pub fn lookup_windows_process_by_port(local_port: u16, is_tcp: bool) -> Option<RunningProcessInfo> {
    static PORT_OWNERS: std::sync::LazyLock<crate::stack::PortOwnerCache> =
        std::sync::LazyLock::new(|| {
            crate::stack::PortOwnerCache::new(Duration::from_secs(1), Duration::from_millis(5))
        });
    let pid = PORT_OWNERS.lookup(local_port, is_tcp, || {
        win_net::snapshot_windows_port_owners(is_tcp)
    })?;
    win_net::resolve_windows_process_info(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windows_route_and_sysproxy_command_builders() {
        let plan = InterceptionPlan {
            mode: EngineMode::WinDivert,
            app_rules: Vec::new(),
            app_whitelist_only: false,
            target_ports: Vec::new(),
            mixed_port: 7897,
            dns_hijack_addr: "198.18.0.1:53".to_string(),
            bypass_domains: vec!["localhost".to_string(), "127.*".to_string()],
            primary_interface: Some("Ethernet".to_string()),
            primary_gateway: Some("192.168.1.1".to_string()),
            primary_gateway_v6: Some("fe80::1".to_string()),
            vps_server_ips: vec![
                "198.51.100.12".to_string(),
                "2001:db8::99".to_string(),
                "127.0.0.1".to_string(),
                "198.18.0.5".to_string(),
            ],
            ..Default::default()
        };
        let cmds = WinTunSplitBackend::build_windows_route_commands("CoreFlowTun", &plan);
        assert!(
            cmds.iter()
                .any(|(add, _)| add.contains(&"198.51.100.12/32".to_string()))
        );
        // IPv6 VPS `/128` bypass route via `fe80::1`
        assert!(cmds.iter().any(|(add, _)| {
            add.contains(&"2001:db8::99/128".to_string()) && add.contains(&"fe80::1".to_string())
        }));
        // Bogon & Fake-IP VPS entries rejected
        assert!(
            !cmds
                .iter()
                .any(|(add, _)| add.contains(&"127.0.0.1/32".to_string()))
        );
        assert!(
            !cmds
                .iter()
                .any(|(add, _)| add.contains(&"198.18.0.5/32".to_string()))
        );
        assert!(
            cmds.iter()
                .any(|(add, _)| add.contains(&"::/1".to_string()))
        );

        let mut plan_v4_only = plan.clone();
        plan_v4_only.primary_gateway_v6 = None;
        let cmds_v4_only =
            WinTunSplitBackend::build_windows_route_commands("CoreFlowTun", &plan_v4_only);
        assert!(
            !cmds_v4_only
                .iter()
                .any(|(add, _)| add.contains(&"::/1".to_string())
                    || add.contains(&"8000::/1".to_string())),
            "Windows Wintun global IPv6 split routes must be omitted when primary_gateway_v6 is None"
        );

        let reg_cmds = WinSystemProxyBackend::build_enable_reg_commands(7897, &plan.bypass_domains);
        assert_eq!(reg_cmds.len(), 3);
        assert!(reg_cmds[1].contains(&"127.0.0.1:7897".to_string()));
        assert!(reg_cmds[2].iter().any(|s| s.contains("<local>")));
    }

    #[test]
    fn test_windows_reg_proxy_exact_port_and_interactive_sid_parsers() {
        let reg_out = r#"
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ    127.0.0.1:7890
"#;
        assert!(parse_windows_reg_proxy_status(reg_out, "127.0.0.1:7890"));
        assert!(
            !parse_windows_reg_proxy_status(reg_out, "127.0.0.1:789"),
            "port prefix `:789` must not falsely match `:7890`"
        );

        let hku_out = "\
HKEY_USERS\\.DEFAULT
HKEY_USERS\\S-1-5-18
HKEY_USERS\\S-1-5-21-111111-222222-333333-1001
HKEY_USERS\\S-1-5-21-111111-222222-333333-1001_Classes
";
        assert_eq!(
            parse_windows_interactive_user_sids(hku_out),
            vec![r"HKU\S-1-5-21-111111-222222-333333-1001".to_string()]
        );
    }
}
