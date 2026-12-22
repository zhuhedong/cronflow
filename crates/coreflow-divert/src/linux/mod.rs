//! Linux platform traffic interception backends:
//! - `LinuxTunSplitBackend` (Plan A: `/dev/net/tun` dual-stack + `ip -4/-6 route` + `NETLINK_SOCK_DIAG` / `/proc` attribution + `smoltcp`)
//! - `LinuxSystemProxyBackend` (Lightweight GNOME `gsettings` + KDE Plasma `kwriteconfig5`/`kwriteconfig6` desktop proxy)
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use coreflow_ir::{EngineMode, RunningProcessInfo};
use parking_lot::{Mutex, RwLock};
use tokio::sync::Mutex as AsyncMutex;
#[cfg(target_os = "linux")]
use tokio::sync::mpsc;

use crate::macos::resolve_host_ips;
#[cfg(target_os = "linux")]
use crate::macos::resolve_host_ips_batch;
use crate::stack::{
    DivertTelemetry, NetstackControl, is_routable_public_vps_ip, is_valid_ipv6_gateway_addr,
    is_virtual_or_tunnel_interface,
};
#[cfg(target_os = "linux")]
use crate::stack::{NetstackConfig, ParentResolverFn, ProcessResolverFn, SmoltcpNetstack};
use crate::traits::InstalledRoute;
use crate::{
    DivertError, InterceptionPlan, InterceptorCapabilities, NetworkChangeEvent, ProcessFlowRouter,
    Result, TrafficInterceptor,
};

/// Backwards-compatible alias kept for cross-crate imports.
pub type LinuxNftPlaceholderBackend = LinuxTunSplitBackend;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct LinuxTunSplitBackend {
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
    teardown_cmds: Mutex<Vec<Vec<String>>>,
    worker_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Default for LinuxTunSplitBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxTunSplitBackend {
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
            teardown_cmds: Mutex::new(Vec::new()),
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

    /// Generates `(add_args, del_args)` `ip` command pairs for Linux dual-stack TUN split routing.
    /// Non-routable bogon / loopback / RFC1918 / Fake-IP (`198.18.0.0/15`, `fc00::/7`) VPS targets are rejected.
    pub fn build_linux_route_commands(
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
        Self::build_linux_route_commands_with_resolved(tun_name, plan, &v4s, &v6s)
    }

    pub fn build_linux_route_commands_with_resolved(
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
                    let cidr = format!("{v4}/32");
                    pairs.push((
                        vec![
                            "-4".into(),
                            "route".into(),
                            "replace".into(),
                            cidr.clone(),
                            "via".into(),
                            gw.to_string(),
                            "dev".into(),
                            iface.to_string(),
                        ],
                        vec!["-4".into(), "route".into(), "del".into(), cidr],
                    ));
                }

                // 2. RFC1918 private intranet bypass routes so `0.0.0.0/1` + `128.0.0.0/1` do not hijack LAN subnets
                for lan_cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
                    pairs.push((
                        vec![
                            "-4".into(),
                            "route".into(),
                            "replace".into(),
                            lan_cidr.into(),
                            "via".into(),
                            gw.to_string(),
                            "dev".into(),
                            iface.to_string(),
                            "metric".into(),
                            "50".into(),
                        ],
                        vec![
                            "-4".into(),
                            "route".into(),
                            "del".into(),
                            lan_cidr.into(),
                            "via".into(),
                            gw.to_string(),
                            "dev".into(),
                            iface.to_string(),
                            "metric".into(),
                            "50".into(),
                        ],
                    ));
                }
            }

            // 3. IPv4 + IPv6 link-local bypass routes
            pairs.push((
                vec![
                    "-4".into(),
                    "route".into(),
                    "replace".into(),
                    "169.254.0.0/16".into(),
                    "dev".into(),
                    iface.to_string(),
                    "scope".into(),
                    "link".into(),
                    "metric".into(),
                    "50".into(),
                ],
                vec![
                    "-4".into(),
                    "route".into(),
                    "del".into(),
                    "169.254.0.0/16".into(),
                    "dev".into(),
                    iface.to_string(),
                    "metric".into(),
                    "50".into(),
                ],
            ));
            pairs.push((
                vec![
                    "-6".into(),
                    "route".into(),
                    "replace".into(),
                    "fe80::/10".into(),
                    "dev".into(),
                    iface.to_string(),
                    "metric".into(),
                    "256".into(),
                ],
                vec![
                    "-6".into(),
                    "route".into(),
                    "del".into(),
                    "fe80::/10".into(),
                    "dev".into(),
                    iface.to_string(),
                    "metric".into(),
                    "256".into(),
                ],
            ));

            // 4. Direct `/128` bypass routes for public IPv6 VPS endpoints (with `via <gw6>` on broadcast links)
            if let Some(ref g6) = gw6 {
                for &v6 in resolved_v6s {
                    if !is_routable_public_vps_ip(IpAddr::V6(v6)) {
                        continue;
                    }
                    let cidr6 = format!("{v6}/128");
                    pairs.push((
                        vec![
                            "-6".into(),
                            "route".into(),
                            "replace".into(),
                            cidr6.clone(),
                            "via".into(),
                            g6.clone(),
                            "dev".into(),
                            iface.to_string(),
                        ],
                        vec!["-6".into(), "route".into(), "del".into(), cidr6],
                    ));
                }
            }
        }

        // 5. Split default routes (`0.0.0.0/1`, `128.0.0.0/1` for IPv4; `::/1`, `8000::/1` for IPv6
        // ONLY when `gw6.is_some()` so IPv4-only hosts never blackhole IPv6 into TUN)
        for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
            pairs.push((
                vec![
                    "-4".into(),
                    "route".into(),
                    "replace".into(),
                    cidr.into(),
                    "dev".into(),
                    tun_name.into(),
                ],
                vec![
                    "-4".into(),
                    "route".into(),
                    "del".into(),
                    cidr.into(),
                    "dev".into(),
                    tun_name.into(),
                ],
            ));
        }
        if gw6.is_some() {
            for cidr6 in ["::/1", "8000::/1"] {
                pairs.push((
                    vec![
                        "-6".into(),
                        "route".into(),
                        "replace".into(),
                        cidr6.into(),
                        "dev".into(),
                        tun_name.into(),
                    ],
                    vec![
                        "-6".into(),
                        "route".into(),
                        "del".into(),
                        cidr6.into(),
                        "dev".into(),
                        tun_name.into(),
                    ],
                ));
            }
        }

        pairs
    }
}

#[async_trait]
impl TrafficInterceptor for LinuxTunSplitBackend {
    fn capabilities(&self) -> InterceptorCapabilities {
        InterceptorCapabilities {
            mode: EngineMode::UtunSplit,
            requires_root: true,
            supports_bundle_id: false,
            supports_process_matching: true,
            creates_virtual_nic: true,
            description:
                coreflow_ir::i18n::tr("Linux 双栈 TUN (/dev/net/tun) + NETLINK_SOCK_DIAG 进程识别 + smoltcp 分流引擎", "Linux dual-stack TUN (/dev/net/tun) + NETLINK_SOCK_DIAG process attribution + smoltcp split engine")
                    .to_string(),
        }
    }

    async fn start(&self, plan: InterceptionPlan) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = plan;
            return Err(DivertError::Unavailable(
                coreflow_ir::i18n::tr(
                    "Linux TUN 拦截后端仅支持 Linux 平台",
                    "The Linux TUN backend only runs on Linux",
                )
                .to_string(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let _lifecycle = self.lifecycle_lock.lock().await;
            if unsafe { libc::geteuid() } != 0 {
                return Err(DivertError::PrivilegeRequired(
                    coreflow_ir::i18n::tr("创建 Linux TUN 设备与修改路由表需要 root 或 CAP_NET_ADMIN 权限", "Creating the Linux TUN device and changing routes requires root or CAP_NET_ADMIN").to_string(),
                ));
            }

            let primary_iface = plan
                .primary_interface
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .ok_or_else(|| {
                    DivertError::NetworkConfig(
                        coreflow_ir::i18n::tr("无法识别活动物理网卡 (primary_interface)，拒绝启动 Linux TUN 分流以防止代理回环死锁", "Cannot identify the active physical interface (primary_interface); refusing to start Linux TUN to avoid a proxy routing loop")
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
                .or_else(|| detect_linux_primary_ipv6_gateway_for_interface(Some(&primary_iface)));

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

            let dev = Arc::new(
                tun_rs::DeviceBuilder::new()
                    .name("cftun0")
                    .ipv4(Ipv4Addr::new(198, 18, 0, 1), 15, None)
                    .ipv6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1), 18)
                    .mtu(1500)
                    .build_async()
                    .map_err(|e| {
                        DivertError::NetworkConfig(coreflow_ir::trf!(
                            "创建 Linux TUN 设备失败: {e}",
                            "Failed to create the Linux TUN device: {e}"
                        ))
                    })?,
            );

            let tun_name = dev.name().unwrap_or_else(|_| "cftun0".to_string());
            let mut effective_plan = plan.clone();
            effective_plan.primary_interface = Some(primary_iface.clone());
            effective_plan.primary_gateway_v6 = effective_gw6.clone();

            let cmds = Self::build_linux_route_commands_with_resolved(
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
                        let cidr = add_args.get(3).cloned().unwrap_or_default();
                        let is_v6 = add_args.first().is_some_and(|f| f == "-6");
                        let ok = Command::new("ip")
                            .args(&add_args)
                            .status()
                            .map(|s| s.success())
                            .unwrap_or(false);
                        if ok {
                            let via_tun = add_args.windows(2).any(|w| w[0] == "dev" && w[1] == tun_for_routes);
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
                                let _ = Command::new("ip").args(&prev_del).status();
                            }
                            return Err(DivertError::NetworkConfig(coreflow_ir::trf!(
                                "安装关键 Linux 分流路由 `{cidr}` 失败，已回滚路由表",
"Failed to install critical Linux route `{cidr}`; the routing table was rolled back"
                            )));
                        } else {
                            tracing::warn!(cidr = %cidr, "secondary Linux route replace failed; continuing");
                        }
                    }
                    Ok((teardowns, installed))
                },
            )
            .await
            .map_err(|e| DivertError::NetworkConfig(coreflow_ir::trf!("Linux 路由安装任务异常: {e}",
"The Linux route installation task failed: {e}")))??;

            *self.teardown_cmds.lock() = route_res.0;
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
                    parent_resolver: Some(Arc::new(lookup_linux_parent_process) as ParentResolverFn),
                },
                Arc::clone(&self.router),
                Arc::new(lookup_linux_process_by_port) as ProcessResolverFn,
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

        #[cfg(target_os = "linux")]
        {
            let active_tun = self.active_tun.lock().clone();
            if let Some(tun_name) = active_tun
                && routes_dirty
            {
                self.reapply_linux_routes_locked(&tun_name).await;
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = routes_dirty;

        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_locked().await
    }

    async fn on_network_change(&self, event: NetworkChangeEvent) -> Result<()> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let (detected_if, detected_gw) = detect_linux_primary_route();
        let next_if = event
            .new_interface
            .filter(|s| !s.trim().is_empty() && !is_linux_virtual_tun(s))
            .or(detected_if);
        let next_gw = event
            .new_gateway
            .filter(|s| !s.trim().is_empty())
            .or(detected_gw);
        let next_gw6 = detect_linux_primary_ipv6_gateway_for_interface(next_if.as_deref());

        if let Some(ref iface) = next_if {
            *self.shared_outbound_iface.write() = Some(iface.clone());
        }
        if next_gw.is_some() {
            *self.primary_gateway.lock() = next_gw;
        }
        *self.primary_gateway_v6.lock() = next_gw6;

        #[cfg(target_os = "linux")]
        {
            let active_tun = self.active_tun.lock().clone();
            if let Some(tun_name) = active_tun {
                self.reapply_linux_routes_locked(&tun_name).await;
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

impl LinuxTunSplitBackend {
    async fn stop_locked(&self) -> Result<()> {
        *self.netstack_control.lock() = None;
        let tasks = std::mem::take(&mut *self.worker_tasks.lock());
        for h in tasks {
            h.abort();
            let _ = h.await;
        }
        let teardowns = std::mem::take(&mut *self.teardown_cmds.lock());
        self.installed_routes.lock().clear();
        #[cfg(target_os = "linux")]
        let _ = tokio::task::spawn_blocking(move || {
            for del_args in teardowns.into_iter().rev() {
                let _ = Command::new("ip").args(&del_args).status();
            }
        })
        .await;
        #[cfg(not(target_os = "linux"))]
        let _ = teardowns;

        self.telemetry.clear();
        *self.active_tun.lock() = None;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    async fn reapply_linux_routes_locked(&self, tun_name: &str) {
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
        let cmds = Self::build_linux_route_commands_with_resolved(
            tun_name,
            &synthetic_plan,
            &resolved_v4,
            &resolved_v6,
        );
        let prev_teardowns = std::mem::take(&mut *self.teardown_cmds.lock());
        let tun_owned = tun_name.to_string();

        if let Ok((new_teardowns, new_installed)) = tokio::task::spawn_blocking(move || {
            for del_args in prev_teardowns.into_iter().rev() {
                // Keep TUN split routes active while swapping physical bypass routes first
                // (except IPv6 TUN split routes when roaming onto an IPv4-only network);
                // `ip route replace` below atomically refreshes active TUN routes too.
                if del_args
                    .windows(2)
                    .any(|w| w[0] == "dev" && w[1] == tun_owned)
                    && (gw6.is_some() || del_args.first().is_none_or(|f| f != "-6"))
                {
                    continue;
                }
                let _ = Command::new("ip").args(&del_args).status();
            }
            let mut teardowns = Vec::new();
            let mut installed = Vec::new();
            for (add_args, del_args) in cmds {
                let cidr = add_args.get(3).cloned().unwrap_or_default();
                let is_v6 = add_args.first().is_some_and(|f| f == "-6");
                let ok = Command::new("ip")
                    .args(&add_args)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    let via_tun = add_args
                        .windows(2)
                        .any(|w| w[0] == "dev" && w[1] == tun_owned);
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
            *self.teardown_cmds.lock() = new_teardowns;
            *self.installed_routes.lock() = new_installed;
        }
    }
}

#[derive(Debug, Clone)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct AppliedLinuxProxyState {
    http_port: u16,
    socks_port: u16,
    bypass_domains: Vec<String>,
    gnome_applied: bool,
    kde_applied: Option<String>,
}

/// Linux GNOME (`gsettings`) + KDE Plasma (`kwriteconfig6` / `kwriteconfig5`) desktop system proxy controller.
pub struct LinuxSystemProxyBackend {
    applied: Mutex<Option<AppliedLinuxProxyState>>,
}

impl Default for LinuxSystemProxyBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxSystemProxyBackend {
    pub fn new() -> Self {
        Self {
            applied: Mutex::new(None),
        }
    }

    /// Formats `bypass_domains` into a valid GSettings `as` array literal (e.g. `['localhost', '127.0.0.0/8', '::1', 'example.com']`),
    /// stripping unsafe quotes/control characters to prevent GVariant injection.
    pub fn format_gnome_ignore_hosts(bypass: &[String]) -> String {
        let mut items: Vec<String> = vec![
            "localhost".to_string(),
            "127.0.0.0/8".to_string(),
            "::1".to_string(),
        ];
        for raw in bypass {
            if let Some(clean) = sanitize_proxy_bypass_token(raw)
                && !items.iter().any(|e| e.eq_ignore_ascii_case(&clean))
            {
                items.push(clean);
            }
        }
        let quoted: Vec<String> = items.into_iter().map(|s| format!("'{s}'")).collect();
        format!("[{}]", quoted.join(", "))
    }

    /// Formats `bypass_domains` into KDE `kioslaverc` `NoProxyFor` comma-separated list.
    pub fn format_kde_no_proxy(bypass: &[String]) -> String {
        let mut items: Vec<String> = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ];
        for raw in bypass {
            if let Some(clean) = sanitize_proxy_bypass_token(raw)
                && !items.iter().any(|e| e.eq_ignore_ascii_case(&clean))
            {
                items.push(clean);
            }
        }
        items.join(",")
    }
}

fn sanitize_proxy_bypass_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "<local>" {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '\'' | '"' | '\\' | ';' | '\n' | '\r'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct DesktopSessionEnv {
    uid: u32,
    gid: u32,
    home: String,
    runtime_dir: String,
    dbus_addr: String,
}

#[cfg(target_os = "linux")]
fn detect_active_desktop_session() -> Option<DesktopSessionEnv> {
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let mut candidate_uids: Vec<u32> = Vec::new();
    for var in ["SUDO_UID", "PKEXEC_UID"] {
        if let Ok(val) = std::env::var(var)
            && let Ok(uid) = val.trim().parse::<u32>()
            && uid > 0
        {
            candidate_uids.push(uid);
        }
    }
    if let Ok(entries) = fs::read_dir("/run/user") {
        for entry in entries.flatten() {
            if let Some(uid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
                && uid >= 1000
                && entry.path().join("bus").exists()
                && !candidate_uids.contains(&uid)
            {
                candidate_uids.push(uid);
            }
        }
    }
    let uid = *candidate_uids.first()?;
    let runtime_dir = format!("/run/user/{uid}");
    let bus_path = format!("{runtime_dir}/bus");
    if !std::path::Path::new(&bus_path).exists() {
        return None;
    }
    let (gid, home) = lookup_passwd_gid_home(uid).unwrap_or((uid, format!("/home/{uid}")));
    Some(DesktopSessionEnv {
        uid,
        gid,
        home,
        runtime_dir,
        dbus_addr: format!("unix:path={bus_path}"),
    })
}

#[cfg(target_os = "linux")]
fn lookup_passwd_gid_home(target_uid: u32) -> Option<(u32, String)> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() >= 6
            && cols[2].parse::<u32>().ok() == Some(target_uid)
            && let Ok(gid) = cols[3].parse::<u32>()
        {
            return Some((gid, cols[5].to_string()));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn desktop_command(program: &str, session: Option<&DesktopSessionEnv>) -> Command {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(program);
    if let Some(env) = session {
        cmd.uid(env.uid);
        cmd.gid(env.gid);
        cmd.env("HOME", &env.home);
        cmd.env("XDG_RUNTIME_DIR", &env.runtime_dir);
        cmd.env("DBUS_SESSION_BUS_ADDRESS", &env.dbus_addr);
    }
    cmd
}

#[cfg(target_os = "linux")]
fn apply_linux_desktop_proxy_blocking(
    http_port: u16,
    socks_port: u16,
    bypass: &[String],
) -> Result<AppliedLinuxProxyState> {
    let session = detect_active_desktop_session();
    let http_p = http_port.to_string();
    let socks_p = socks_port.to_string();
    let ignore_hosts = LinuxSystemProxyBackend::format_gnome_ignore_hosts(bypass);

    let mut gnome_ok = true;
    for args in [
        vec!["set", "org.gnome.system.proxy", "mode", "manual"],
        vec!["set", "org.gnome.system.proxy.http", "host", "127.0.0.1"],
        vec!["set", "org.gnome.system.proxy.http", "port", &http_p],
        vec!["set", "org.gnome.system.proxy.https", "host", "127.0.0.1"],
        vec!["set", "org.gnome.system.proxy.https", "port", &http_p],
        vec!["set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"],
        vec!["set", "org.gnome.system.proxy.socks", "port", &socks_p],
        vec![
            "set",
            "org.gnome.system.proxy",
            "ignore-hosts",
            &ignore_hosts,
        ],
    ] {
        let ok = desktop_command("gsettings", session.as_ref())
            .args(&args)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            gnome_ok = false;
            break;
        }
    }

    let kde_no_proxy = LinuxSystemProxyBackend::format_kde_no_proxy(bypass);
    let http_url = format!("http://127.0.0.1:{http_port}");
    let socks_url = format!("socks://127.0.0.1:{socks_port}");
    let mut kde_bin_used: Option<String> = None;

    for kde_bin in ["kwriteconfig6", "kwriteconfig5"] {
        let probe = desktop_command(kde_bin, session.as_ref())
            .args([
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                "ProxyType",
                "1",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !probe {
            continue;
        }
        let mut all_ok = true;
        for (k, v) in [
            ("httpProxy", http_url.as_str()),
            ("httpsProxy", http_url.as_str()),
            ("socksProxy", socks_url.as_str()),
            ("NoProxyFor", kde_no_proxy.as_str()),
        ] {
            let ok = desktop_command(kde_bin, session.as_ref())
                .args([
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    k,
                    v,
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                all_ok = false;
            }
        }
        if all_ok {
            let _ = desktop_command("dbus-send", session.as_ref())
                .args([
                    "--type=signal",
                    "/KIO/Scheduler",
                    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                    "string:",
                ])
                .status();
            kde_bin_used = Some(kde_bin.to_string());
            break;
        }
    }

    if !gnome_ok && kde_bin_used.is_none() {
        return Err(DivertError::Unavailable(
            coreflow_ir::i18n::tr("未检测到可用的 GNOME (gsettings) 或 KDE (kwriteconfig5/6) 桌面系统代理环境", "No usable GNOME (gsettings) or KDE (kwriteconfig5/6) desktop proxy environment was found")
                .to_string(),
        ));
    }

    Ok(AppliedLinuxProxyState {
        http_port,
        socks_port,
        bypass_domains: bypass.to_vec(),
        gnome_applied: gnome_ok,
        kde_applied: kde_bin_used,
    })
}

#[async_trait]
impl TrafficInterceptor for LinuxSystemProxyBackend {
    fn capabilities(&self) -> InterceptorCapabilities {
        InterceptorCapabilities {
            mode: EngineMode::SystemProxy,
            requires_root: false,
            supports_bundle_id: false,
            supports_process_matching: false,
            creates_virtual_nic: false,
            description: coreflow_ir::i18n::tr(
                "Linux GNOME/KDE 桌面系统代理模式（免 root）",
                "Linux GNOME/KDE desktop system proxy (no root)",
            )
            .to_string(),
        }
    }

    async fn start(&self, plan: InterceptionPlan) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let http_port = plan.http_port.unwrap_or(plan.mixed_port);
            let socks_port = plan.mixed_port;
            let bypass = plan.bypass_domains.clone();
            let state = tokio::task::spawn_blocking(move || {
                apply_linux_desktop_proxy_blocking(http_port, socks_port, &bypass)
            })
            .await
            .map_err(|e| {
                DivertError::NetworkConfig(coreflow_ir::trf!(
                    "配置 Linux 桌面代理异常: {e}",
                    "Configuring the Linux desktop proxy failed: {e}"
                ))
            })??;
            *self.applied.lock() = Some(state);
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = plan;
            Err(DivertError::Unavailable(
                coreflow_ir::i18n::tr(
                    "Linux 桌面系统代理后端仅支持 Linux 平台",
                    "The Linux desktop proxy backend only runs on Linux",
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
        #[cfg(target_os = "linux")]
        if let Some(state) = prev {
            let _ = tokio::task::spawn_blocking(move || {
                let session = detect_active_desktop_session();
                if state.gnome_applied {
                    let _ = desktop_command("gsettings", session.as_ref())
                        .args(["set", "org.gnome.system.proxy", "mode", "none"])
                        .status();
                }
                if let Some(kde_bin) = state.kde_applied {
                    let _ = desktop_command(&kde_bin, session.as_ref())
                        .args([
                            "--file",
                            "kioslaverc",
                            "--group",
                            "Proxy Settings",
                            "--key",
                            "ProxyType",
                            "0",
                        ])
                        .status();
                    let _ = desktop_command("dbus-send", session.as_ref())
                        .args([
                            "--type=signal",
                            "/KIO/Scheduler",
                            "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                            "string:",
                        ])
                        .status();
                }
            })
            .await;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = prev;
        Ok(())
    }

    async fn health_check(&self) -> Result<bool> {
        #[cfg(target_os = "linux")]
        {
            let Some(state) = self.applied.lock().clone() else {
                return Ok(false);
            };
            let repaired = tokio::task::spawn_blocking(move || {
                let session = detect_active_desktop_session();
                if state.gnome_applied {
                    let mode_ok = desktop_command("gsettings", session.as_ref())
                        .args(["get", "org.gnome.system.proxy", "mode"])
                        .output()
                        .ok()
                        .filter(|o| o.status.success())
                        .is_some_and(|o| {
                            String::from_utf8_lossy(&o.stdout).trim().trim_matches('\'') == "manual"
                        });
                    if !mode_ok {
                        return apply_linux_desktop_proxy_blocking(
                            state.http_port,
                            state.socks_port,
                            &state.bypass_domains,
                        )
                        .is_ok();
                    }
                }
                false
            })
            .await
            .unwrap_or(false);
            Ok(repaired)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(false)
        }
    }

    async fn on_network_change(&self, _event: NetworkChangeEvent) -> Result<()> {
        Ok(())
    }
}

/// Detects the active physical Linux network interface and IPv4 default gateway from
/// `/proc/net/route`, ignoring any virtual TUN default routes (`cftun*`, `tun*`, `utun*`).
pub fn detect_linux_primary_route() -> (Option<String>, Option<String>) {
    if let Ok(text) = fs::read_to_string("/proc/net/route")
        && let Some(found) = parse_linux_proc_net_route(&text)
    {
        return found;
    }
    #[cfg(target_os = "linux")]
    if let Ok(out) = Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let mut gw = None;
            let mut dev = None;
            let mut toks = line.split_whitespace();
            while let Some(tok) = toks.next() {
                if tok == "via" {
                    gw = toks.next().map(str::to_string);
                } else if tok == "dev" {
                    dev = toks.next().map(str::to_string);
                }
            }
            if let Some(iface) = dev
                && !is_linux_virtual_tun(&iface)
            {
                return (Some(iface), gw);
            }
        }
    }
    (None, None)
}

/// Detects the active physical Linux IPv6 default gateway from `/proc/net/ipv6_route`
/// (with `ip -6 route show default` fallback), ignoring virtual TUN interfaces and requiring at
/// least one Global Unicast IPv6 address (`2000::/3`) on the physical NIC.
pub fn detect_linux_primary_ipv6_gateway() -> Option<String> {
    detect_linux_primary_ipv6_gateway_for_interface(None)
}

/// Detects the active physical Linux IPv6 default gateway scoped to `primary_iface` (or the active
/// primary physical interface when `None`).
pub fn detect_linux_primary_ipv6_gateway_for_interface(
    primary_iface: Option<&str>,
) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let interfaces = crate::macos::enumerate_active_interfaces();
        detect_linux_primary_ipv6_gateway_with_snapshots(primary_iface, &interfaces)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = primary_iface;
        let _ = detect_linux_primary_ipv6_gateway_with_snapshots;
        None
    }
}

pub(crate) fn detect_linux_primary_ipv6_gateway_with_snapshots(
    primary_iface: Option<&str>,
    interfaces: &[crate::macos::InterfaceAddressSnapshot],
) -> Option<String> {
    let target_iface = match primary_iface.map(str::trim).filter(|s| !s.is_empty()) {
        Some(iface) if !is_linux_virtual_tun(iface) => Some(iface.to_string()),
        Some(_) => return None,
        None => detect_linux_primary_route().0,
    };

    if !crate::stack::interface_has_global_unicast_ipv6(interfaces, target_iface.as_deref()) {
        return None;
    }

    if let Ok(text) = fs::read_to_string("/proc/net/ipv6_route") {
        for (_metric, iface, gw6) in parse_linux_proc_net_ipv6_routes(&text) {
            if let Some(ref exp) = target_iface
                && iface != *exp
            {
                continue;
            }
            if crate::stack::interface_has_global_unicast_ipv6(interfaces, Some(&iface)) {
                return Some(gw6);
            }
        }
    }

    #[cfg(target_os = "linux")]
    if let Ok(out) = Command::new("ip")
        .args(["-6", "route", "show", "default"])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for (iface, gw6) in parse_linux_ip6_default_routes(&text) {
            if let Some(ref exp) = target_iface
                && iface != *exp
            {
                continue;
            }
            if crate::stack::interface_has_global_unicast_ipv6(interfaces, Some(&iface)) {
                return Some(gw6);
            }
        }
    }
    None
}

/// Parses `ip -6 route show default` lines into `(iface, gw6)` pairs, rejecting virtual/tunnel
/// interfaces (`utun*`, `tun*`, `veth*`, `bridge*`, etc.) and invalid/ULA/dummy-`fe80::` gateways.
pub fn parse_linux_ip6_default_routes(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut gw = None;
        let mut dev = None;
        let mut toks = line.split_whitespace();
        while let Some(tok) = toks.next() {
            if tok == "via" {
                gw = toks.next();
            } else if tok == "dev" {
                dev = toks.next();
            }
        }
        let (Some(iface), Some(gw_raw)) = (dev, gw) else {
            continue;
        };
        if is_linux_virtual_tun(iface) {
            continue;
        }
        let (addr_part, zone_opt) = match gw_raw.split_once('%') {
            Some((a, z)) => (a, Some(z)),
            None => (gw_raw, None),
        };
        if let Some(zone) = zone_opt
            && (is_linux_virtual_tun(zone) || zone != iface)
        {
            continue;
        }
        let Ok(v6) = addr_part.parse::<Ipv6Addr>() else {
            continue;
        };
        if !is_valid_ipv6_gateway_addr(v6) {
            continue;
        }
        out.push((iface.to_string(), addr_part.to_string()));
    }
    out
}

pub fn parse_linux_proc_net_route(text: &str) -> Option<(Option<String>, Option<String>)> {
    let mut best: Option<(u32, String, Option<String>)> = None;
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        if is_linux_virtual_tun(iface) {
            continue;
        }
        // Destination == 00000000 and Mask == 00000000 -> default route
        if cols[1] != "00000000" || cols[7] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        // RTF_UP = 0x0001
        if flags & 0x1 == 0 {
            continue;
        }
        let gw_u32 = u32::from_str_radix(cols[2], 16).unwrap_or(0);
        let gw_bytes = gw_u32.to_le_bytes();
        let gw_ip = Ipv4Addr::new(gw_bytes[0], gw_bytes[1], gw_bytes[2], gw_bytes[3]);
        let gw_opt = (!gw_ip.is_unspecified()).then(|| gw_ip.to_string());
        let metric = cols[6].parse::<u32>().unwrap_or(0);
        if best.as_ref().is_none_or(|(best_m, _, _)| metric < *best_m) {
            best = Some((metric, iface.to_string(), gw_opt));
        }
    }
    best.map(|(_, iface, gw)| (Some(iface), gw))
}

/// Parses `/proc/net/ipv6_route` default routes (`0000..00/00` with `RTF_UP | RTF_GATEWAY`),
/// sorted by ascending metric.
pub fn parse_linux_proc_net_ipv6_routes(text: &str) -> Vec<(u32, String, String)> {
    const ZERO_V6_HEX: &str = "00000000000000000000000000000000";
    let mut candidates: Vec<(u32, String, String)> = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let dest = cols[0];
        let dest_prefix = cols[1];
        let next_hop = cols[4];
        let metric_hex = cols[5];
        let flags_hex = cols[8];
        let iface = cols[9];

        if dest != ZERO_V6_HEX || dest_prefix != "00" || next_hop == ZERO_V6_HEX {
            continue;
        }
        if is_linux_virtual_tun(iface) {
            continue;
        }
        let flags = u32::from_str_radix(flags_hex, 16).unwrap_or(0);
        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if flags & 0x3 != 0x3 {
            continue;
        }
        let Ok(nh_u128) = u128::from_str_radix(next_hop, 16) else {
            continue;
        };
        let gw6 = Ipv6Addr::from(nh_u128);
        if !is_valid_ipv6_gateway_addr(gw6) {
            continue;
        }
        let metric = u32::from_str_radix(metric_hex, 16).unwrap_or(u32::MAX);
        candidates.push((metric, iface.to_string(), gw6.to_string()));
    }
    candidates.sort_by_key(|(metric, _, _)| *metric);
    candidates
}

/// Parses `/proc/net/ipv6_route` default route (`0000..00/00` with `RTF_UP | RTF_GATEWAY`).
pub fn parse_linux_proc_net_ipv6_route(text: &str) -> Option<(String, String)> {
    parse_linux_proc_net_ipv6_routes(text)
        .into_iter()
        .next()
        .map(|(_, iface, gw6)| (iface, gw6))
}

fn is_linux_virtual_tun(iface: &str) -> bool {
    is_virtual_or_tunnel_interface(iface)
}

/// Enumerates all running Linux user/daemon processes from `/proc/<pid>/{exe,comm}`.
pub fn list_linux_running_processes() -> Vec<RunningProcessInfo> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        if let Some(info) = resolve_linux_pid_info(pid) {
            out.push(info);
        }
    }
    out.sort_by_key(|p| p.pid);
    out
}

/// Resolves the immediate parent process (`ppid`) of `pid` on Linux via `/proc/<pid>/stat`.
pub fn lookup_linux_parent_process(pid: u32) -> Option<RunningProcessInfo> {
    if pid <= 1 {
        return None;
    }
    let stat_text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (ppid, _) = parse_linux_proc_stat_ppid_and_starttime(&stat_text)?;
    if ppid <= 1 || ppid == pid {
        return None;
    }
    resolve_linux_pid_info(ppid)
}

/// Extracts `(ppid, starttime_ticks)` from `/proc/<pid>/stat`, safely handling process `comm`
/// names containing spaces or nested parentheses via `rfind(')')`.
pub fn parse_linux_proc_stat_ppid_and_starttime(stat_text: &str) -> Option<(u32, u64)> {
    let close_paren = stat_text.rfind(')')?;
    let rest = stat_text.get(close_paren + 1..)?.trim_start();
    // Fields in `rest` start at field #3 (`state`):
    // [0]=state(#3), [1]=ppid(#4), ..., [19]=starttime(#22)
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    let starttime = fields.nth(17)?.parse::<u64>().ok()?;
    Some((ppid, starttime))
}

/// Resolves the owning process on Linux using targeted `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY`)
/// with UID-filtered `/proc/<pid>/fd` inode attribution, falling back to `PortOwnerCache` snapshots
/// over `/proc/net/{tcp,tcp6,udp,udp6}` when `NETLINK_SOCK_DIAG` is unavailable.
pub fn lookup_linux_process_by_port(local_port: u16, is_tcp: bool) -> Option<RunningProcessInfo> {
    static PORT_OWNERS: std::sync::LazyLock<crate::stack::PortOwnerCache> =
        std::sync::LazyLock::new(|| {
            crate::stack::PortOwnerCache::new(Duration::from_secs(1), Duration::from_millis(25))
        });
    let pid = PORT_OWNERS.lookup_with_targeted(
        local_port,
        is_tcp,
        |port| targeted_linux_port_owner(port, is_tcp),
        || snapshot_linux_port_owners(is_tcp),
    )?;
    resolve_linux_pid_info(pid)
}

#[cfg(target_os = "linux")]
fn targeted_linux_port_owner(local_port: u16, is_tcp: bool) -> Option<u32> {
    let proto = if is_tcp {
        libc::IPPROTO_TCP as u8
    } else {
        libc::IPPROTO_UDP as u8
    };
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        if let Some((inode, uid)) = netlink_query_socket_inode_uid(family, proto, local_port)
            && inode > 0
            && let Some(pid) = resolve_linux_inode_to_pid(inode, Some(uid))
        {
            return Some(pid);
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn targeted_linux_port_owner(_local_port: u16, _is_tcp: bool) -> Option<u32> {
    None
}

/// Issues a targeted `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY = 20`) query filtered on `idiag_sport`
/// to retrieve `(idiag_inode, idiag_uid)` in microseconds without formatting `/proc/net/{tcp,udp}*`.
#[cfg(target_os = "linux")]
fn netlink_query_socket_inode_uid(family: u8, protocol: u8, local_port: u16) -> Option<(u64, u32)> {
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLMSG_NOOP: u16 = 1;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_DUMP: u16 = 0x0300;

    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return None;
    }
    struct FdGuard(libc::c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }
    let _guard = FdGuard(fd);

    // Build 72-byte `nlmsghdr (16B) + inet_diag_req_v2 (56B)` packet
    let mut req = [0u8; 72];
    req[0..4].copy_from_slice(&72u32.to_ne_bytes()); // nlmsg_len
    req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes()); // nlmsg_type
    req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes()); // nlmsg_flags
    req[8..12].copy_from_slice(&1u32.to_ne_bytes()); // nlmsg_seq
    // inet_diag_req_v2 @ offset 16
    req[16] = family;
    req[17] = protocol;
    req[18] = 0; // idiag_ext
    req[19] = 0; // pad
    req[20..24].copy_from_slice(&0xFFFF_FFFFu32.to_ne_bytes()); // idiag_states = all
    // inet_diag_sockid @ offset 24..72:
    // idiag_sport (big-endian u16) @ 24..26
    req[24..26].copy_from_slice(&local_port.to_be_bytes());
    // idiag_cookie = [INET_DIAG_NOCOOKIE; 2] @ 64..72
    req[64..72].copy_from_slice(&[0xFF; 8]);

    let sent = unsafe { libc::send(fd, req.as_ptr().cast::<libc::c_void>(), req.len(), 0) };
    if sent != req.len() as isize {
        return None;
    }

    let mut buf = [0u8; 8192];
    let mut fallback_match: Option<(u64, u32)> = None;
    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), 0) };
        if n <= 0 {
            break;
        }
        let bytes = &buf[..n as usize];
        let mut off = 0usize;
        while off + 16 <= bytes.len() {
            let nlmsg_len =
                u32::from_ne_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
                    as usize;
            let nlmsg_type = u16::from_ne_bytes([bytes[off + 4], bytes[off + 5]]);
            if nlmsg_len < 16 || off + nlmsg_len > bytes.len() {
                return fallback_match;
            }
            match nlmsg_type {
                NLMSG_DONE => return fallback_match,
                NLMSG_ERROR => return fallback_match,
                NLMSG_NOOP => {}
                SOCK_DIAG_BY_FAMILY if nlmsg_len >= 16 + 72 => {
                    let msg = &bytes[off + 16..off + nlmsg_len];
                    let sport = u16::from_be_bytes([msg[4], msg[5]]);
                    let dport = u16::from_be_bytes([msg[6], msg[7]]);
                    if sport == local_port {
                        let uid = u32::from_ne_bytes([msg[64], msg[65], msg[66], msg[67]]);
                        let inode = u32::from_ne_bytes([msg[68], msg[69], msg[70], msg[71]]) as u64;
                        if inode > 0 {
                            if dport != 0 {
                                // Prefer connected socket over wildcard listener immediately
                                return Some((inode, uid));
                            }
                            fallback_match.get_or_insert((inode, uid));
                        }
                    }
                }
                _ => {}
            }
            // NLMSG_ALIGN(nlmsg_len) -> 4-byte boundary
            off += (nlmsg_len + 3) & !3;
        }
    }
    fallback_match
}

#[cfg(target_os = "linux")]
fn resolve_linux_inode_to_pid(target_inode: u64, hint_uid: Option<u32>) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    use std::sync::LazyLock;

    static INODE_CACHE: LazyLock<Mutex<HashMap<u64, (Instant, u32)>>> =
        LazyLock::new(|| Mutex::new(HashMap::with_capacity(512)));

    let now = Instant::now();
    if let Some((ts, pid)) = INODE_CACHE.lock().get(&target_inode).copied()
        && now.saturating_duration_since(ts) < Duration::from_secs(5)
    {
        return Some(pid);
    }

    let needle = format!("socket:[{target_inode}]");
    let entries: Vec<fs::DirEntry> = fs::read_dir("/proc").ok()?.flatten().collect();

    // Pass 1: Scan ONLY processes matching `hint_uid` (1 `stat` syscall per PID, skipping 95%+ of `/proc/<pid>/fd` scans!)
    let mut deferred_pids: Vec<(u32, std::path::PathBuf)> = Vec::new();
    for proc_entry in entries {
        let Some(pid) = proc_entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let path = proc_entry.path();
        if let Some(expected_uid) = hint_uid
            && let Ok(meta) = fs::metadata(&path)
            && meta.uid() != expected_uid
        {
            deferred_pids.push((pid, path));
            continue;
        }
        if pid_owns_socket_link(&path, &needle) {
            cache_linux_inode(&INODE_CACHE, target_inode, pid, now);
            return Some(pid);
        }
    }

    // Pass 2: Fallback in case a `setuid` / capability-dropped process changed UID after creating the socket
    for (pid, path) in deferred_pids {
        if pid_owns_socket_link(&path, &needle) {
            cache_linux_inode(&INODE_CACHE, target_inode, pid, now);
            return Some(pid);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn cache_linux_inode(
    cache: &Mutex<HashMap<u64, (Instant, u32)>>,
    inode: u64,
    pid: u32,
    now: Instant,
) {
    let mut guard = cache.lock();
    if guard.len() >= 2048 {
        guard.retain(|_, (ts, _)| now.saturating_duration_since(*ts) < Duration::from_secs(30));
        if guard.len() >= 2048 {
            guard.clear();
        }
    }
    guard.insert(inode, (now, pid));
}

#[cfg(target_os = "linux")]
fn pid_owns_socket_link(proc_path: &std::path::Path, needle: &str) -> bool {
    let Ok(fds) = fs::read_dir(proc_path.join("fd")) else {
        return false;
    };
    for fd in fds.flatten() {
        if let Ok(target) = fs::read_link(fd.path())
            && target.to_string_lossy() == needle
        {
            return true;
        }
    }
    false
}

fn snapshot_linux_port_owners(is_tcp: bool) -> Option<HashMap<u16, u32>> {
    let tables: &[&str] = if is_tcp {
        &["/proc/net/tcp", "/proc/net/tcp6"]
    } else {
        &["/proc/net/udp", "/proc/net/udp6"]
    };
    let mut inode_to_port: HashMap<u64, u16> = HashMap::with_capacity(256);
    for table in tables {
        let Ok(content) = fs::read_to_string(table) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let mut cols = line.split_whitespace();
            let _slot = cols.next();
            let Some(local_addr) = cols.next() else {
                continue;
            };
            let Some((_, port_hex)) = local_addr.rsplit_once(':') else {
                continue;
            };
            let Ok(lport) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };
            if lport == 0 {
                continue;
            }
            let Some(inode_str) = cols.nth(7) else {
                continue;
            };
            if let Ok(inode) = inode_str.parse::<u64>()
                && inode > 0
            {
                inode_to_port.insert(inode, lport);
            }
        }
    }
    if inode_to_port.is_empty() {
        return Some(HashMap::new());
    }

    let mut owners: HashMap<u16, u32> = HashMap::with_capacity(inode_to_port.len());
    for proc_entry in fs::read_dir("/proc").ok()?.flatten() {
        let pid_str = proc_entry.file_name();
        let Some(pid) = pid_str.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = fs::read_dir(proc_entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let s = target.to_string_lossy();
            if let Some(rest) = s.strip_prefix("socket:[")
                && let Some(num) = rest.strip_suffix(']')
                && let Ok(inode) = num.parse::<u64>()
                && let Some(&lport) = inode_to_port.get(&inode)
            {
                owners.insert(lport, pid);
            }
        }
    }
    Some(owners)
}

#[derive(Clone)]
struct CachedLinuxPid {
    info: RunningProcessInfo,
    starttime: Option<u64>,
    verified_at: Instant,
}

fn resolve_linux_pid_info(pid: u32) -> Option<RunningProcessInfo> {
    use std::sync::LazyLock;

    static PID_CACHE: LazyLock<Mutex<HashMap<u32, CachedLinuxPid>>> =
        LazyLock::new(|| Mutex::new(HashMap::with_capacity(256)));

    let now = Instant::now();
    let proc_dir = std::path::PathBuf::from(format!("/proc/{pid}"));
    let current_starttime = fs::read_to_string(proc_dir.join("stat"))
        .ok()
        .and_then(|s| parse_linux_proc_stat_ppid_and_starttime(&s))
        .map(|(_, st)| st);

    {
        let mut guard = PID_CACHE.lock();
        if let Some(cached) = guard.get_mut(&pid)
            && now.saturating_duration_since(cached.verified_at) < Duration::from_secs(10)
            && (current_starttime.is_none() || cached.starttime == current_starttime)
        {
            cached.verified_at = now;
            return Some(cached.info.clone());
        }
    }

    let exe = fs::read_link(proc_dir.join("exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = fs::read_to_string(proc_dir.join("comm"))
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())?;
    let info = RunningProcessInfo {
        pid,
        name,
        executable_path: exe,
        bundle_id: None,
    };

    let mut guard = PID_CACHE.lock();
    if guard.len() >= 1024 {
        guard.retain(|_, v| now.saturating_duration_since(v.verified_at) < Duration::from_secs(30));
    }
    guard.insert(
        pid,
        CachedLinuxPid {
            info: info.clone(),
            starttime: current_starttime,
            verified_at: now,
        },
    );
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_linux_dual_stack_route_command_builder_with_ipv6_gateway_and_bogon_rejection() {
        let plan = InterceptionPlan {
            mode: EngineMode::UtunSplit,
            app_rules: Vec::new(),
            app_whitelist_only: false,
            target_ports: Vec::new(),
            mixed_port: 7897,
            dns_hijack_addr: "198.18.0.1:53".to_string(),
            bypass_domains: Vec::new(),
            primary_interface: Some("eth0".to_string()),
            primary_gateway: Some("10.0.0.1".to_string()),
            primary_gateway_v6: Some("fe80::1".to_string()),
            vps_server_ips: vec![
                "203.0.113.55".to_string(),
                "2001:db8::55".to_string(),
                "127.0.0.1".to_string(),
                "198.18.0.99".to_string(),
            ],
            ..Default::default()
        };
        let cmds = LinuxTunSplitBackend::build_linux_route_commands("cftun0", &plan);
        assert!(
            cmds.iter()
                .any(|(add, _)| add.contains(&"203.0.113.55/32".to_string()))
        );
        // IPv6 VPS route MUST include `via fe80::1 dev eth0`
        assert!(cmds.iter().any(|(add, _)| {
            add.contains(&"2001:db8::55/128".to_string())
                && add.windows(2).any(|w| w[0] == "via" && w[1] == "fe80::1")
        }));
        // RFC1918 bypass routes present
        assert!(
            cmds.iter()
                .any(|(add, _)| add.contains(&"10.0.0.0/8".to_string()))
        );
        // Bogon / Fake-IP VPS addresses MUST be rejected
        assert!(
            !cmds
                .iter()
                .any(|(add, _)| add.contains(&"127.0.0.1/32".to_string()))
        );
        assert!(
            !cmds
                .iter()
                .any(|(add, _)| add.contains(&"198.18.0.99/32".to_string()))
        );
        assert!(
            cmds.iter()
                .any(|(add, _)| add.contains(&"::/1".to_string()))
        );

        let mut plan_v4_only = plan;
        plan_v4_only.primary_gateway_v6 = None;
        let cmds_v4_only =
            LinuxTunSplitBackend::build_linux_route_commands("cftun0", &plan_v4_only);
        assert!(
            !cmds_v4_only
                .iter()
                .any(|(add, _)| add.contains(&"::/1".to_string())
                    || add.contains(&"8000::/1".to_string())),
            "Linux TUN global IPv6 split routes must be omitted when primary_gateway_v6 is None"
        );
        assert!(
            !cmds_v4_only
                .iter()
                .any(|(add, _)| add.contains(&"2001:db8::55/128".to_string())),
            "Linux IPv6 VPS /128 route must be omitted when primary_gateway_v6 is None"
        );
    }

    #[test]
    fn test_parse_linux_proc_net_route_and_ipv6_route_skip_virtual_tun() {
        let sample = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
cftun0\t00000000\t010012C6\t0003\t0\t0\t1\t00000000\t0\t0\t0
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        let (iface, gw) = parse_linux_proc_net_route(sample).expect("default route");
        assert_eq!(iface.as_deref(), Some("eth0"));
        assert_eq!(gw.as_deref(), Some("192.168.1.1"));

        let sample_v6 = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fc000000000000000000000000000001 00000001 00000001 00000000 00000003 cftun0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000002 00000000 00000003 eth0
";
        let (if6, gw6) = parse_linux_proc_net_ipv6_route(sample_v6).expect("ipv6 default route");
        assert_eq!(if6, "eth0");
        assert_eq!(gw6, "fe80::1");
    }

    #[test]
    fn test_parse_linux_proc_stat_handles_parens_and_spaces_in_comm() {
        let stat_line = "4321 (Web Content (2)) S 3100 3100 3100 0 -1 4194560 120 0 1 0 14 3 0 0 20 0 8 0 987654321 12345678 1024";
        let (ppid, starttime) =
            parse_linux_proc_stat_ppid_and_starttime(stat_line).expect("parsed stat");
        assert_eq!(ppid, 3100);
        assert_eq!(starttime, 987_654_321);
    }

    #[test]
    fn test_linux_gnome_and_kde_bypass_formatters_sanitize_injection() {
        let bypass = vec![
            "*.corp.local".to_string(),
            "10.0.0.0/8".to_string(),
            "evil'; rm -rf /".to_string(),
        ];
        let gnome = LinuxSystemProxyBackend::format_gnome_ignore_hosts(&bypass);
        assert_eq!(
            gnome,
            "['localhost', '127.0.0.0/8', '::1', '*.corp.local', '10.0.0.0/8']"
        );
        let kde = LinuxSystemProxyBackend::format_kde_no_proxy(&bypass);
        assert_eq!(kde, "localhost,127.0.0.1,::1,*.corp.local,10.0.0.0/8");
    }
}
