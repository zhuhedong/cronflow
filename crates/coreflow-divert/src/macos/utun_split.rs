use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use coreflow_ir::EngineMode;
use parking_lot::{Mutex, RwLock};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use crate::macos::process::lookup_process_by_local_port;
use crate::stack::{DivertTelemetry, NetstackConfig, ProcessResolverFn, SmoltcpNetstack};
use crate::{
    DivertError, InterceptionPlan, InterceptorCapabilities, NetworkChangeEvent, ProcessFlowRouter,
    Result, TrafficInterceptor,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledRoute {
    pub dest_cidr: String,
    pub is_ipv6: bool,
    pub via_interface: Option<String>,
    pub via_gateway: Option<String>,
}

/// Plan A (macOS default): Dual-stack IPv4 + IPv6 `utun` + `smoltcp` userspace TCP/UDP data plane
/// + Darwin PCB process attribution + `IP_BOUND_IF` anti-loop direct routing.
pub struct MacUtunSplitBackend {
    lifecycle_lock: AsyncMutex<()>,
    router: Arc<ProcessFlowRouter>,
    telemetry: Arc<DivertTelemetry>,
    active_utun: Arc<Mutex<Option<String>>>,
    shared_outbound_iface: Arc<RwLock<Option<String>>>,
    bypass_pids: Arc<RwLock<HashSet<u32>>>,
    primary_gateway: Mutex<Option<String>>,
    primary_gateway_v6: Mutex<Option<String>>,
    installed_routes: Arc<Mutex<Vec<InstalledRoute>>>,
    vps_targets: Mutex<Vec<String>>,
    worker_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    stopping: Arc<AtomicBool>,
}

impl Default for MacUtunSplitBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MacUtunSplitBackend {
    pub fn new() -> Self {
        let mut initial_bypass = HashSet::new();
        initial_bypass.insert(std::process::id());
        Self {
            lifecycle_lock: AsyncMutex::new(()),
            router: Arc::new(ProcessFlowRouter::new()),
            telemetry: DivertTelemetry::new(),
            active_utun: Arc::new(Mutex::new(None)),
            shared_outbound_iface: Arc::new(RwLock::new(None)),
            bypass_pids: Arc::new(RwLock::new(initial_bypass)),
            primary_gateway: Mutex::new(None),
            primary_gateway_v6: Mutex::new(None),
            installed_routes: Arc::new(Mutex::new(Vec::new())),
            vps_targets: Mutex::new(Vec::new()),
            worker_tasks: Mutex::new(Vec::new()),
            stopping: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn active_utun_name(&self) -> Option<String> {
        self.active_utun.lock().clone()
    }

    pub fn router(&self) -> Arc<ProcessFlowRouter> {
        Arc::clone(&self.router)
    }

    pub fn telemetry(&self) -> Arc<DivertTelemetry> {
        Arc::clone(&self.telemetry)
    }

    fn update_bypass_pids(&self, extra_pids: &[u32]) {
        let mut set = self.bypass_pids.write();
        set.clear();
        set.insert(std::process::id());
        for &pid in extra_pids {
            if pid > 0 {
                set.insert(pid);
            }
        }
    }

    /// Computes the ordered dual-stack (IPv4 + IPv6) macOS split-route table before applying it.
    pub fn compute_dual_stack_routes(
        utun_name: &str,
        plan: &InterceptionPlan,
    ) -> Vec<InstalledRoute> {
        let mut v4_set = HashSet::new();
        let mut v6_set = HashSet::new();
        let mut v4_ordered = Vec::new();
        let mut v6_ordered = Vec::new();
        let mut seen_hosts = HashSet::new();
        for host in &plan.vps_server_ips {
            let trimmed = host.trim();
            if trimmed.is_empty() || !seen_hosts.insert(trimmed.to_string()) {
                continue;
            }
            let (v4_list, v6_list) = resolve_host_ips(trimmed);
            for ip in v4_list {
                if v4_set.insert(ip) {
                    v4_ordered.push(ip);
                }
            }
            for ip in v6_list {
                if v6_set.insert(ip) {
                    v6_ordered.push(ip);
                }
            }
        }
        Self::compute_dual_stack_routes_with_resolved(utun_name, plan, &v4_ordered, &v6_ordered)
    }

    /// Deterministic route table builder taking already-resolved VPS IPv4/IPv6 addresses.
    pub fn compute_dual_stack_routes_with_resolved(
        utun_name: &str,
        plan: &InterceptionPlan,
        resolved_vps_v4: &[Ipv4Addr],
        resolved_vps_v6: &[Ipv6Addr],
    ) -> Vec<InstalledRoute> {
        let mut routes = Vec::new();

        // 1. Preserve physical gateway bypass routes for RFC1918 LAN IPv4 subnets
        if let Some(gw) = &plan.primary_gateway {
            for cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
                routes.push(InstalledRoute {
                    dest_cidr: cidr.to_string(),
                    is_ipv6: false,
                    via_interface: None,
                    via_gateway: Some(gw.clone()),
                });
            }
        }

        // IPv4 link-local (`169.254.0.0/16`) is on-link and must route via physical interface, NOT gateway.
        if let Some(phys_iface) = &plan.primary_interface {
            routes.push(InstalledRoute {
                dest_cidr: "169.254.0.0/16".to_string(),
                is_ipv6: false,
                via_interface: Some(phys_iface.clone()),
                via_gateway: None,
            });
        }

        // 2. Deduplicated VPS server bypass routes
        if let Some(gw) = &plan.primary_gateway {
            let mut seen = HashSet::new();
            for &v4 in resolved_vps_v4 {
                if seen.insert(v4) {
                    routes.push(InstalledRoute {
                        dest_cidr: format!("{v4}/32"),
                        is_ipv6: false,
                        via_interface: None,
                        via_gateway: Some(gw.clone()),
                    });
                }
            }
        }

        // Off-link global IPv6 VPS endpoints MUST route via an IPv6 gateway (never a bare `-interface`
        // route on Ethernet, which breaks NDP resolution).
        if let Some(gw6) = &plan.primary_gateway_v6 {
            let mut seen = HashSet::new();
            for &v6 in resolved_vps_v6 {
                if seen.insert(v6) {
                    routes.push(InstalledRoute {
                        dest_cidr: format!("{v6}/128"),
                        is_ipv6: true,
                        via_interface: None,
                        via_gateway: Some(gw6.clone()),
                    });
                }
            }
        } else if !resolved_vps_v6.is_empty() {
            tracing::debug!(
                "跳过 {} 个 IPv6 VPS /128 绕过路由：未检测到默认 IPv6 网关",
                resolved_vps_v6.len()
            );
        }

        // Preserve IPv6 link-local bypass on primary physical interface
        if let Some(phys_iface) = &plan.primary_interface {
            routes.push(InstalledRoute {
                dest_cidr: "fe80::/10".to_string(),
                is_ipv6: true,
                via_interface: Some(phys_iface.clone()),
                via_gateway: None,
            });
        }

        // 3. Capture global IPv4 (`0.0.0.0/1`, `128.0.0.0/1`) and IPv6 (`::/1`, `8000::/1`) via utun
        for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
            routes.push(InstalledRoute {
                dest_cidr: cidr.to_string(),
                is_ipv6: false,
                via_interface: Some(utun_name.to_string()),
                via_gateway: None,
            });
        }
        for cidr6 in ["::/1", "8000::/1"] {
            routes.push(InstalledRoute {
                dest_cidr: cidr6.to_string(),
                is_ipv6: true,
                via_interface: Some(utun_name.to_string()),
                via_gateway: None,
            });
        }

        routes
    }

    fn install_macos_split_routes_sync(
        planned: Vec<InstalledRoute>,
        utun_name: &str,
    ) -> Result<Vec<InstalledRoute>> {
        #[cfg(target_os = "macos")]
        {
            let mut applied = Vec::with_capacity(planned.len());
            for r in planned {
                let is_critical = (!r.is_ipv6 && r.dest_cidr.ends_with("/32"))
                    || (r.via_interface.as_deref() == Some(utun_name)
                        && (r.dest_cidr == "0.0.0.0/1" || r.dest_cidr == "128.0.0.0/1"));
                let ok = match (&r.via_interface, &r.via_gateway) {
                    (Some(iface), _) => add_or_replace_interface_route(&r.dest_cidr, iface, r.is_ipv6),
                    (None, Some(gw)) => add_or_replace_gateway_route(&r.dest_cidr, gw, r.is_ipv6),
                    _ => false,
                };
                if ok {
                    applied.push(r);
                } else if is_critical {
                    let failed_cidr = r.dest_cidr.clone();
                    teardown_routes_list(applied);
                    return Err(DivertError::NetworkConfig(format!(
                        "安装关键 macOS utun 路由失败 ({failed_cidr})，已自动回滚已写入路由"
                    )));
                } else {
                    tracing::warn!("安装非关键路由失败 ({}): 继续", r.dest_cidr);
                }
            }
            Ok(applied)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (planned, utun_name);
            Ok(Vec::new())
        }
    }

    async fn stop_unlocked(&self) -> Result<()> {
        self.stopping.store(true, Ordering::SeqCst);
        let tasks = std::mem::take(&mut *self.worker_tasks.lock());
        for handle in tasks {
            handle.abort();
            let _ = handle.await;
        }
        let routes = std::mem::take(&mut *self.installed_routes.lock());
        let _ = tokio::task::spawn_blocking(move || teardown_routes_list(routes)).await;
        self.telemetry.clear();
        *self.active_utun.lock() = None;
        Ok(())
    }
}

fn teardown_routes_list(routes: Vec<InstalledRoute>) {
    #[cfg(target_os = "macos")]
    {
        for r in routes.into_iter().rev() {
            let family = if r.is_ipv6 { "-inet6" } else { "-inet" };
            if let Some(iface) = r.via_interface {
                let _ = Command::new("/sbin/route")
                    .args(["-n", "delete", family, "-net", &r.dest_cidr, "-interface", &iface])
                    .status();
            } else if let Some(gw) = r.via_gateway {
                let _ = Command::new("/sbin/route")
                    .args(["-n", "delete", family, "-net", &r.dest_cidr, &gw])
                    .status();
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = routes;
}

#[cfg(target_os = "macos")]
fn record_installed_route(routes: &Mutex<Vec<InstalledRoute>>, route: InstalledRoute) {
    let mut guard = routes.lock();
    if let Some(existing) = guard
        .iter_mut()
        .find(|r| r.dest_cidr == route.dest_cidr && r.is_ipv6 == route.is_ipv6)
    {
        *existing = route;
    } else {
        guard.push(route);
    }
}

#[async_trait]
impl TrafficInterceptor for MacUtunSplitBackend {
    fn capabilities(&self) -> InterceptorCapabilities {
        InterceptorCapabilities {
            mode: EngineMode::UtunSplit,
            requires_root: true,
            supports_bundle_id: true,
            supports_process_matching: true,
            creates_virtual_nic: true,
            description:
                "方案 A · macOS 双栈 (IPv4/IPv6) utun + smoltcp 流重组 + Darwin 进程归属 + IP_BOUND_IF 防环路"
                    .to_string(),
        }
    }

    async fn start(&self, mut plan: InterceptionPlan) -> Result<()> {
        let _guard = self.lifecycle_lock.lock().await;

        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            return Err(DivertError::PrivilegeRequired(
                "创建 macOS utun 虚拟网卡需要 root 权限（可在设置中一键弹窗授权安装守护服务）"
                    .to_string(),
            ));
        }

        self.stop_unlocked().await?;
        self.stopping.store(false, Ordering::SeqCst);

        if plan.primary_gateway_v6.is_none() {
            plan.primary_gateway_v6 = tokio::task::spawn_blocking(detect_primary_ipv6_gateway)
                .await
                .ok()
                .flatten();
        }

        self.router.update_plan(&plan);
        self.update_bypass_pids(&plan.bypass_pids);
        *self.vps_targets.lock() = plan.vps_server_ips.clone();
        *self.primary_gateway.lock() = plan.primary_gateway.clone();
        *self.primary_gateway_v6.lock() = plan.primary_gateway_v6.clone();

        // Resolve VPS hostnames concurrently with timeout before installing routes.
        let (resolved_v4, resolved_v6) = resolve_host_ips_batch(&plan.vps_server_ips).await;

        let dev = Arc::new(
            tun_rs::DeviceBuilder::new()
                .ipv4(Ipv4Addr::new(198, 18, 0, 1), 15, None)
                .ipv6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1), 18)
                .mtu(1500)
                .build_async()
                .map_err(|e| DivertError::NetworkConfig(format!("创建 macOS utun 设备失败: {e}")))?,
        );

        let utun_name = dev
            .name()
            .unwrap_or_else(|_| "utun_coreflow".to_string());
        *self.shared_outbound_iface.write() = plan.primary_interface.clone();

        let planned = Self::compute_dual_stack_routes_with_resolved(
            &utun_name,
            &plan,
            &resolved_v4,
            &resolved_v6,
        );
        let utun_for_install = utun_name.clone();
        let applied = tokio::task::spawn_blocking(move || {
            Self::install_macos_split_routes_sync(planned, &utun_for_install)
        })
        .await
        .map_err(|e| DivertError::NetworkConfig(format!("路由安装任务异常终止: {e}")))??;

        *self.installed_routes.lock() = applied;
        *self.active_utun.lock() = Some(utun_name.clone());
        tracing::info!(
            "MacUtunSplitBackend started on {utun_name} with dual-stack IPv4/IPv6 smoltcp netstack"
        );

        let dns_hijack_addr: Option<SocketAddr> = plan.dns_hijack_addr.parse().ok();
        let netstack_cfg = NetstackConfig {
            mtu: 1500,
            outbound_interface: plan.primary_interface.clone(),
            shared_outbound_interface: Some(Arc::clone(&self.shared_outbound_iface)),
            dns_hijack_addr,
            bypass_pids: Some(Arc::clone(&self.bypass_pids)),
        };
        let resolver: ProcessResolverFn =
            Arc::new(lookup_process_by_local_port);

        let netstack = SmoltcpNetstack::new(
            netstack_cfg,
            Arc::clone(&self.router),
            resolver,
            Arc::clone(&self.telemetry),
        );

        // Decoupled full-duplex RX and TX tasks so `dev.recv` and `dev.send` NEVER block each other!
        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(4096);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(4096);

        let stack_task = tokio::spawn(async move {
            netstack.run_loop(inbound_rx, outbound_tx).await;
        });

        let dev_rx = Arc::clone(&dev);
        let routes_on_error = Arc::clone(&self.installed_routes);
        let active_utun_on_error = Arc::clone(&self.active_utun);
        let stopping_flag = Arc::clone(&self.stopping);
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
                    Err(err) => {
                        tracing::warn!("utun recv loop exited unexpectedly: {err}");
                        if !stopping_flag.load(Ordering::SeqCst) {
                            let routes = std::mem::take(&mut *routes_on_error.lock());
                            *active_utun_on_error.lock() = None;
                            let _ = tokio::task::spawn_blocking(move || teardown_routes_list(routes)).await;
                        }
                        break;
                    }
                }
            }
        });

        let dev_tx = Arc::clone(&dev);
        let tx_task = tokio::spawn(async move {
            while let Some(pkt) = outbound_rx.recv().await {
                if let Err(err) = dev_tx.send(&pkt).await {
                    tracing::debug!("utun send packet failed: {err}");
                }
            }
        });

        *self.worker_tasks.lock() = vec![rx_task, tx_task, stack_task];
        Ok(())
    }

    async fn reload_rules(&self, plan: InterceptionPlan) -> Result<()> {
        let _guard = self.lifecycle_lock.lock().await;

        if plan.primary_interface.is_some() {
            *self.shared_outbound_iface.write() = plan.primary_interface.clone();
        }
        if plan.primary_gateway.is_some() {
            *self.primary_gateway.lock() = plan.primary_gateway.clone();
        }
        if plan.primary_gateway_v6.is_some() {
            *self.primary_gateway_v6.lock() = plan.primary_gateway_v6.clone();
        }
        self.update_bypass_pids(&plan.bypass_pids);
        *self.vps_targets.lock() = plan.vps_server_ips.clone();
        self.router.update_plan(&plan);

        // Reconcile any newly added VPS bypass routes if utun is currently active.
        #[cfg(target_os = "macos")]
        if self.active_utun.lock().is_some() {
            let gw4 = self.primary_gateway.lock().clone();
            let gw6 = self.primary_gateway_v6.lock().clone();
            let (v4s, v6s) = resolve_host_ips_batch(&plan.vps_server_ips).await;
            let routes_arc = Arc::clone(&self.installed_routes);
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(gw) = gw4 {
                    for v4 in v4s {
                        let cidr = format!("{v4}/32");
                        if add_or_replace_gateway_route(&cidr, &gw, false) {
                            record_installed_route(
                                &routes_arc,
                                InstalledRoute {
                                    dest_cidr: cidr,
                                    is_ipv6: false,
                                    via_interface: None,
                                    via_gateway: Some(gw.clone()),
                                },
                            );
                        }
                    }
                }
                if let Some(gw6) = gw6 {
                    for v6 in v6s {
                        let cidr = format!("{v6}/128");
                        if add_or_replace_gateway_route(&cidr, &gw6, true) {
                            record_installed_route(
                                &routes_arc,
                                InstalledRoute {
                                    dest_cidr: cidr,
                                    is_ipv6: true,
                                    via_interface: None,
                                    via_gateway: Some(gw6.clone()),
                                },
                            );
                        }
                    }
                }
            })
            .await;
        }
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        let _guard = self.lifecycle_lock.lock().await;
        self.stop_unlocked().await
    }

    async fn on_network_change(&self, event: NetworkChangeEvent) -> Result<()> {
        let _guard = self.lifecycle_lock.lock().await;

        tracing::info!(
            "MacUtunSplitBackend reconciling network change: iface={:?}, gw={:?}, reason={}",
            event.new_interface,
            event.new_gateway,
            event.reason
        );
        if event.new_interface.is_some() {
            *self.shared_outbound_iface.write() = event.new_interface.clone();
        }
        if event.new_gateway.is_some() {
            *self.primary_gateway.lock() = event.new_gateway.clone();
        }

        #[cfg(target_os = "macos")]
        {
            if self.active_utun.lock().is_none() {
                return Ok(());
            }
            let gw6 = tokio::task::spawn_blocking(detect_primary_ipv6_gateway)
                .await
                .ok()
                .flatten();
            if gw6.is_some() {
                *self.primary_gateway_v6.lock() = gw6.clone();
            }
            let vps_list = self.vps_targets.lock().clone();
            let (v4_list, v6_list) = resolve_host_ips_batch(&vps_list).await;
            let routes_arc = Arc::clone(&self.installed_routes);
            let new_gw = event.new_gateway.clone();
            let new_iface = event.new_interface.clone();
            let effective_gw6 = gw6.or_else(|| self.primary_gateway_v6.lock().clone());

            let _ = tokio::task::spawn_blocking(move || {
                if let Some(gw) = &new_gw {
                    for lan_cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
                        if update_or_replace_v4_route(lan_cidr, gw) {
                            record_installed_route(
                                &routes_arc,
                                InstalledRoute {
                                    dest_cidr: lan_cidr.to_string(),
                                    is_ipv6: false,
                                    via_interface: None,
                                    via_gateway: Some(gw.clone()),
                                },
                            );
                        }
                    }
                    for v4 in v4_list {
                        let cidr = format!("{v4}/32");
                        if update_or_replace_v4_route(&cidr, gw) {
                            record_installed_route(
                                &routes_arc,
                                InstalledRoute {
                                    dest_cidr: cidr,
                                    is_ipv6: false,
                                    via_interface: None,
                                    via_gateway: Some(gw.clone()),
                                },
                            );
                        }
                    }
                }
                if let Some(iface) = &new_iface {
                    if update_or_replace_interface_route("169.254.0.0/16", iface, false) {
                        record_installed_route(
                            &routes_arc,
                            InstalledRoute {
                                dest_cidr: "169.254.0.0/16".to_string(),
                                is_ipv6: false,
                                via_interface: Some(iface.clone()),
                                via_gateway: None,
                            },
                        );
                    }
                    if update_or_replace_interface_route("fe80::/10", iface, true) {
                        record_installed_route(
                            &routes_arc,
                            InstalledRoute {
                                dest_cidr: "fe80::/10".to_string(),
                                is_ipv6: true,
                                via_interface: Some(iface.clone()),
                                via_gateway: None,
                            },
                        );
                    }
                }
                if let Some(gw6) = &effective_gw6 {
                    for v6 in v6_list {
                        let cidr = format!("{v6}/128");
                        if update_or_replace_v6_gateway_route(&cidr, gw6) {
                            record_installed_route(
                                &routes_arc,
                                InstalledRoute {
                                    dest_cidr: cidr,
                                    is_ipv6: true,
                                    via_interface: None,
                                    via_gateway: Some(gw6.clone()),
                                },
                            );
                        }
                    }
                }
            })
            .await;
        }
        Ok(())
    }
}

/// Detects the current macOS default IPv6 gateway via `/sbin/route -n get -inet6 default`.
pub fn detect_primary_ipv6_gateway() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/sbin/route")
            .args(["-n", "get", "-inet6", "default"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(gw) = trimmed.strip_prefix("gateway:") {
                let gw = gw.trim();
                if gw.is_empty() || gw.starts_with("link#") {
                    return None;
                }
                // Strip optional zone ID (`%en0`) only for validation, preserve original for `route`
                let addr_part = gw.split('%').next().unwrap_or(gw);
                if addr_part.parse::<Ipv6Addr>().is_ok() {
                    return Some(gw.to_string());
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(target_os = "macos")]
fn update_or_replace_v4_route(cidr: &str, gw: &str) -> bool {
    let changed = Command::new("/sbin/route")
        .args(["-n", "change", "-inet", "-net", cidr, gw])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if changed {
        return true;
    }
    let _ = Command::new("/sbin/route")
        .args(["-n", "delete", "-inet", "-net", cidr])
        .status();
    add_gateway_route(cidr, gw, false)
}

#[cfg(target_os = "macos")]
fn update_or_replace_v6_gateway_route(cidr: &str, gw6: &str) -> bool {
    let changed = Command::new("/sbin/route")
        .args(["-n", "change", "-inet6", "-net", cidr, gw6])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if changed {
        return true;
    }
    let _ = Command::new("/sbin/route")
        .args(["-n", "delete", "-inet6", "-net", cidr])
        .status();
    add_gateway_route(cidr, gw6, true)
}

#[cfg(target_os = "macos")]
fn update_or_replace_interface_route(cidr: &str, iface: &str, is_ipv6: bool) -> bool {
    let family = if is_ipv6 { "-inet6" } else { "-inet" };
    let changed = Command::new("/sbin/route")
        .args(["-n", "change", family, "-net", cidr, "-interface", iface])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if changed {
        return true;
    }
    let _ = Command::new("/sbin/route")
        .args(["-n", "delete", family, "-net", cidr])
        .status();
    add_interface_route(cidr, iface, is_ipv6)
}

#[cfg(target_os = "macos")]
fn add_or_replace_interface_route(cidr: &str, iface: &str, is_ipv6: bool) -> bool {
    if add_interface_route(cidr, iface, is_ipv6) {
        return true;
    }
    update_or_replace_interface_route(cidr, iface, is_ipv6)
}

#[cfg(target_os = "macos")]
fn add_or_replace_gateway_route(cidr: &str, gw: &str, is_ipv6: bool) -> bool {
    if add_gateway_route(cidr, gw, is_ipv6) {
        return true;
    }
    if is_ipv6 {
        update_or_replace_v6_gateway_route(cidr, gw)
    } else {
        update_or_replace_v4_route(cidr, gw)
    }
}

#[cfg(target_os = "macos")]
fn add_interface_route(cidr: &str, iface: &str, is_ipv6: bool) -> bool {
    let family = if is_ipv6 { "-inet6" } else { "-inet" };
    Command::new("/sbin/route")
        .args(["-n", "add", family, "-net", cidr, "-interface", iface])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn add_gateway_route(cidr: &str, gw: &str, is_ipv6: bool) -> bool {
    let family = if is_ipv6 { "-inet6" } else { "-inet" };
    Command::new("/sbin/route")
        .args(["-n", "add", family, "-net", cidr, gw])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Concurrently resolves a deduplicated list of VPS hostnames/IPs off the async executor,
/// bounding each DNS lookup to 3 seconds so unreachable hosts cannot stall startup/reconcile.
pub async fn resolve_host_ips_batch(hosts: &[String]) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut v4_set = HashSet::new();
    let mut v6_set = HashSet::new();
    let mut v4_out = Vec::new();
    let mut v6_out = Vec::new();
    let mut dns_hosts = Vec::new();
    let mut seen_hosts = HashSet::new();

    for host in hosts {
        let clean = host.trim().trim_matches(|c| c == '[' || c == ']');
        if clean.is_empty() || !seen_hosts.insert(clean.to_string()) {
            continue;
        }
        if let Ok(ip) = clean.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    if v4_set.insert(v4) {
                        v4_out.push(v4);
                    }
                }
                IpAddr::V6(v6) => {
                    if v6_set.insert(v6) {
                        v6_out.push(v6);
                    }
                }
            }
        } else {
            dns_hosts.push(clean.to_string());
        }
    }

    let mut join_set = tokio::task::JoinSet::new();
    for host in dns_hosts {
        join_set.spawn(async move {
            match tokio::time::timeout(
                Duration::from_secs(3),
                tokio::task::spawn_blocking(move || resolve_host_ips(&host)),
            )
            .await
            {
                Ok(Ok(res)) => res,
                _ => (Vec::new(), Vec::new()),
            }
        });
    }

    while let Some(res) = join_set.join_next().await {
        if let Ok((v4s, v6s)) = res {
            for ip in v4s {
                if v4_set.insert(ip) {
                    v4_out.push(ip);
                }
            }
            for ip in v6s {
                if v6_set.insert(ip) {
                    v6_out.push(ip);
                }
            }
        }
    }

    (v4_out, v6_out)
}

pub fn resolve_host_ips(host: &str) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let clean = host.trim().trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => (vec![v4], Vec::new()),
            IpAddr::V6(v6) => (Vec::new(), vec![v6]),
        };
    }
    let mut v4s = Vec::new();
    let mut v6s = Vec::new();
    if let Ok(addrs) = (clean, 443u16).to_socket_addrs() {
        for addr in addrs {
            match addr.ip() {
                IpAddr::V4(v4) => {
                    if !v4s.contains(&v4) {
                        v4s.push(v4);
                    }
                }
                IpAddr::V6(v6) => {
                    if !v6s.contains(&v6) {
                        v6s.push(v6);
                    }
                }
            }
        }
    }
    (v4s, v6s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dual_stack_route_computation_includes_ipv4_and_ipv6() {
        let plan = InterceptionPlan {
            mode: EngineMode::UtunSplit,
            app_rules: Vec::new(),
            app_whitelist_only: false,
            target_ports: Vec::new(),
            mixed_port: 7897,
            dns_hijack_addr: "198.18.0.1:53".to_string(),
            bypass_domains: Vec::new(),
            primary_interface: Some("en0".to_string()),
            primary_gateway: Some("192.168.1.1".to_string()),
            primary_gateway_v6: Some("fe80::1%en0".to_string()),
            vps_server_ips: vec![
                "203.0.113.9".to_string(),
                "203.0.113.9".to_string(),
                "2001:db8::99".to_string(),
            ],
            ..Default::default()
        };
        let routes = MacUtunSplitBackend::compute_dual_stack_routes("utun88", &plan);
        assert_eq!(
            routes
                .iter()
                .filter(|r| r.dest_cidr == "203.0.113.9/32" && !r.is_ipv6)
                .count(),
            1,
            "duplicate VPS IPv4 must be deduplicated"
        );
        assert!(routes.iter().any(|r| {
            r.dest_cidr == "169.254.0.0/16"
                && !r.is_ipv6
                && r.via_interface.as_deref() == Some("en0")
                && r.via_gateway.is_none()
        }));
        assert!(routes.iter().any(|r| {
            r.dest_cidr == "2001:db8::99/128"
                && r.is_ipv6
                && r.via_gateway.as_deref() == Some("fe80::1%en0")
                && r.via_interface.is_none()
        }));
        assert!(routes.iter().any(|r| r.dest_cidr == "0.0.0.0/1" && !r.is_ipv6));
        assert!(routes.iter().any(|r| r.dest_cidr == "::/1" && r.is_ipv6));
        assert!(routes.iter().any(|r| r.dest_cidr == "8000::/1" && r.is_ipv6));

        // Without an IPv6 gateway, never emit a bare `-interface` route for global IPv6 VPS endpoints
        let mut plan_no_v6_gw = plan;
        plan_no_v6_gw.primary_gateway_v6 = None;
        let routes_no_v6 = MacUtunSplitBackend::compute_dual_stack_routes("utun88", &plan_no_v6_gw);
        assert!(
            !routes_no_v6.iter().any(|r| r.dest_cidr == "2001:db8::99/128"),
            "global IPv6 VPS route must not fall back to bare -interface without IPv6 gateway"
        );
    }
}
