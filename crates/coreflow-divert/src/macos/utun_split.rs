use std::collections::{HashMap, HashSet};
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
#[cfg(target_os = "macos")]
use crate::macos::system_proxy::MacSystemProxyBackend;
use crate::macos::system_proxy::PreApplyServiceHook;
use crate::stack::{
    DivertTelemetry, NetstackConfig, NetstackControl, ProcessResolverFn, SmoltcpNetstack,
    is_routable_public_vps_ip, is_valid_ipv6_gateway_addr, is_virtual_or_tunnel_interface,
};
pub use crate::traits::InstalledRoute;
use crate::{
    DivertError, InterceptionPlan, InterceptorCapabilities, NetworkChangeEvent, ProcessFlowRouter,
    Result, TrafficInterceptor,
};

/// Virtual peer IP inside `198.18.0.0/15` (distinct from the host's own local `utun` interface IP
/// `198.18.0.1`, which XNU delivers via `lo0` instead of emitting into the `utun` file descriptor!).
/// Pointing macOS Network Service DNS at `198.18.0.2` forces `mDNSResponder` queries into `utun`
/// even when the user's LAN router DHCP DNS is an RFC1918 address (`192.168.1.1`).
#[cfg(target_os = "macos")]
const UTUN_DNS_SENTINEL_IP: &str = "198.18.0.2";

/// Plan A (macOS default): Dual-stack IPv4 + IPv6 `utun` + `smoltcp` userspace TCP/UDP data plane
/// + Darwin PCB process attribution + `IP_BOUND_IF` anti-loop direct routing.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub struct MacUtunSplitBackend {
    lifecycle_lock: AsyncMutex<()>,
    router: Arc<ProcessFlowRouter>,
    telemetry: Arc<DivertTelemetry>,
    active_utun: Arc<Mutex<Option<String>>>,
    shared_outbound_iface: Arc<RwLock<Option<String>>>,
    shared_dns_hijack_addr: Arc<RwLock<Option<SocketAddr>>>,
    bypass_pids: Arc<RwLock<HashSet<u32>>>,
    primary_gateway: Mutex<Option<String>>,
    primary_gateway_v6: Mutex<Option<String>>,
    installed_routes: Arc<Mutex<Vec<InstalledRoute>>>,
    vps_targets: Mutex<Vec<String>>,
    netstack_control: Mutex<Option<NetstackControl>>,
    /// Saved original per-service DNS servers (`empty == DHCP Empty`) before pointing at `198.18.0.2`.
    hijacked_dns_services: Arc<Mutex<HashMap<String, Vec<String>>>>,
    pre_apply_hook: Mutex<Option<PreApplyServiceHook>>,
    newly_attached: Mutex<Vec<String>>,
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
            shared_dns_hijack_addr: Arc::new(RwLock::new(None)),
            bypass_pids: Arc::new(RwLock::new(initial_bypass)),
            primary_gateway: Mutex::new(None),
            primary_gateway_v6: Mutex::new(None),
            installed_routes: Arc::new(Mutex::new(Vec::new())),
            vps_targets: Mutex::new(Vec::new()),
            netstack_control: Mutex::new(None),
            hijacked_dns_services: Arc::new(Mutex::new(HashMap::new())),
            pre_apply_hook: Mutex::new(None),
            newly_attached: Mutex::new(Vec::new()),
            worker_tasks: Mutex::new(Vec::new()),
            stopping: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_pre_apply_hook(&self, hook: PreApplyServiceHook) {
        *self.pre_apply_hook.lock() = Some(hook);
    }

    pub fn active_utun_name(&self) -> Option<String> {
        self.active_utun.lock().clone()
    }

    pub fn installed_routes_snapshot(&self) -> Vec<InstalledRoute> {
        self.installed_routes.lock().clone()
    }

    pub fn netstack_control(&self) -> Option<NetstackControl> {
        self.netstack_control.lock().clone()
    }

    pub fn router(&self) -> Arc<ProcessFlowRouter> {
        Arc::clone(&self.router)
    }

    pub fn telemetry(&self) -> Arc<DivertTelemetry> {
        Arc::clone(&self.telemetry)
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
                if is_routable_public_vps_ip(IpAddr::V4(ip)) && v4_set.insert(ip) {
                    v4_ordered.push(ip);
                }
            }
            for ip in v6_list {
                if is_routable_public_vps_ip(IpAddr::V6(ip)) && v6_set.insert(ip) {
                    v6_ordered.push(ip);
                }
            }
        }
        Self::compute_dual_stack_routes_with_resolved(utun_name, plan, &v4_ordered, &v6_ordered)
    }

    /// Deterministic route table builder taking already-resolved VPS IPv4/IPv6 addresses.
    /// Strictly filters out loopback, unspecified, multicast, link-local, RFC1918, ULA, and TUN/Fake-IP ranges.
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

        // 2. Deduplicated public unicast VPS server bypass routes
        if let Some(gw) = &plan.primary_gateway {
            let mut seen = HashSet::new();
            for &v4 in resolved_vps_v4 {
                if is_routable_public_vps_ip(IpAddr::V4(v4)) && seen.insert(v4) {
                    routes.push(InstalledRoute {
                        dest_cidr: format!("{v4}/32"),
                        is_ipv6: false,
                        via_interface: None,
                        via_gateway: Some(gw.clone()),
                    });
                }
            }
        }

        let gw6 = plan
            .primary_gateway_v6
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // Off-link global IPv6 VPS endpoints MUST route via an IPv6 gateway (never a bare `-interface`
        // route on Ethernet, which breaks NDP resolution).
        if let Some(gw6) = gw6 {
            let mut seen = HashSet::new();
            for &v6 in resolved_vps_v6 {
                if is_routable_public_vps_ip(IpAddr::V6(v6)) && seen.insert(v6) {
                    routes.push(InstalledRoute {
                        dest_cidr: format!("{v6}/128"),
                        is_ipv6: true,
                        via_interface: None,
                        via_gateway: Some(gw6.to_string()),
                    });
                }
            }
        } else if !resolved_vps_v6.is_empty() {
            tracing::debug!(
                "Skipping {} IPv6 VPS /128 bypass routes: no default IPv6 gateway",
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

        // 3. Capture global IPv4 (`0.0.0.0/1`, `128.0.0.0/1`) via utun; only capture global IPv6
        // (`::/1`, `8000::/1`) when the physical host actually has a usable IPv6 gateway (`gw6.is_some()`).
        for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
            routes.push(InstalledRoute {
                dest_cidr: cidr.to_string(),
                is_ipv6: false,
                via_interface: Some(utun_name.to_string()),
                via_gateway: None,
            });
        }
        if gw6.is_some() {
            for cidr6 in ["::/1", "8000::/1"] {
                routes.push(InstalledRoute {
                    dest_cidr: cidr6.to_string(),
                    is_ipv6: true,
                    via_interface: Some(utun_name.to_string()),
                    via_gateway: None,
                });
            }
        }

        routes
    }

    fn install_macos_split_routes_sync(
        planned: Vec<InstalledRoute>,
        utun_name: &str,
        critical_v4_cidrs: &HashSet<String>,
    ) -> Result<Vec<InstalledRoute>> {
        #[cfg(target_os = "macos")]
        {
            let mut applied = Vec::with_capacity(planned.len());
            for r in planned {
                // Only `utun` global split routes (`0.0.0.0/1`, `128.0.0.0/1`) and explicitly marked
                // primary outbound `/32` routes are fatal; secondary subscription nodes warn cleanly.
                let is_critical = (r.via_interface.as_deref() == Some(utun_name)
                    && (r.dest_cidr == "0.0.0.0/1" || r.dest_cidr == "128.0.0.0/1"))
                    || (!r.is_ipv6 && critical_v4_cidrs.contains(&r.dest_cidr));
                let ok = match (&r.via_interface, &r.via_gateway) {
                    (Some(iface), _) => {
                        add_or_replace_interface_route(&r.dest_cidr, iface, r.is_ipv6)
                    }
                    (None, Some(gw)) => add_or_replace_gateway_route(&r.dest_cidr, gw, r.is_ipv6),
                    _ => false,
                };
                if ok {
                    applied.push(r);
                } else if is_critical {
                    let failed_cidr = r.dest_cidr.clone();
                    teardown_routes_list(applied);
                    return Err(DivertError::NetworkConfig(coreflow_ir::trf!(
                        "安装关键 macOS utun 路由失败 ({failed_cidr})，已自动回滚已写入路由",
                        "Failed to install critical macOS utun route ({failed_cidr}); installed routes were rolled back"
                    )));
                } else {
                    tracing::warn!(
                        "Installing a secondary bypass route failed ({}); continuing",
                        r.dest_cidr
                    );
                }
            }
            Ok(applied)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (planned, utun_name, critical_v4_cidrs);
            Ok(Vec::new())
        }
    }

    async fn stop_unlocked(&self) -> Result<()> {
        self.stopping.store(true, Ordering::SeqCst);
        *self.netstack_control.lock() = None;
        self.newly_attached.lock().clear();
        let tasks = std::mem::take(&mut *self.worker_tasks.lock());
        for handle in tasks {
            handle.abort();
            let _ = handle.await;
        }
        let routes = std::mem::take(&mut *self.installed_routes.lock());
        let saved_dns = std::mem::take(&mut *self.hijacked_dns_services.lock());
        let _ = tokio::task::spawn_blocking(move || {
            teardown_routes_list(routes);
            #[cfg(target_os = "macos")]
            restore_utun_service_dns(saved_dns);
            #[cfg(not(target_os = "macos"))]
            let _ = saved_dns;
        })
        .await;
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
                    .args([
                        "-n",
                        "delete",
                        family,
                        "-net",
                        &r.dest_cidr,
                        "-interface",
                        &iface,
                    ])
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
fn read_service_dns_servers(service: &str) -> Vec<String> {
    let Ok(out) = Command::new("/usr/sbin/networksetup")
        .args(["-getdnsservers", service])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| l.parse::<IpAddr>().is_ok())
        .map(ToOwned::to_owned)
        .collect()
}

#[cfg(target_os = "macos")]
fn apply_utun_service_dns(services: &[String]) -> HashMap<String, Vec<String>> {
    let mut saved = HashMap::new();
    for svc in services {
        let cur = read_service_dns_servers(svc);
        if cur.len() == 1 && cur[0] == UTUN_DNS_SENTINEL_IP {
            continue;
        }
        let ok = Command::new("/usr/sbin/networksetup")
            .args(["-setdnsservers", svc, UTUN_DNS_SENTINEL_IP])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            saved.insert(svc.clone(), cur);
        }
    }
    saved
}

/// Points the DNS of every enabled network service at the utun sentinel (`198.18.0.2`) for cores
/// that create their own TUN (sing-box native fast path). The sentinel is routed into the TUN,
/// where the core's `hijack-dns` rule answers it; without this, queries to a LAN resolver such as
/// `192.168.1.1` follow the more specific connected route and bypass the tunnel and Fake-IP.
/// The caller's `NetworkGuard` snapshot restores the previous servers on stop or crash recovery.
#[cfg(target_os = "macos")]
pub fn point_network_services_dns_at_tun_sentinel() -> HashMap<String, Vec<String>> {
    apply_utun_service_dns(&MacSystemProxyBackend::list_active_network_services())
}

#[cfg(target_os = "macos")]
fn restore_utun_service_dns(saved: HashMap<String, Vec<String>>) {
    for (svc, orig) in saved {
        let cur = read_service_dns_servers(&svc);
        if cur.len() != 1 || cur[0] != UTUN_DNS_SENTINEL_IP {
            // Another component (or user) already changed DNS away from our sentinel; leave intact.
            continue;
        }
        if orig.is_empty() {
            let _ = Command::new("/usr/sbin/networksetup")
                .args(["-setdnsservers", &svc, "Empty"])
                .status();
        } else {
            let mut args: Vec<&str> = vec!["-setdnsservers", &svc];
            args.extend(orig.iter().map(String::as_str));
            let _ = Command::new("/usr/sbin/networksetup").args(&args).status();
        }
    }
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
                coreflow_ir::i18n::tr("方案 A · macOS 双栈 (IPv4/IPv6) utun + smoltcp 流重组 + Darwin 进程归属 + IP_BOUND_IF 防环路", "Plan A · macOS dual-stack utun + smoltcp reassembly + Darwin process attribution + IP_BOUND_IF loop protection")
                    .to_string(),
        }
    }

    async fn start(&self, mut plan: InterceptionPlan) -> Result<()> {
        let _guard = self.lifecycle_lock.lock().await;

        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            return Err(DivertError::PrivilegeRequired(
                coreflow_ir::i18n::tr("创建 macOS utun 虚拟网卡需要 root 权限（可在设置中一键弹窗授权安装守护服务）", "Creating the macOS utun interface requires root (authorize the system service in Settings)")
                    .to_string(),
            ));
        }

        let Some(phys_iface) = plan
            .primary_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
        else {
            return Err(DivertError::NetworkConfig(
                coreflow_ir::i18n::tr("未检测到活跃的 macOS 物理出口网卡，拒绝启用 utun 以防路由死循环", "No active macOS physical interface was found; refusing to enable utun to avoid a routing loop").to_string(),
            ));
        };
        plan.primary_interface = Some(phys_iface);

        self.stop_unlocked().await?;
        self.stopping.store(false, Ordering::SeqCst);

        if plan.primary_gateway_v6.is_none() {
            let iface_for_v6 = plan.primary_interface.clone();
            plan.primary_gateway_v6 = tokio::task::spawn_blocking(move || {
                detect_primary_ipv6_gateway_for_interface(iface_for_v6.as_deref())
            })
            .await
            .ok()
            .flatten();
        }

        self.router.update_plan(&plan);
        self.set_bypass_pids(&plan.bypass_pids);
        *self.vps_targets.lock() = plan.vps_server_ips.clone();
        *self.primary_gateway.lock() = plan.primary_gateway.clone();
        *self.primary_gateway_v6.lock() = plan.primary_gateway_v6.clone();

        // Resolve VPS hostnames concurrently with bounded timeout before installing routes.
        let (resolved_v4, resolved_v6) = resolve_host_ips_batch(&plan.vps_server_ips).await;
        let (primary_v4, _) = resolve_host_ips_batch(&plan.primary_vps_ips).await;
        let critical_v4_cidrs: HashSet<String> = primary_v4
            .into_iter()
            .map(|ip| format!("{ip}/32"))
            .collect();

        let dev = Arc::new(
            tun_rs::DeviceBuilder::new()
                .ipv4(Ipv4Addr::new(198, 18, 0, 1), 15, None)
                .ipv6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1), 18)
                .mtu(1500)
                .build_async()
                .map_err(|e| {
                    DivertError::NetworkConfig(coreflow_ir::trf!(
                        "创建 macOS utun 设备失败: {e}",
                        "Failed to create the macOS utun device: {e}"
                    ))
                })?,
        );

        let utun_name = dev.name().unwrap_or_else(|_| "utun_coreflow".to_string());
        *self.shared_outbound_iface.write() = plan.primary_interface.clone();

        let dns_hijack_addr: Option<SocketAddr> = plan.dns_hijack_addr.parse().ok();
        *self.shared_dns_hijack_addr.write() = dns_hijack_addr;
        let should_apply_host_dns =
            dns_hijack_addr.is_some() && self.router.has_active_proxy_targets();

        let planned = Self::compute_dual_stack_routes_with_resolved(
            &utun_name,
            &plan,
            &resolved_v4,
            &resolved_v6,
        );
        let utun_for_install = utun_name.clone();
        let (applied, saved_dns) = tokio::task::spawn_blocking(move || -> Result<_> {
            let routes = Self::install_macos_split_routes_sync(
                planned,
                &utun_for_install,
                &critical_v4_cidrs,
            )?;
            #[cfg(target_os = "macos")]
            let dns_map = if should_apply_host_dns {
                let svcs = MacSystemProxyBackend::list_active_network_services();
                apply_utun_service_dns(&svcs)
            } else {
                HashMap::new()
            };
            #[cfg(not(target_os = "macos"))]
            let dns_map: HashMap<String, Vec<String>> = {
                let _ = should_apply_host_dns;
                HashMap::new()
            };
            Ok((routes, dns_map))
        })
        .await
        .map_err(|e| {
            DivertError::NetworkConfig(coreflow_ir::trf!(
                "路由安装任务异常终止: {e}",
                "The route installation task failed: {e}"
            ))
        })??;

        *self.installed_routes.lock() = applied;
        *self.hijacked_dns_services.lock() = saved_dns;
        *self.active_utun.lock() = Some(utun_name.clone());
        tracing::info!(
            "MacUtunSplitBackend started on {utun_name} with dual-stack IPv4/IPv6 smoltcp netstack"
        );

        let netstack_cfg = NetstackConfig {
            mtu: 1500,
            outbound_interface: plan.primary_interface.clone(),
            shared_outbound_interface: Some(Arc::clone(&self.shared_outbound_iface)),
            dns_hijack_addr,
            shared_dns_hijack_addr: Some(Arc::clone(&self.shared_dns_hijack_addr)),
            bypass_pids: Some(Arc::clone(&self.bypass_pids)),
            parent_resolver: None,
        };
        let resolver: ProcessResolverFn = Arc::new(lookup_process_by_local_port);

        let netstack = SmoltcpNetstack::new(
            netstack_cfg,
            Arc::clone(&self.router),
            resolver,
            Arc::clone(&self.telemetry),
        );
        *self.netstack_control.lock() = Some(netstack.control());

        // Decoupled full-duplex RX and TX tasks so `dev.recv` and `dev.send` NEVER block each other!
        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(4096);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(4096);

        let stack_task = tokio::spawn(async move {
            netstack.run_loop(inbound_rx, outbound_tx).await;
        });

        let dev_rx = Arc::clone(&dev);
        let routes_on_error = Arc::clone(&self.installed_routes);
        let dns_on_error = Arc::clone(&self.hijacked_dns_services);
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
                            let saved_dns = std::mem::take(&mut *dns_on_error.lock());
                            *active_utun_on_error.lock() = None;
                            let _ = tokio::task::spawn_blocking(move || {
                                teardown_routes_list(routes);
                                #[cfg(target_os = "macos")]
                                restore_utun_service_dns(saved_dns);
                                #[cfg(not(target_os = "macos"))]
                                let _ = saved_dns;
                            })
                            .await;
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

        if let Some(iface) = plan
            .primary_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            *self.shared_outbound_iface.write() = Some(iface.to_string());
        }
        if plan.primary_gateway.is_some() {
            *self.primary_gateway.lock() = plan.primary_gateway.clone();
        }
        if plan.primary_gateway_v6.is_some() {
            *self.primary_gateway_v6.lock() = plan.primary_gateway_v6.clone();
        }
        *self.shared_dns_hijack_addr.write() = plan.dns_hijack_addr.parse().ok();
        self.set_bypass_pids(&plan.bypass_pids);
        *self.vps_targets.lock() = plan.vps_server_ips.clone();
        self.router.update_plan(&plan);
        if let Some(ctrl) = self.netstack_control() {
            ctrl.notify_reload().await;
        }

        // Diff existing VPS `/32` and `/128` host bypass routes against `plan.vps_server_ips`,
        // installing newly required host routes first and deleting stale VPS host routes cleanly.
        #[cfg(target_os = "macos")]
        if self.active_utun.lock().is_some() {
            let gw4 = self.primary_gateway.lock().clone();
            let gw6 = self.primary_gateway_v6.lock().clone();
            let (v4s, v6s) = resolve_host_ips_batch(&plan.vps_server_ips).await;
            let routes_arc = Arc::clone(&self.installed_routes);
            let _ = tokio::task::spawn_blocking(move || {
                let existing_snapshot = routes_arc.lock().clone();
                let (to_upsert, to_remove) = compute_macos_vps_route_diff(
                    &existing_snapshot,
                    &v4s,
                    &v6s,
                    gw4.as_deref(),
                    gw6.as_deref(),
                );
                for route in to_upsert {
                    if let Some(ref gw) = route.via_gateway
                        && add_or_replace_gateway_route(&route.dest_cidr, gw, route.is_ipv6)
                    {
                        record_installed_route(&routes_arc, route);
                    }
                }
                if !to_remove.is_empty() {
                    teardown_routes_list(to_remove.clone());
                    let mut guard = routes_arc.lock();
                    guard.retain(|r| {
                        !to_remove
                            .iter()
                            .any(|rem| rem.dest_cidr == r.dest_cidr && rem.is_ipv6 == r.is_ipv6)
                    });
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
        if let Some(iface) = event
            .new_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            *self.shared_outbound_iface.write() = Some(iface.to_string());
        }
        if event.new_gateway.is_some() {
            *self.primary_gateway.lock() = event.new_gateway.clone();
        }

        #[cfg(target_os = "macos")]
        {
            if self.active_utun.lock().is_none() {
                return Ok(());
            }
            let iface_for_v6 = event
                .new_interface
                .clone()
                .or_else(|| self.shared_outbound_iface.read().clone());
            let gw6 = tokio::task::spawn_blocking(move || {
                detect_primary_ipv6_gateway_for_interface(iface_for_v6.as_deref())
            })
            .await
            .ok()
            .flatten();
            *self.primary_gateway_v6.lock() = gw6.clone();
            let vps_list = self.vps_targets.lock().clone();
            let (v4_list, v6_list) = resolve_host_ips_batch(&vps_list).await;
            let routes_arc = Arc::clone(&self.installed_routes);
            let dns_arc = Arc::clone(&self.hijacked_dns_services);
            let hook_opt = self.pre_apply_hook.lock().clone();
            let new_gw = event
                .new_gateway
                .clone()
                .or_else(|| self.primary_gateway.lock().clone());
            let new_iface = event.new_interface.clone();
            let effective_gw6 = gw6;

            let newly_dns = tokio::task::spawn_blocking(move || {
                // Collect ALL existing gateway routes so pre-existing `/32` & `/128` routes are
                // migrated to the new gateway even if DNS resolution temporarily failed during Wi-Fi roaming!
                let (existing_v4_cidrs, existing_v6_cidrs) = {
                    let g = routes_arc.lock();
                    let mut c4: Vec<String> = g
                        .iter()
                        .filter(|r| !r.is_ipv6 && r.via_gateway.is_some())
                        .map(|r| r.dest_cidr.clone())
                        .collect();
                    for lan in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
                        let s = lan.to_string();
                        if !c4.contains(&s) {
                            c4.push(s);
                        }
                    }
                    for v4 in v4_list {
                        if is_routable_public_vps_ip(IpAddr::V4(v4)) {
                            let s = format!("{v4}/32");
                            if !c4.contains(&s) {
                                c4.push(s);
                            }
                        }
                    }

                    let mut c6: Vec<String> = g
                        .iter()
                        .filter(|r| r.is_ipv6 && r.via_gateway.is_some())
                        .map(|r| r.dest_cidr.clone())
                        .collect();
                    for v6 in v6_list {
                        if is_routable_public_vps_ip(IpAddr::V6(v6)) {
                            let s = format!("{v6}/128");
                            if !c6.contains(&s) {
                                c6.push(s);
                            }
                        }
                    }
                    (c4, c6)
                };

                if let Some(gw) = &new_gw {
                    for cidr in existing_v4_cidrs {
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
                    for cidr in existing_v6_cidrs {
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

                // If host DNS sentinel hijacking is active, ensure any newly attached Network Services
                // are snapshotted via `hook_opt` BEFORE pointing their DNS at `198.18.0.2`.
                let mut newly_attached_svcs = Vec::new();
                if !dns_arc.lock().is_empty() {
                    let active_svcs = MacSystemProxyBackend::list_active_network_services();
                    let unapplied: Vec<String> = {
                        let existing = dns_arc.lock();
                        active_svcs
                            .into_iter()
                            .filter(|s| !existing.contains_key(s))
                            .collect()
                    };
                    if !unapplied.is_empty() {
                        if let Some(hook) = &hook_opt {
                            hook(&unapplied);
                        }
                        let added = apply_utun_service_dns(&unapplied);
                        let mut g = dns_arc.lock();
                        for (svc, orig) in added {
                            newly_attached_svcs.push(svc.clone());
                            g.insert(svc, orig);
                        }
                    }
                }
                newly_attached_svcs
            })
            .await
            .unwrap_or_default();

            if !newly_dns.is_empty() {
                let mut g = self.newly_attached.lock();
                for s in newly_dns {
                    if !g.contains(&s) {
                        g.push(s);
                    }
                }
            }
        }
        Ok(())
    }

    async fn close_connection(&self, conn_id: &str) -> bool {
        let ctrl = self.netstack_control.lock().clone();
        match ctrl {
            Some(c) => c.close_connection(conn_id).await,
            None => false,
        }
    }

    async fn close_all_connections(&self) -> usize {
        let ctrl = self.netstack_control.lock().clone();
        match ctrl {
            Some(c) => c.close_all_connections().await,
            None => 0,
        }
    }

    fn installed_routes_snapshot(&self) -> Vec<InstalledRoute> {
        MacUtunSplitBackend::installed_routes_snapshot(self)
    }

    fn update_bypass_pids(&self, bypass_pids: &[u32]) {
        self.set_bypass_pids(bypass_pids);
    }

    fn take_newly_attached_services(&self) -> Vec<String> {
        std::mem::take(&mut *self.newly_attached.lock())
    }
}

/// Computes `(routes_to_upsert, stale_vps_routes_to_remove)` for `MacUtunSplitBackend::reload_rules`.
///
/// Only `/32` (IPv4) and `/128` (IPv6) gateway bypass routes are treated as per-VPS host routes;
/// baseline split routes (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`), RFC1918 LAN routes,
/// and link-local interface routes (`169.254.0.0/16`, `fe80::/10`) are never removed here.
pub fn compute_macos_vps_route_diff(
    existing_routes: &[InstalledRoute],
    desired_v4: &[Ipv4Addr],
    desired_v6: &[Ipv6Addr],
    gw4: Option<&str>,
    gw6: Option<&str>,
) -> (Vec<InstalledRoute>, Vec<InstalledRoute>) {
    let mut desired_v4_cidrs = HashSet::new();
    let mut desired_v6_cidrs = HashSet::new();
    let mut to_upsert = Vec::new();

    if let Some(gw) = gw4.map(str::trim).filter(|s| !s.is_empty()) {
        for &v4 in desired_v4 {
            if !is_routable_public_vps_ip(IpAddr::V4(v4)) {
                continue;
            }
            let cidr = format!("{v4}/32");
            if !desired_v4_cidrs.insert(cidr.clone()) {
                continue;
            }
            let already_matches = existing_routes
                .iter()
                .any(|r| !r.is_ipv6 && r.dest_cidr == cidr && r.via_gateway.as_deref() == Some(gw));
            if !already_matches {
                to_upsert.push(InstalledRoute {
                    dest_cidr: cidr,
                    is_ipv6: false,
                    via_interface: None,
                    via_gateway: Some(gw.to_string()),
                });
            }
        }
    }

    if let Some(gw6) = gw6.map(str::trim).filter(|s| !s.is_empty()) {
        for &v6 in desired_v6 {
            if !is_routable_public_vps_ip(IpAddr::V6(v6)) {
                continue;
            }
            let cidr = format!("{v6}/128");
            if !desired_v6_cidrs.insert(cidr.clone()) {
                continue;
            }
            let already_matches = existing_routes
                .iter()
                .any(|r| r.is_ipv6 && r.dest_cidr == cidr && r.via_gateway.as_deref() == Some(gw6));
            if !already_matches {
                to_upsert.push(InstalledRoute {
                    dest_cidr: cidr,
                    is_ipv6: true,
                    via_interface: None,
                    via_gateway: Some(gw6.to_string()),
                });
            }
        }
    }

    let mut to_remove = Vec::new();
    for existing in existing_routes {
        if existing.via_gateway.is_none() || existing.via_interface.is_some() {
            continue;
        }
        if !existing.is_ipv6 && existing.dest_cidr.ends_with("/32") {
            if !desired_v4_cidrs.contains(&existing.dest_cidr) {
                to_remove.push(existing.clone());
            }
        } else if existing.is_ipv6
            && existing.dest_cidr.ends_with("/128")
            && !desired_v6_cidrs.contains(&existing.dest_cidr)
        {
            to_remove.push(existing.clone());
        }
    }

    (to_upsert, to_remove)
}

/// Parses `/sbin/route -n get -inet6 [-ifscope <iface>] default` stdout and returns the gateway
/// string iff:
/// - `interface:` (and any `%zone` suffix on `gateway:`) is a physical non-tunnel interface
///   matching `expected_iface` (when supplied),
/// - `flags:` (when `<...>` flags are present) includes `GATEWAY`, and
/// - `gateway:` parses as a valid non-tunnel router `Ipv6Addr` (rejecting macOS Continuity's
///   `fe80::%utun0`, bare all-zero-IID `fe80::`, ULA `fc00::/7`, loopback, and unspecified).
pub fn parse_macos_route_get_ipv6_gateway(
    text: &str,
    expected_iface: Option<&str>,
) -> Option<String> {
    let expected = expected_iface.map(str::trim).filter(|s| !s.is_empty());
    if expected.is_some_and(is_virtual_or_tunnel_interface) {
        return None;
    }

    let mut gateway_raw: Option<&str> = None;
    let mut route_iface: Option<&str> = None;
    let mut flags_raw: Option<&str> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(gw) = trimmed.strip_prefix("gateway:") {
            gateway_raw = Some(gw.trim());
        } else if let Some(iface) = trimmed.strip_prefix("interface:") {
            route_iface = Some(iface.trim());
        } else if let Some(fl) = trimmed.strip_prefix("flags:") {
            flags_raw = Some(fl.trim());
        }
    }

    if let Some(fl) = flags_raw
        && fl.contains('<')
        && !fl.contains("GATEWAY")
    {
        return None;
    }

    if let Some(iface) = route_iface {
        if iface.is_empty() || is_virtual_or_tunnel_interface(iface) {
            return None;
        }
        if let Some(exp) = expected
            && !iface.eq_ignore_ascii_case(exp)
        {
            return None;
        }
    } else if expected.is_some() {
        return None;
    }

    let gw = gateway_raw?;
    if gw.is_empty() || gw.starts_with("link#") {
        return None;
    }

    let (addr_part, zone_opt) = match gw.split_once('%') {
        Some((a, z)) => (a, Some(z)),
        None => (gw, None),
    };
    if let Some(zone) = zone_opt {
        if zone.is_empty() || is_virtual_or_tunnel_interface(zone) {
            return None;
        }
        if let Some(exp) = expected
            && !zone.eq_ignore_ascii_case(exp)
        {
            return None;
        }
        if let Some(iface) = route_iface
            && !zone.eq_ignore_ascii_case(iface)
        {
            return None;
        }
    }

    let v6 = addr_part.parse::<Ipv6Addr>().ok()?;
    if !is_valid_ipv6_gateway_addr(v6) {
        return None;
    }
    Some(gw.to_string())
}

/// Detects the current macOS default IPv6 gateway scoped to `primary_iface` (or the active default
/// physical interface), requiring that the physical interface also holds at least one Global Unicast
/// IPv6 address (`2000::/3`).
pub fn detect_primary_ipv6_gateway_for_interface(primary_iface: Option<&str>) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let interfaces = crate::macos::enumerate_active_interfaces();
        detect_primary_ipv6_gateway_with_snapshots(primary_iface, &interfaces)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = primary_iface;
        None
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn detect_primary_ipv6_gateway_with_snapshots(
    primary_iface: Option<&str>,
    interfaces: &[crate::macos::InterfaceAddressSnapshot],
) -> Option<String> {
    let phys_iface = match primary_iface.map(str::trim).filter(|s| !s.is_empty()) {
        Some(iface) if !is_virtual_or_tunnel_interface(iface) => iface.to_string(),
        Some(_) => return None,
        None => crate::macos::wifi_env::resolve_macos_primary_physical_interface(interfaces)?,
    };

    if !crate::stack::interface_has_global_unicast_ipv6(interfaces, Some(&phys_iface)) {
        return None;
    }

    if let Ok(out) = Command::new("/sbin/route")
        .args(["-n", "get", "-inet6", "-ifscope", &phys_iface, "default"])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(gw6) = parse_macos_route_get_ipv6_gateway(&text, Some(&phys_iface)) {
            return Some(gw6);
        }
    }

    if let Ok(out) = Command::new("/sbin/route")
        .args(["-n", "get", "-inet6", "default"])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(gw6) = parse_macos_route_get_ipv6_gateway(&text, Some(&phys_iface)) {
            return Some(gw6);
        }
    }

    None
}

/// Detects the current macOS default IPv6 gateway on the primary physical interface.
/// Returns `None` on IPv4-only / link-local-only / ULA-only networks (even when Continuity installs
/// `default fe80::%utun0 UGcIg utun0`).
pub fn detect_primary_ipv6_gateway() -> Option<String> {
    detect_primary_ipv6_gateway_for_interface(None)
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
/// bounding concurrency and filtering out non-public/bogon addresses so untrusted subscriptions
/// cannot stall startup or inject local/loopback routes.
pub async fn resolve_host_ips_batch(hosts: &[String]) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    const MAX_DNS_HOSTS_PER_BATCH: usize = 64;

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
            if !is_routable_public_vps_ip(ip) {
                continue;
            }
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
        } else if dns_hosts.len() < MAX_DNS_HOSTS_PER_BATCH {
            dns_hosts.push(clean.to_string());
        }
    }

    let sem = Arc::new(tokio::sync::Semaphore::new(16));
    let mut join_set = tokio::task::JoinSet::new();
    for host in dns_hosts {
        let sem = Arc::clone(&sem);
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            match tokio::time::timeout(
                Duration::from_secs(2),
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
                if is_routable_public_vps_ip(IpAddr::V4(ip)) && v4_set.insert(ip) {
                    v4_out.push(ip);
                }
            }
            for ip in v6s {
                if is_routable_public_vps_ip(IpAddr::V6(ip)) && v6_set.insert(ip) {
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
        if !is_routable_public_vps_ip(ip) {
            return (Vec::new(), Vec::new());
        }
        return match ip {
            IpAddr::V4(v4) => (vec![v4], Vec::new()),
            IpAddr::V6(v6) => (Vec::new(), vec![v6]),
        };
    }
    let mut v4s = Vec::new();
    let mut v6s = Vec::new();
    if let Ok(addrs) = (clean, 443u16).to_socket_addrs() {
        for addr in addrs {
            let ip = addr.ip();
            if !is_routable_public_vps_ip(ip) {
                continue;
            }
            match ip {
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
    fn test_dual_stack_route_computation_includes_ipv4_and_ipv6_and_rejects_bogons() {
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
                "127.0.0.1".to_string(),
                "0.0.0.0".to_string(),
                "192.168.1.50".to_string(),
                "198.18.0.1".to_string(),
                "::1".to_string(),
                "fc00::42".to_string(),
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
        for bogon in [
            "127.0.0.1/32",
            "0.0.0.0/32",
            "192.168.1.50/32",
            "198.18.0.1/32",
            "::1/128",
            "fc00::42/128",
        ] {
            assert!(
                !routes.iter().any(|r| r.dest_cidr == bogon),
                "bogon/local IP {bogon} must never be emitted as a gateway bypass route"
            );
        }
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
        assert!(
            routes
                .iter()
                .any(|r| r.dest_cidr == "0.0.0.0/1" && !r.is_ipv6)
        );
        assert!(routes.iter().any(|r| r.dest_cidr == "::/1" && r.is_ipv6));
        assert!(
            routes
                .iter()
                .any(|r| r.dest_cidr == "8000::/1" && r.is_ipv6)
        );

        // Without an IPv6 gateway, never emit global IPv6 TUN split routes (`::/1`, `8000::/1`)
        // or a bare `-interface` route for global IPv6 VPS endpoints
        let mut plan_no_v6_gw = plan;
        plan_no_v6_gw.primary_gateway_v6 = None;
        let routes_no_v6 = MacUtunSplitBackend::compute_dual_stack_routes("utun88", &plan_no_v6_gw);
        assert!(
            !routes_no_v6
                .iter()
                .any(|r| r.dest_cidr == "2001:db8::99/128"),
            "global IPv6 VPS route must not fall back to bare -interface without IPv6 gateway"
        );
        assert!(
            !routes_no_v6
                .iter()
                .any(|r| r.is_ipv6
                    && matches!(r.dest_cidr.as_str(), "::/1" | "8000::/1" | "2000::/3")),
            "global IPv6 TUN split routes must be omitted when primary_gateway_v6 is None"
        );
    }
}
