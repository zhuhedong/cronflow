//! Linux platform traffic interception backends:
//! - `LinuxTunSplitBackend` (Plan A: `/dev/net/tun` dual-stack + `ip -4/-6 route` + `/proc` socket inode attribution + `smoltcp`)
//! - `LinuxSystemProxyBackend` (Lightweight GNOME `gsettings` / KDE `kwriteconfig` desktop proxy)
#![allow(unused_imports)]
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;

use async_trait::async_trait;
use coreflow_ir::{EngineMode, RunningProcessInfo};
use parking_lot::Mutex;
use tokio::sync::mpsc;

use crate::macos::resolve_host_ips;
use crate::stack::{DivertTelemetry, NetstackConfig, ProcessResolverFn, SmoltcpNetstack};
use crate::{
    DivertError, InterceptionPlan, InterceptorCapabilities, NetworkChangeEvent, ProcessFlowRouter,
    Result, TrafficInterceptor,
};

/// Backwards-compatible alias kept for cross-crate imports.
pub type LinuxNftPlaceholderBackend = LinuxTunSplitBackend;

pub struct LinuxTunSplitBackend {
    router: Arc<ProcessFlowRouter>,
    telemetry: Arc<DivertTelemetry>,
    active_tun: Mutex<Option<String>>,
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
        Self {
            router: Arc::new(ProcessFlowRouter::new()),
            telemetry: DivertTelemetry::new(),
            active_tun: Mutex::new(None),
            teardown_cmds: Mutex::new(Vec::new()),
            worker_tasks: Mutex::new(Vec::new()),
        }
    }

    pub fn telemetry(&self) -> Arc<DivertTelemetry> {
        Arc::clone(&self.telemetry)
    }

    /// Generates `(add_args, del_args)` `ip` command pairs for Linux dual-stack TUN split routing.
    pub fn build_linux_route_commands(
        tun_name: &str,
        plan: &InterceptionPlan,
    ) -> Vec<(Vec<String>, Vec<String>)> {
        let mut pairs = Vec::new();

        if let (Some(gw), Some(iface)) = (&plan.primary_gateway, &plan.primary_interface) {
            for host in &plan.vps_server_ips {
                let (v4s, v6s) = resolve_host_ips(host);
                for v4 in v4s {
                    let cidr = format!("{v4}/32");
                    pairs.push((
                        vec![
                            "-4".into(),
                            "route".into(),
                            "replace".into(),
                            cidr.clone(),
                            "via".into(),
                            gw.clone(),
                            "dev".into(),
                            iface.clone(),
                        ],
                        vec!["-4".into(), "route".into(), "del".into(), cidr],
                    ));
                }
                for v6 in v6s {
                    let cidr6 = format!("{v6}/128");
                    pairs.push((
                        vec![
                            "-6".into(),
                            "route".into(),
                            "replace".into(),
                            cidr6.clone(),
                            "dev".into(),
                            iface.clone(),
                        ],
                        vec!["-6".into(), "route".into(), "del".into(), cidr6],
                    ));
                }
            }
        }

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
            description: "Linux 双栈 TUN (/dev/net/tun) + /proc Socket 进程识别 + smoltcp 分流引擎"
                .to_string(),
        }
    }

    async fn start(&self, plan: InterceptionPlan) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = plan;
            return Err(DivertError::Unavailable(
                "Linux TUN 拦截后端仅支持 Linux 平台".to_string(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            if unsafe { libc::geteuid() } != 0 {
                return Err(DivertError::PrivilegeRequired(
                    "创建 Linux TUN 设备与修改路由表需要 root 或 CAP_NET_ADMIN 权限".to_string(),
                ));
            }

            self.stop().await?;
            self.router.update_plan(&plan);

            let dev = Arc::new(
                tun_rs::DeviceBuilder::new()
                    .name("cftun0")
                    .ipv4(Ipv4Addr::new(198, 18, 0, 1), 15, None)
                    .ipv6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1), 18)
                    .mtu(1500)
                    .build_async()
                    .map_err(|e| DivertError::NetworkConfig(format!("创建 Linux TUN 设备失败: {e}")))?,
            );

            let tun_name = dev.name().unwrap_or_else(|_| "cftun0".to_string());
            let mut teardowns = Vec::new();
            for (add_args, del_args) in Self::build_linux_route_commands(&tun_name, &plan) {
                let ok = Command::new("ip")
                    .args(&add_args)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    teardowns.push(del_args);
                }
            }
            *self.teardown_cmds.lock() = teardowns;
            *self.active_tun.lock() = Some(tun_name);

            let dns_hijack_addr: Option<SocketAddr> = plan.dns_hijack_addr.parse().ok();
            let mut bypass_set: std::collections::HashSet<u32> = plan.bypass_pids.iter().copied().filter(|&p| p > 0).collect();
            bypass_set.insert(std::process::id());
            let netstack = SmoltcpNetstack::new(
                NetstackConfig {
                    mtu: 1500,
                    outbound_interface: plan.primary_interface.clone(),
                    dns_hijack_addr,
                    bypass_pids: Some(Arc::new(parking_lot::RwLock::new(bypass_set))),
                    ..Default::default()
                },
                Arc::clone(&self.router),
                Arc::new(lookup_linux_process_by_port) as ProcessResolverFn,
                Arc::clone(&self.telemetry),
            );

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
        self.router.update_plan(&plan);
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        let tasks = std::mem::take(&mut *self.worker_tasks.lock());
        for h in tasks {
            h.abort();
            let _ = h.await;
        }
        let teardowns = std::mem::take(&mut *self.teardown_cmds.lock());
        #[cfg(target_os = "linux")]
        for del_args in teardowns.into_iter().rev() {
            let _ = Command::new("ip").args(&del_args).status();
        }
        #[cfg(not(target_os = "linux"))]
        let _ = teardowns;

        self.telemetry.clear();
        *self.active_tun.lock() = None;
        Ok(())
    }

    async fn on_network_change(&self, _event: NetworkChangeEvent) -> Result<()> {
        Ok(())
    }
}

/// Linux GNOME (`gsettings`) desktop system proxy controller.
pub struct LinuxSystemProxyBackend;

#[async_trait]
impl TrafficInterceptor for LinuxSystemProxyBackend {
    fn capabilities(&self) -> InterceptorCapabilities {
        InterceptorCapabilities {
            mode: EngineMode::SystemProxy,
            requires_root: false,
            supports_bundle_id: false,
            supports_process_matching: false,
            creates_virtual_nic: false,
            description: "Linux GNOME/KDE 桌面系统代理模式（免 root）".to_string(),
        }
    }

    async fn start(&self, plan: InterceptionPlan) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let http_p = plan.http_port.unwrap_or(plan.mixed_port).to_string();
            let socks_p = plan.mixed_port.to_string();
            for args in [
                vec!["set", "org.gnome.system.proxy", "mode", "manual"],
                vec!["set", "org.gnome.system.proxy.http", "host", "127.0.0.1"],
                vec!["set", "org.gnome.system.proxy.http", "port", &http_p],
                vec!["set", "org.gnome.system.proxy.https", "host", "127.0.0.1"],
                vec!["set", "org.gnome.system.proxy.https", "port", &http_p],
                vec!["set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"],
                vec!["set", "org.gnome.system.proxy.socks", "port", &socks_p],
            ] {
                let _ = Command::new("gsettings").args(&args).status();
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = plan;
            Err(DivertError::Unavailable(
                "Linux 桌面系统代理后端仅支持 Linux 平台".to_string(),
            ))
        }
    }

    async fn reload_rules(&self, plan: InterceptionPlan) -> Result<()> {
        self.start(plan).await
    }

    async fn stop(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "none"])
                .status();
        }
        Ok(())
    }

    async fn on_network_change(&self, _event: NetworkChangeEvent) -> Result<()> {
        Ok(())
    }
}

/// Resolves the owning process on Linux by matching `local_port` (hex) in `/proc/net/{tcp,tcp6,udp,udp6}`
/// to its socket inode and scanning `/proc/<pid>/fd/*`.
#[allow(dead_code)]
pub fn lookup_linux_process_by_port(local_port: u16, is_tcp: bool) -> Option<RunningProcessInfo> {
    let tables: &[&str] = if is_tcp {
        &["/proc/net/tcp", "/proc/net/tcp6"]
    } else {
        &["/proc/net/udp", "/proc/net/udp6"]
    };
    let port_hex = format!(":{local_port:04X}");
    let mut target_inode: Option<String> = None;

    for table in tables {
        let Ok(content) = fs::read_to_string(table) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 10 && cols[1].ends_with(&port_hex) {
                let inode = cols[9];
                if inode != "0" {
                    target_inode = Some(inode.to_string());
                    break;
                }
            }
        }
        if target_inode.is_some() {
            break;
        }
    }

    let inode = target_inode?;
    let socket_link = format!("socket:[{inode}]");
    for proc_entry in fs::read_dir("/proc").ok()?.flatten() {
        let pid_str = proc_entry.file_name();
        let Some(pid) = pid_str.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let fd_dir = proc_entry.path().join("fd");
        let Ok(fds) = fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path())
                && target.to_string_lossy() == socket_link
            {
                let exe = fs::read_link(proc_entry.path().join("exe"))
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let name = fs::read_to_string(proc_entry.path().join("comm"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| "unknown".to_string());
                return Some(RunningProcessInfo {
                    pid,
                    name,
                    executable_path: exe,
                    bundle_id: None,
                });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_linux_dual_stack_route_command_builder() {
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
            vps_server_ips: vec!["203.0.113.55".to_string(), "2001:db8::55".to_string()],
            ..Default::default()
        };
        let cmds = LinuxTunSplitBackend::build_linux_route_commands("cftun0", &plan);
        assert!(cmds.iter().any(|(add, _)| add.contains(&"203.0.113.55/32".to_string())));
        assert!(cmds.iter().any(|(add, _)| add.contains(&"2001:db8::55/128".to_string())));
        assert!(cmds.iter().any(|(add, _)| add.contains(&"::/1".to_string())));
    }
}
