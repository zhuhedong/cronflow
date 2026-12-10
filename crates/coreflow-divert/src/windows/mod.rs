//! Windows platform traffic interception backends:
//! - `WinTunSplitBackend` (Plan A: Wintun async virtual NIC + dual-stack `netsh` split routes + `smoltcp` + PID lookup)
//! - `WinSystemProxyBackend` (Lightweight zero-driver WinINet / `HKCU\...\Internet Settings` registry proxy)
#![allow(unused_imports)]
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

#[cfg(target_os = "windows")]
fn hidden_win_command(program: &str) -> Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(not(target_os = "windows"))]
#[allow(dead_code)]
fn hidden_win_command(program: &str) -> Command {
    Command::new(program)
}

/// Backwards-compatible alias kept for cross-crate imports.
pub type WinDivertPlaceholderBackend = WinTunSplitBackend;

pub struct WinTunSplitBackend {
    router: Arc<ProcessFlowRouter>,
    telemetry: Arc<DivertTelemetry>,
    active_tun: Mutex<Option<String>>,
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
        Self {
            router: Arc::new(ProcessFlowRouter::new()),
            telemetry: DivertTelemetry::new(),
            active_tun: Mutex::new(None),
            installed_cmds: Mutex::new(Vec::new()),
            worker_tasks: Mutex::new(Vec::new()),
        }
    }

    pub fn telemetry(&self) -> Arc<DivertTelemetry> {
        Arc::clone(&self.telemetry)
    }

    /// Generates paired `(add_args, delete_args)` `netsh` commands for dual-stack Wintun routing.
    pub fn build_windows_route_commands(
        tun_name: &str,
        plan: &InterceptionPlan,
    ) -> Vec<(Vec<String>, Vec<String>)> {
        let mut pairs = Vec::new();
        if let Some(gw) = &plan.primary_gateway {
            for host in &plan.vps_server_ips {
                let (v4s, _) = resolve_host_ips(host);
                for v4 in v4s {
                    let prefix = format!("{v4}/32");
                    pairs.push((
                        vec![
                            "interface".into(),
                            "ipv4".into(),
                            "add".into(),
                            "route".into(),
                            prefix.clone(),
                            plan.primary_interface.clone().unwrap_or_default(),
                            gw.clone(),
                            "metric=1".into(),
                        ],
                        vec![
                            "interface".into(),
                            "ipv4".into(),
                            "delete".into(),
                            "route".into(),
                            prefix,
                            plan.primary_interface.clone().unwrap_or_default(),
                        ],
                    ));
                }
            }
        }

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
            description: "Windows Wintun 双栈虚拟网卡 + smoltcp 进程级分流引擎".to_string(),
        }
    }

    async fn start(&self, plan: InterceptionPlan) -> Result<()> {
        #[cfg(not(target_os = "windows"))]
        {
            let _ = plan;
            return Err(DivertError::Unavailable(
                "Windows Wintun 拦截后端仅在 Windows 系统运行，当前平台请使用对应原生模式"
                    .to_string(),
            ));
        }

        #[cfg(target_os = "windows")]
        {
            self.stop().await?;
            self.router.update_plan(&plan);

            let dev = Arc::new(
                tun_rs::DeviceBuilder::new()
                    .name("CoreFlowTun")
                    .ipv4(Ipv4Addr::new(198, 18, 0, 1), 15, None)
                    .ipv6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1), 18)
                    .mtu(1500)
                    .build_async()
                    .map_err(|e| {
                        DivertError::NetworkConfig(format!(
                            "创建 Windows Wintun 虚拟网卡失败（请确认以管理员运行且包含 wintun.dll）: {e}"
                        ))
                    })?,
            );

            let tun_name = dev.name().unwrap_or_else(|_| "CoreFlowTun".to_string());
            let mut teardowns = Vec::new();
            for (add_args, del_args) in Self::build_windows_route_commands(&tun_name, &plan) {
                let ok = hidden_win_command("netsh")
                    .args(&add_args)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    teardowns.push(del_args);
                }
            }
            *self.installed_cmds.lock() = teardowns;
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
                Arc::new(lookup_windows_process_by_port) as ProcessResolverFn,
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
        let teardowns = std::mem::take(&mut *self.installed_cmds.lock());
        #[cfg(target_os = "windows")]
        for del_args in teardowns.into_iter().rev() {
            let _ = hidden_win_command("netsh").args(&del_args).status();
        }
        #[cfg(not(target_os = "windows"))]
        let _ = teardowns;

        self.telemetry.clear();
        *self.active_tun.lock() = None;
        Ok(())
    }

    async fn on_network_change(&self, _event: NetworkChangeEvent) -> Result<()> {
        Ok(())
    }
}

/// Windows WinINet Registry System Proxy controller (`HKCU\...\Internet Settings`).
pub struct WinSystemProxyBackend;

impl WinSystemProxyBackend {
    pub fn build_enable_reg_commands(port: u16, bypass: &[String]) -> Vec<Vec<String>> {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let server = format!("127.0.0.1:{port}");
        let mut override_list = bypass.join(";");
        if !override_list.contains("<local>") {
            if !override_list.is_empty() {
                override_list.push(';');
            }
            override_list.push_str("<local>");
        }
        vec![
            vec![
                "add".into(),
                key.into(),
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
                key.into(),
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
                key.into(),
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
        vec![
            "add".into(),
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings".into(),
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

#[async_trait]
impl TrafficInterceptor for WinSystemProxyBackend {
    fn capabilities(&self) -> InterceptorCapabilities {
        InterceptorCapabilities {
            mode: EngineMode::SystemProxy,
            requires_root: false,
            supports_bundle_id: false,
            supports_process_matching: false,
            creates_virtual_nic: false,
            description: "Windows WinINet 系统代理模式（免管理员权限）".to_string(),
        }
    }

    async fn start(&self, plan: InterceptionPlan) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            let http_port = plan.http_port.unwrap_or(plan.mixed_port);
            for args in Self::build_enable_reg_commands(http_port, &plan.bypass_domains) {
                hidden_win_command("reg").args(&args).status()?;
            }
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = plan;
            Err(DivertError::Unavailable(
                "Windows 系统代理后端仅支持 Windows 平台".to_string(),
            ))
        }
    }

    async fn reload_rules(&self, plan: InterceptionPlan) -> Result<()> {
        self.start(plan).await
    }

    async fn stop(&self) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            let _ = hidden_win_command("reg")
                .args(Self::build_disable_reg_command())
                .status();
        }
        Ok(())
    }

    async fn on_network_change(&self, _event: NetworkChangeEvent) -> Result<()> {
        Ok(())
    }
}

#[allow(dead_code)]
fn lookup_windows_process_by_port(local_port: u16, is_tcp: bool) -> Option<RunningProcessInfo> {
    let proto = if is_tcp { "TCP" } else { "UDP" };
    let out = hidden_win_command("netstat").args(["-ano", "-p", proto]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let needle = format!(":{local_port}");
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[1].ends_with(&needle) {
            let pid: u32 = cols.last()?.parse().ok()?;
            if pid == 0 {
                continue;
            }
            let task = hidden_win_command("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
                .output()
                .ok()?;
            let row = String::from_utf8_lossy(&task.stdout);
            let name = row
                .trim()
                .trim_start_matches('"')
                .split('"')
                .next()
                .unwrap_or("unknown.exe")
                .to_string();
            return Some(RunningProcessInfo {
                pid,
                executable_path: name.clone(),
                name,
                bundle_id: None,
            });
        }
    }
    None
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
            vps_server_ips: vec!["198.51.100.12".to_string()],
            ..Default::default()
        };
        let cmds = WinTunSplitBackend::build_windows_route_commands("CoreFlowTun", &plan);
        assert!(cmds.iter().any(|(add, _)| add.contains(&"198.51.100.12/32".to_string())));
        assert!(cmds.iter().any(|(add, _)| add.contains(&"::/1".to_string())));

        let reg_cmds = WinSystemProxyBackend::build_enable_reg_commands(7897, &plan.bypass_domains);
        assert_eq!(reg_cmds.len(), 3);
        assert!(reg_cmds[1].contains(&"127.0.0.1:7897".to_string()));
        assert!(reg_cmds[2].iter().any(|s| s.contains("<local>")));
    }
}
