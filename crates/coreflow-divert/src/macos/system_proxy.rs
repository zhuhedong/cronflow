use std::collections::HashSet;
use std::process::Command;
use std::sync::Arc;

use async_trait::async_trait;
use coreflow_ir::EngineMode;
use parking_lot::Mutex;
use tokio::sync::Mutex as AsyncMutex;

use crate::{
    DivertError, InterceptionPlan, InterceptorCapabilities, NetworkChangeEvent, Result,
    TrafficInterceptor,
};

/// Callback invoked synchronously BEFORE CoreFlow mutates proxy/DNS settings on newly attached
/// macOS network services during `on_network_change` so `NetworkGuard` can persist their clean
/// pre-existing state to `network_snapshot.json` first.
pub type PreApplyServiceHook = Arc<dyn Fn(&[String]) + Send + Sync>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct AppliedProxyState {
    services: Vec<String>,
    http_port: u16,
    socks_port: u16,
    bypass: Vec<String>,
}

/// Sanitizes macOS `networksetup -setproxybypassdomains` entries by stripping whitespace,
/// rejecting flag-like arguments (`-...`), whitespace, or ASCII control characters, and deduplicating.
pub fn sanitize_bypass_domains(raw: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('-')
            || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Lightweight zero-utun macOS System Proxy backend using `networksetup`.
/// Memoizes applied `(services, http_port, socks_port, bypass)` state so hot-reloads NEVER
/// unnecessarily mutate `SCPreferences` (which would cause `configd` to broadcast
/// `ERR_NETWORK_CHANGED` and drop browser sockets).
pub struct MacSystemProxyBackend {
    lifecycle_lock: AsyncMutex<()>,
    state: Mutex<Option<AppliedProxyState>>,
    pre_apply_hook: Mutex<Option<PreApplyServiceHook>>,
    newly_attached: Mutex<Vec<String>>,
}

impl Default for MacSystemProxyBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MacSystemProxyBackend {
    pub fn new() -> Self {
        Self {
            lifecycle_lock: AsyncMutex::new(()),
            state: Mutex::new(None),
            pre_apply_hook: Mutex::new(None),
            newly_attached: Mutex::new(Vec::new()),
        }
    }

    /// Registers a pre-mutation hook invoked with any newly attached network service names
    /// discovered during `on_network_change` BEFORE proxy settings are applied to them.
    pub fn set_pre_apply_hook(&self, hook: PreApplyServiceHook) {
        *self.pre_apply_hook.lock() = Some(hook);
    }

    /// Returns currently active macOS network services that have not yet had CoreFlow's proxy
    /// applied in this session (allowing callers to snapshot them prior to `on_network_change`).
    pub fn discover_unapplied_services(&self) -> Vec<String> {
        let existing: HashSet<String> = self
            .state
            .lock()
            .as_ref()
            .map(|st| st.services.iter().cloned().collect())
            .unwrap_or_default();
        Self::list_active_network_services()
            .into_iter()
            .filter(|svc| !existing.contains(svc))
            .collect()
    }

    /// Drains the list of network service names newly configured during `on_network_change`.
    pub fn take_newly_attached_services(&self) -> Vec<String> {
        std::mem::take(&mut *self.newly_attached.lock())
    }

    pub fn list_active_network_services() -> Vec<String> {
        let Ok(out) = Command::new("/usr/sbin/networksetup")
            .arg("-listallnetworkservices")
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('*'))
            .map(ToOwned::to_owned)
            .collect()
    }

    fn apply_for_service(
        service: &str,
        http_port: u16,
        socks_port: u16,
        bypass: &[String],
    ) -> Result<()> {
        let http_str = http_port.to_string();
        let socks_str = socks_port.to_string();
        run_networksetup(&["-setwebproxy", service, "127.0.0.1", &http_str])?;
        run_networksetup(&["-setsecurewebproxy", service, "127.0.0.1", &http_str])?;
        run_networksetup(&["-setsocksfirewallproxy", service, "127.0.0.1", &socks_str])?;
        run_networksetup(&["-setwebproxystate", service, "on"])?;
        run_networksetup(&["-setsecurewebproxystate", service, "on"])?;
        run_networksetup(&["-setsocksfirewallproxystate", service, "on"])?;
        if bypass.is_empty() {
            run_networksetup(&["-setproxybypassdomains", service, "Empty"])?;
        } else {
            let mut args: Vec<&str> = vec!["-setproxybypassdomains", service];
            args.extend(bypass.iter().map(String::as_str));
            run_networksetup(&args)?;
        }
        Ok(())
    }

    /// Returns `true` when `service` still points HTTP, HTTPS and SOCKS proxies at CoreFlow.
    fn service_points_at_coreflow(service: &str, http_port: u16, socks_port: u16) -> bool {
        let check = |flag: &str, port: u16| {
            Command::new("/usr/sbin/networksetup")
                .args([flag, service])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .is_some_and(|o| proxy_output_matches(&String::from_utf8_lossy(&o.stdout), port))
        };
        check("-getwebproxy", http_port)
            && check("-getsecurewebproxy", http_port)
            && check("-getsocksfirewallproxy", socks_port)
    }

    pub fn clear_for_service(service: &str) {
        let _ = run_networksetup(&["-setwebproxystate", service, "off"]);
        let _ = run_networksetup(&["-setsecurewebproxystate", service, "off"]);
        let _ = run_networksetup(&["-setsocksfirewallproxystate", service, "off"]);
    }
}

#[async_trait]
impl TrafficInterceptor for MacSystemProxyBackend {
    fn capabilities(&self) -> InterceptorCapabilities {
        InterceptorCapabilities {
            mode: EngineMode::SystemProxy,
            requires_root: false,
            supports_bundle_id: false,
            supports_process_matching: false,
            creates_virtual_nic: false,
            description: coreflow_ir::i18n::tr("macOS 系统代理模式（免 utun、免 Root，覆盖浏览器与遵循系统代理的应用）", "macOS system proxy (no utun, no root; covers browsers and apps that honor the system proxy)")
                .to_string(),
        }
    }

    async fn start(&self, plan: InterceptionPlan) -> Result<()> {
        let _guard = self.lifecycle_lock.lock().await;
        let http_port = plan.http_port.unwrap_or(plan.mixed_port);
        let socks_port = plan.mixed_port;
        let bypass = sanitize_bypass_domains(&plan.bypass_domains);

        let services = tokio::task::spawn_blocking(Self::list_active_network_services)
            .await
            .map_err(|e| {
                DivertError::NetworkConfig(coreflow_ir::trf!(
                    "查询网络服务任务失败: {e}",
                    "Querying network services failed: {e}"
                ))
            })?;

        if services.is_empty() {
            return Err(DivertError::NetworkConfig(
                coreflow_ir::i18n::tr("未发现可用的 macOS 网络服务（networksetup 返回空列表）", "No usable macOS network service was found (networksetup returned an empty list)").to_string(),
            ));
        }

        {
            let cur = self.state.lock();
            if let Some(prev) = cur.as_ref()
                && prev.http_port == http_port
                && prev.socks_port == socks_port
                && prev.bypass == bypass
                && prev.services == services
            {
                return Ok(());
            }
        }

        let prev_services: HashSet<String> = self
            .state
            .lock()
            .as_ref()
            .map(|st| st.services.iter().cloned().collect())
            .unwrap_or_default();
        let hook_opt = self.pre_apply_hook.lock().clone();

        let bypass_clone = bypass.clone();
        let (applied, newly_added) = tokio::task::spawn_blocking(move || {
            if !prev_services.is_empty()
                && let Some(hook) = &hook_opt
            {
                let delta: Vec<String> = services
                    .iter()
                    .filter(|s| !prev_services.contains(*s))
                    .cloned()
                    .collect();
                if !delta.is_empty() {
                    hook(&delta);
                }
            }
            let mut applied = Vec::new();
            let mut newly_added = Vec::new();
            for svc in services {
                if let Err(err) =
                    Self::apply_for_service(&svc, http_port, socks_port, &bypass_clone)
                {
                    tracing::warn!("Setting the macOS system proxy failed ({svc}): {err}");
                } else {
                    if !prev_services.is_empty() && !prev_services.contains(&svc) {
                        newly_added.push(svc.clone());
                    }
                    applied.push(svc);
                }
            }
            (applied, newly_added)
        })
        .await
        .map_err(|e| {
            DivertError::NetworkConfig(coreflow_ir::trf!(
                "配置系统代理任务异常: {e}",
                "Configuring the system proxy failed: {e}"
            ))
        })?;

        if applied.is_empty() {
            return Err(DivertError::NetworkConfig(
                coreflow_ir::i18n::tr("所有 macOS 网络服务的系统代理设置均失败（请检查系统权限或网络服务状态）", "Setting the system proxy failed for every macOS network service (check permissions and network service state)")
                    .to_string(),
            ));
        }

        if !newly_added.is_empty() {
            let mut g = self.newly_attached.lock();
            for s in newly_added {
                if !g.contains(&s) {
                    g.push(s);
                }
            }
        }

        *self.state.lock() = Some(AppliedProxyState {
            services: applied,
            http_port,
            socks_port,
            bypass,
        });
        Ok(())
    }

    async fn reload_rules(&self, plan: InterceptionPlan) -> Result<()> {
        self.start(plan).await
    }

    async fn stop(&self) -> Result<()> {
        let _guard = self.lifecycle_lock.lock().await;
        self.newly_attached.lock().clear();
        let prev = self.state.lock().take();
        if let Some(st) = prev {
            let _ = tokio::task::spawn_blocking(move || {
                for svc in st.services {
                    Self::clear_for_service(&svc);
                }
            })
            .await;
        }
        Ok(())
    }

    async fn health_check(&self) -> Result<bool> {
        let _guard = self.lifecycle_lock.lock().await;
        let Some(st) = self.state.lock().clone() else {
            return Ok(false);
        };
        let repaired = tokio::task::spawn_blocking(move || {
            let mut repaired = false;
            for svc in &st.services {
                if !Self::service_points_at_coreflow(svc, st.http_port, st.socks_port) {
                    match Self::apply_for_service(svc, st.http_port, st.socks_port, &st.bypass) {
                        Ok(()) => repaired = true,
                        Err(err) => {
                            tracing::warn!("Restoring the macOS system proxy failed ({svc}): {err}")
                        }
                    }
                }
            }
            repaired
        })
        .await
        .map_err(|e| {
            DivertError::NetworkConfig(coreflow_ir::trf!(
                "系统代理巡检任务异常: {e}",
                "The system proxy watchdog task failed: {e}"
            ))
        })?;
        Ok(repaired)
    }

    async fn on_network_change(&self, _event: NetworkChangeEvent) -> Result<()> {
        let _guard = self.lifecycle_lock.lock().await;
        let snapshot = self.state.lock().clone();
        if let Some(st) = snapshot {
            let existing = st.services.clone();
            let http_port = st.http_port;
            let socks_port = st.socks_port;
            let bypass = st.bypass.clone();
            let hook_opt = self.pre_apply_hook.lock().clone();

            let (updated, newly_added) = tokio::task::spawn_blocking(move || {
                let latest_services = Self::list_active_network_services();
                let candidates: Vec<String> = latest_services
                    .into_iter()
                    .filter(|svc| !existing.contains(svc))
                    .collect();

                // Snapshot newly attached services BEFORE mutating their SCPreferences!
                if !candidates.is_empty()
                    && let Some(hook) = &hook_opt
                {
                    hook(&candidates);
                }

                let mut updated = existing;
                let mut newly_added = Vec::new();
                for svc in candidates {
                    if Self::apply_for_service(&svc, http_port, socks_port, &bypass).is_ok() {
                        newly_added.push(svc.clone());
                        updated.push(svc);
                    }
                }
                (updated, newly_added)
            })
            .await
            .unwrap_or((st.services, Vec::new()));

            if !newly_added.is_empty() {
                let mut g = self.newly_attached.lock();
                for s in newly_added {
                    if !g.contains(&s) {
                        g.push(s);
                    }
                }
            }

            if let Some(cur) = self.state.lock().as_mut() {
                cur.services = updated;
            }
        }
        Ok(())
    }

    fn take_newly_attached_services(&self) -> Vec<String> {
        MacSystemProxyBackend::take_newly_attached_services(self)
    }
}

/// Parses `networksetup -get{web,secureweb,socksfirewall}proxy` output and checks that the
/// proxy is enabled and points at CoreFlow's loopback listener on `port`.
fn proxy_output_matches(text: &str, port: u16) -> bool {
    let mut enabled = false;
    let mut server_ok = false;
    let mut port_ok = false;
    for line in text.lines().map(str::trim) {
        if let Some(v) = line.strip_prefix("Enabled:") {
            enabled = v.trim().eq_ignore_ascii_case("yes");
        } else if let Some(v) = line.strip_prefix("Server:") {
            server_ok = matches!(v.trim(), "127.0.0.1" | "localhost" | "::1");
        } else if let Some(v) = line.strip_prefix("Port:") {
            port_ok = v.trim().parse::<u16>().ok() == Some(port);
        }
    }
    enabled && server_ok && port_ok
}

fn run_networksetup(args: &[&str]) -> Result<()> {
    let status = Command::new("/usr/sbin/networksetup")
        .args(args)
        .status()
        .map_err(|e| {
            DivertError::NetworkConfig(coreflow_ir::trf!(
                "调用 networksetup 失败: {e}",
                "Running networksetup failed: {e}"
            ))
        })?;
    if !status.success() {
        return Err(DivertError::NetworkConfig(coreflow_ir::trf!(
            "networksetup {:?} 退出失败: {}",
            "networksetup {:?} failed: {}",
            args,
            status
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proxy_output_matches_only_coreflow_loopback_endpoint() {
        let ours = "Enabled: Yes\nServer: 127.0.0.1\nPort: 7897\nAuthenticated Proxy Enabled: 0\n";
        assert!(proxy_output_matches(ours, 7897));
        assert!(!proxy_output_matches(ours, 7890));
        let disabled = "Enabled: No\nServer: 127.0.0.1\nPort: 7897\n";
        assert!(!proxy_output_matches(disabled, 7897));
        let foreign = "Enabled: Yes\nServer: 10.0.0.2\nPort: 7897\n";
        assert!(!proxy_output_matches(foreign, 7897));
    }

    #[test]
    fn test_sanitize_bypass_domains_blocks_flags_and_control_chars() {
        let cleaned = sanitize_bypass_domains(&[
            "  localhost ".to_string(),
            "-setwebproxy".to_string(),
            "127.0.0.1".to_string(),
            "bad domain".to_string(),
            "evil\nline".to_string(),
            "localhost".to_string(),
            "".to_string(),
        ]);
        assert_eq!(
            cleaned,
            vec!["localhost".to_string(), "127.0.0.1".to_string()]
        );
    }
}
