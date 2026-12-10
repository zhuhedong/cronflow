use std::collections::HashSet;
use std::process::Command;

use async_trait::async_trait;
use coreflow_ir::EngineMode;
use parking_lot::Mutex;
use tokio::sync::Mutex as AsyncMutex;

use crate::{
    DivertError, InterceptionPlan, InterceptorCapabilities, NetworkChangeEvent, Result,
    TrafficInterceptor,
};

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
        }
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
            description: "macOS 系统代理模式（免 utun、免 Root，覆盖浏览器与遵循系统代理的应用）"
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
            .map_err(|e| DivertError::NetworkConfig(format!("查询网络服务任务失败: {e}")))?;

        if services.is_empty() {
            return Err(DivertError::NetworkConfig(
                "未发现可用的 macOS 网络服务（networksetup 返回空列表）".to_string(),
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

        let bypass_clone = bypass.clone();
        let applied = tokio::task::spawn_blocking(move || {
            let mut applied = Vec::new();
            for svc in services {
                if let Err(err) = Self::apply_for_service(&svc, http_port, socks_port, &bypass_clone)
                {
                    tracing::warn!("设置 macOS 系统代理失败 ({svc}): {err}");
                } else {
                    applied.push(svc);
                }
            }
            applied
        })
        .await
        .map_err(|e| DivertError::NetworkConfig(format!("配置系统代理任务异常: {e}")))?;

        if applied.is_empty() {
            return Err(DivertError::NetworkConfig(
                "所有 macOS 网络服务的系统代理设置均失败（请检查系统权限或网络服务状态）"
                    .to_string(),
            ));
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

    async fn on_network_change(&self, _event: NetworkChangeEvent) -> Result<()> {
        let _guard = self.lifecycle_lock.lock().await;
        let snapshot = self.state.lock().clone();
        if let Some(st) = snapshot {
            let existing = st.services.clone();
            let http_port = st.http_port;
            let socks_port = st.socks_port;
            let bypass = st.bypass.clone();
            let updated = tokio::task::spawn_blocking(move || {
                let latest_services = Self::list_active_network_services();
                let mut updated = existing;
                for svc in latest_services {
                    if !updated.contains(&svc)
                        && Self::apply_for_service(&svc, http_port, socks_port, &bypass).is_ok()
                    {
                        updated.push(svc);
                    }
                }
                updated
            })
            .await
            .unwrap_or(st.services);

            if let Some(cur) = self.state.lock().as_mut() {
                cur.services = updated;
            }
        }
        Ok(())
    }
}

fn run_networksetup(args: &[&str]) -> Result<()> {
    let status = Command::new("/usr/sbin/networksetup")
        .args(args)
        .status()
        .map_err(|e| DivertError::NetworkConfig(format!("调用 networksetup 失败: {e}")))?;
    if !status.success() {
        return Err(DivertError::NetworkConfig(format!(
            "networksetup {:?} 退出失败: {}",
            args, status
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(cleaned, vec!["localhost".to_string(), "127.0.0.1".to_string()]);
    }
}
