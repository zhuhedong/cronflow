use std::path::Path;

use async_trait::async_trait;
use coreflow_ir::EngineMode;

use crate::{
    DivertError, InterceptionPlan, InterceptorCapabilities, NetworkChangeEvent, Result,
    TrafficInterceptor,
};

const SYSTEM_EXT_BUNDLE_PATH: &str = "/Applications/CoreFlow.app/Contents/Library/SystemExtensions/com.coreflow.netext.systemextension";

/// Plan B (macOS signed release): Zero-utun per-process passthrough via Apple Network Extension
/// (`NETransparentProxyProvider` / `NEAppProxyProvider`).
/// Until the signed System Extension XPC flow bridge is bundled and activated, `start()` fails
/// closed with `DivertError::Unsupported` rather than silently succeeding as a no-op.
pub struct MacNeAppProxyBackend;

impl MacNeAppProxyBackend {
    pub fn is_extension_available() -> bool {
        Path::new(SYSTEM_EXT_BUNDLE_PATH).is_dir()
            && Path::new(SYSTEM_EXT_BUNDLE_PATH)
                .join("Contents/Info.plist")
                .is_file()
    }
}

#[async_trait]
impl TrafficInterceptor for MacNeAppProxyBackend {
    fn capabilities(&self) -> InterceptorCapabilities {
        InterceptorCapabilities {
            mode: EngineMode::NeAppProxy,
            requires_root: false,
            supports_bundle_id: true,
            supports_process_matching: true,
            creates_virtual_nic: false,
            description:
                coreflow_ir::i18n::tr("方案 B · macOS Network Extension 零虚拟网卡单进程直通（需 Apple Developer ID 签名版）", "Plan B · macOS Network Extension per-app proxy without a virtual NIC (requires a Developer ID signed build)")
                    .to_string(),
        }
    }

    async fn start(&self, _plan: InterceptionPlan) -> Result<()> {
        if !Self::is_extension_available() {
            return Err(DivertError::Unsupported(
                coreflow_ir::i18n::tr("未检测到已签名的 CoreFlow Network Extension System Extension，请使用「方案 A · macOS utun 应用分流」或「系统代理」模式。", "No signed CoreFlow Network Extension system extension was found; use TUN mode or System Proxy mode.")
                    .to_string(),
            ));
        }
        Err(DivertError::Unsupported(
            coreflow_ir::i18n::tr("macOS Network Extension (NEAppProxyProvider) XPC 桥接尚未在此构建中启用，请切换至「方案 A · macOS utun 应用分流」或「系统代理」模式。", "The macOS Network Extension (NEAppProxyProvider) XPC bridge is not enabled in this build; switch to TUN mode or System Proxy mode.")
                .to_string(),
        ))
    }

    async fn reload_rules(&self, _plan: InterceptionPlan) -> Result<()> {
        Err(DivertError::Unsupported(
            coreflow_ir::i18n::tr(
                "macOS Network Extension 后端尚未启用",
                "The macOS Network Extension backend is not enabled",
            )
            .to_string(),
        ))
    }

    async fn stop(&self) -> Result<()> {
        Ok(())
    }

    async fn on_network_change(&self, _event: NetworkChangeEvent) -> Result<()> {
        Ok(())
    }
}
