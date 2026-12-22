use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::model::default_true;
use crate::{
    AppRule, OnDemandRule, OutboundTarget, ProxyChain, ProxyGroup, RuleProvider, StandaloneNode,
    SubscriptionProfile, TrafficRule,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl RoutingMode {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Rule => crate::i18n::tr("规则模式", "Rule"),
            Self::Global => crate::i18n::tr("全局代理", "Global proxy"),
            Self::Direct => crate::i18n::tr("全局直连", "Global direct"),
        }
    }

    pub const fn all() -> [RoutingMode; 3] {
        [Self::Rule, Self::Global, Self::Direct]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoreKind {
    #[default]
    SingBox,
    Mihomo,
    Xray,
}

impl CoreKind {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::SingBox => "sing-box",
            Self::Mihomo => "Mihomo",
            Self::Xray => "Xray-core",
        }
    }

    pub fn binary_name(self) -> &'static str {
        match self {
            Self::SingBox => "sing-box",
            Self::Mihomo => "mihomo",
            Self::Xray => "xray",
        }
    }

    pub fn all() -> [CoreKind; 3] {
        [Self::SingBox, Self::Mihomo, Self::Xray]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EngineMode {
    /// Plan A: Global TUN/utun + PCB/netlink process split-tunneling.
    #[default]
    UtunSplit,
    /// Lightweight zero-NIC mode using OS HTTP/SOCKS system proxy.
    SystemProxy,
    /// Plan B (macOS signed release): NETransparentProxyProvider / NEAppProxyProvider.
    NeAppProxy,
    /// Windows Wintun userspace per-process routing. The serialized name is historical (no WinDivert
    /// driver is used) and kept so stored configurations keep loading.
    WinDivert,
}

impl EngineMode {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::UtunSplit => {
                crate::i18n::tr("方案 A · TUN 虚拟网卡分流", "TUN virtual interface")
            }
            Self::SystemProxy => crate::i18n::tr("轻量模式 · 系统代理", "System proxy"),
            Self::NeAppProxy => crate::i18n::tr(
                "方案 B · NE 透明代理 (签名版)",
                "Network Extension (signed builds)",
            ),
            Self::WinDivert => crate::i18n::tr(
                "方案 B · Windows 驱动分流",
                "Windows Wintun per-process routing",
            ),
        }
    }
}

/// TUN TCP/IP stack implementation passed to `sing-box` and `Mihomo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TunStack {
    #[default]
    System,
    Gvisor,
    Mixed,
}

impl TunStack {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Gvisor => "gvisor",
            Self::Mixed => "mixed",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::System => crate::i18n::tr("System (内核高性能)", "System (kernel, fastest)"),
            Self::Gvisor => crate::i18n::tr(
                "gVisor (用户态高兼容)",
                "gVisor (userspace, most compatible)",
            ),
            Self::Mixed => "Mixed (TCP System + UDP gVisor)",
        }
    }

    pub const fn all() -> [TunStack; 3] {
        [Self::System, Self::Gvisor, Self::Mixed]
    }
}

/// Domain sniffing configuration (`sniffer` in Mihomo / `sniff` route action in sing-box).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnifferConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub override_destination: bool,
    #[serde(default = "default_true")]
    pub sniff_http: bool,
    #[serde(default = "default_true")]
    pub sniff_tls: bool,
    #[serde(default = "default_true")]
    pub sniff_quic: bool,
    #[serde(default = "default_sniff_skip_domains")]
    pub skip_domains: Vec<String>,
}

/// Essential WeChat / QQ / Apple Push domains that must bypass Fake-IP allocation and resolve
/// via domestic DNS when `bypass_cn` is enabled (even for pre-existing saved `DnsConfig`s).
pub const ESSENTIAL_DOMESTIC_FAKE_IP_FILTER: &[&str] = &[
    "+.weixin.qq.com",
    "+.wechat.com",
    "+.qq.com",
    "+.qpic.cn",
    "+.qlogo.cn",
    "+.servicewechat.com",
    "+.wxqcloud.qq.com.cn",
    "+.tenpay.com",
    "+.push.apple.com",
];

/// Essential domains that must always skip 300ms TCP sniffing (WeChat MMTLS & Apple Push).
pub const ESSENTIAL_SNIFF_SKIP_DOMAINS: &[&str] =
    &["+.push.apple.com", "+.wechat.com", "+.weixin.qq.com"];

fn default_sniff_skip_domains() -> Vec<String> {
    vec![
        "Mijia Cloud".to_string(),
        "+.push.apple.com".to_string(),
        "+.wechat.com".to_string(),
        "+.weixin.qq.com".to_string(),
    ]
}

impl Default for SnifferConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            override_destination: true,
            sniff_http: true,
            sniff_tls: true,
            sniff_quic: true,
            skip_domains: default_sniff_skip_domains(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConfig {
    pub domestic_dns: String,
    pub remote_dns: String,
    pub enable_fake_ip: bool,
    pub fake_ip_v4_range: String,
    pub fake_ip_v6_range: String,
    pub fake_ip_filter: Vec<String>,
    /// Per-domain / geosite DNS routing policy pairs `(domain_or_geosite_expr, dns_server_url)`.
    #[serde(default = "default_nameserver_policy")]
    pub nameserver_policy: Vec<(String, String)>,
}

fn default_nameserver_policy() -> Vec<(String, String)> {
    vec![(
        "geosite:cn,private".to_string(),
        "https://223.5.5.5/dns-query".to_string(),
    )]
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            domestic_dns: "https://223.5.5.5/dns-query".to_string(),
            remote_dns: "https://1.1.1.1/dns-query".to_string(),
            enable_fake_ip: true,
            fake_ip_v4_range: "198.18.0.0/15".to_string(),
            fake_ip_v6_range: "fc00::/18".to_string(),
            fake_ip_filter: vec![
                "*.lan".to_string(),
                "*.local".to_string(),
                "localhost.ptlogin2.qq.com".to_string(),
                "time.apple.com".to_string(),
                "*.time.apple.com".to_string(),
                "mesu.apple.com".to_string(),
                "swscan.apple.com".to_string(),
                "*.push.apple.com".to_string(),
                "+.push.apple.com".to_string(),
                "captive.apple.com".to_string(),
                "+.weixin.qq.com".to_string(),
                "+.wechat.com".to_string(),
                "+.qq.com".to_string(),
                "+.qpic.cn".to_string(),
                "+.qlogo.cn".to_string(),
                "+.servicewechat.com".to_string(),
                "+.wxqcloud.qq.com.cn".to_string(),
                "+.tenpay.com".to_string(),
            ],
            nameserver_policy: default_nameserver_policy(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoRoutingConfig {
    pub bypass_cn: bool,
    pub bypass_lan: bool,
    pub block_ads: bool,
}

impl Default for GeoRoutingConfig {
    fn default() -> Self {
        Self {
            bypass_cn: true,
            bypass_lan: true,
            block_ads: false,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebDavConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_webdav_remote_path")]
    pub remote_path: String,
}

impl std::fmt::Debug for WebDavConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let safe_url = if self.url.is_empty() {
            ""
        } else if self.url.contains('@') || self.url.contains('?') {
            "[REDACTED_URL]"
        } else {
            self.url.as_str()
        };
        f.debug_struct("WebDavConfig")
            .field("url", &safe_url)
            .field("username", &self.username)
            .field(
                "password",
                &if self.password.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("remote_path", &self.remote_path)
            .finish()
    }
}

impl Drop for WebDavConfig {
    fn drop(&mut self) {
        self.url.zeroize();
        self.password.zeroize();
    }
}

fn default_webdav_remote_path() -> String {
    "/coreflow-backup.cfbak".to_string()
}

impl Default for WebDavConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            username: String::new(),
            password: String::new(),
            remote_path: default_webdav_remote_path(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigOverride {
    #[serde(default)]
    pub enabled: bool,
    /// Structured recursive JSON Merge Patch for `sing-box` and `Xray-core`.
    #[serde(default)]
    pub json_patch: String,
    /// Structured recursive YAML Deep Merge document for `Mihomo` (supports `prepend-rules`, `append-rules`, etc.).
    #[serde(default)]
    pub yaml_append: String,
    /// Enables JavaScript `function main(config) { return config; }` programmatic override.
    #[serde(default)]
    pub js_enabled: bool,
    /// Clash Party compatible JavaScript override script (`function main(config, profileName)`).
    #[serde(default)]
    pub js_script: String,
    #[serde(default)]
    pub ntp_enabled: bool,
    #[serde(default = "default_ntp_server")]
    pub ntp_server: String,
    #[serde(default = "default_ui_language")]
    pub ui_language: String,
    #[serde(default = "default_theme_name")]
    pub theme_name: String,
    #[serde(default = "default_theme_mode_pref")]
    pub theme_mode_pref: String,
}

fn default_ntp_server() -> String {
    "time.apple.com".to_string()
}

fn default_ui_language() -> String {
    "zh-CN".to_string()
}

fn default_theme_name() -> String {
    "Default".to_string()
}

fn default_theme_mode_pref() -> String {
    "system".to_string()
}

impl Default for ConfigOverride {
    fn default() -> Self {
        Self {
            enabled: false,
            json_patch: String::new(),
            yaml_append: String::new(),
            js_enabled: false,
            js_script: String::new(),
            ntp_enabled: false,
            ntp_server: default_ntp_server(),
            ui_language: default_ui_language(),
            theme_name: default_theme_name(),
            theme_mode_pref: default_theme_mode_pref(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeConfig {
    #[serde(default)]
    pub active_core: CoreKind,
    #[serde(default)]
    pub routing_mode: RoutingMode,
    #[serde(default = "default_runtime_outbound")]
    pub default_outbound: OutboundTarget,
    #[serde(default)]
    pub engine_mode: EngineMode,
    #[serde(default = "default_true")]
    pub tun_enabled: bool,
    #[serde(default)]
    pub tun_stack: TunStack,
    #[serde(default)]
    pub sniffer: SnifferConfig,
    #[serde(default)]
    pub system_proxy_enabled: bool,
    #[serde(default = "default_bypass")]
    pub system_proxy_bypass: Vec<String>,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default = "default_control_port")]
    pub control_api_port: u16,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub geo_routing: GeoRoutingConfig,
    /// When true, unmatched processes go Direct and only matched AppRules enter proxy (whitelist style).
    #[serde(default)]
    pub app_whitelist_only: bool,
    #[serde(default)]
    pub privacy_mask_hosts: bool,
    #[serde(default)]
    pub hide_dock_icon: bool,
    #[serde(default = "default_true")]
    pub tray_show_speed: bool,
    #[serde(default)]
    pub launch_at_login: bool,
    #[serde(default)]
    pub github_mirror: String,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub webdav: WebDavConfig,
    #[serde(default)]
    pub config_override: ConfigOverride,
}

fn default_runtime_outbound() -> OutboundTarget {
    OutboundTarget::Direct
}

fn default_mixed_port() -> u16 {
    7897
}

fn default_control_port() -> u16 {
    19090
}

fn default_bypass() -> Vec<String> {
    vec![
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "*.local".to_string(),
        "10.0.0.0/8".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
        "169.254.0.0/16".to_string(),
        "fe80::/10".to_string(),
        "::1".to_string(),
    ]
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            active_core: CoreKind::SingBox,
            routing_mode: RoutingMode::Rule,
            default_outbound: OutboundTarget::Direct,
            engine_mode: EngineMode::UtunSplit,
            tun_enabled: true,
            tun_stack: TunStack::System,
            sniffer: SnifferConfig::default(),
            system_proxy_enabled: false,
            system_proxy_bypass: default_bypass(),
            mixed_port: default_mixed_port(),
            control_api_port: default_control_port(),
            dns: DnsConfig::default(),
            geo_routing: GeoRoutingConfig::default(),
            app_whitelist_only: false,
            privacy_mask_hosts: false,
            hide_dock_icon: false,
            tray_show_speed: true,
            launch_at_login: false,
            github_mirror: String::new(),
            auto_check_updates: true,
            webdav: WebDavConfig::default(),
            config_override: ConfigOverride::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreBinary {
    pub id: Uuid,
    pub kind: CoreKind,
    pub version: String,
    pub arch: String,
    pub binary_path: String,
    pub sha256: String,
    pub is_active: bool,
    pub installed_at: DateTime<Utc>,
}

impl CoreBinary {
    pub fn current_arch() -> &'static str {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            "aarch64-apple-darwin"
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            "x86_64-apple-darwin"
        }
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            "x86_64-pc-windows-msvc"
        }
        #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
        {
            "aarch64-pc-windows-msvc"
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            "x86_64-unknown-linux-gnu"
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            "aarch64-unknown-linux-gnu"
        }
        #[cfg(not(any(
            all(
                target_os = "macos",
                any(target_arch = "aarch64", target_arch = "x86_64")
            ),
            all(
                target_os = "windows",
                any(target_arch = "aarch64", target_arch = "x86_64")
            ),
            all(
                target_os = "linux",
                any(target_arch = "aarch64", target_arch = "x86_64")
            )
        )))]
        {
            std::env::consts::ARCH
        }
    }
}

/// Complete Unified IR bundle used for compilation, IPC handoff, and encrypted backup export.
pub type ConfigBundle = UnifiedIrBundle;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UnifiedIrBundle {
    #[serde(default)]
    pub nodes: Vec<StandaloneNode>,
    #[serde(default)]
    pub chains: Vec<ProxyChain>,
    #[serde(default)]
    pub app_rules: Vec<AppRule>,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub subscriptions: Vec<SubscriptionProfile>,
    #[serde(default)]
    pub proxy_groups: Vec<ProxyGroup>,
    #[serde(default)]
    pub traffic_rules: Vec<TrafficRule>,
    #[serde(default)]
    pub rule_providers: Vec<RuleProvider>,
    #[serde(default)]
    pub on_demand_rules: Vec<OnDemandRule>,
}

impl UnifiedIrBundle {
    /// Returns the set of `SubId`s explicitly marked `enabled == false`.
    pub fn disabled_subscription_ids(&self) -> std::collections::HashSet<crate::SubId> {
        self.subscriptions
            .iter()
            .filter(|s| !s.enabled)
            .map(|s| s.id)
            .collect()
    }

    /// Returns a cloned bundle with all entities owned by disabled subscriptions (`enabled == false`)
    /// excluded and cross-references inside remaining groups scrubbed.
    pub fn without_disabled_subscriptions(&self) -> Self {
        let disabled = self.disabled_subscription_ids();
        if disabled.is_empty() {
            return self.clone();
        }
        let mut active = self.clone();
        active
            .nodes
            .retain(|n| n.source_sub_id.is_none_or(|sid| !disabled.contains(&sid)));
        let kept_nodes: std::collections::HashSet<crate::NodeId> =
            active.nodes.iter().map(|n| n.id).collect();

        active
            .proxy_groups
            .retain(|g| g.source_sub_id.is_none_or(|sid| !disabled.contains(&sid)));
        let kept_groups: std::collections::HashSet<crate::GroupId> =
            active.proxy_groups.iter().map(|g| g.id).collect();

        active.chains.retain(|c| {
            c.source_sub_id.is_none_or(|sid| !disabled.contains(&sid))
                && c.effective_hop_targets().iter().all(|t| match t {
                    OutboundTarget::Node(nid) => kept_nodes.contains(nid),
                    OutboundTarget::Group(gid) => kept_groups.contains(gid),
                    _ => false,
                })
        });
        let kept_chains: std::collections::HashSet<crate::ChainId> =
            active.chains.iter().map(|c| c.id).collect();

        let target_alive = |t: &OutboundTarget| match t {
            OutboundTarget::Node(nid) => kept_nodes.contains(nid),
            OutboundTarget::Group(gid) => kept_groups.contains(gid),
            OutboundTarget::Chain(cid) => kept_chains.contains(cid),
            _ => true,
        };

        for g in &mut active.proxy_groups {
            g.members.retain(|nid| kept_nodes.contains(nid));
            g.sub_groups.retain(|gid| kept_groups.contains(gid));
            g.chains.retain(|cid| kept_chains.contains(cid));
            g.ordered_entries.retain(&target_alive);
            if g.selected.as_ref().is_some_and(|sel| !target_alive(sel)) {
                g.selected = None;
            }
        }

        active
            .traffic_rules
            .retain(|r| r.source_sub_id.is_none_or(|sid| !disabled.contains(&sid)));
        active
            .rule_providers
            .retain(|p| p.source_sub_id.is_none_or(|sid| !disabled.contains(&sid)));
        active
    }

    /// Returns a cloned bundle with secrets not needed by the proxy daemon stripped:
    /// - Removes VPS server private keys (`ServerReverseHints`) from every node
    /// - Clears `runtime.webdav.password` and any embedded userinfo from `runtime.webdav.url`
    /// - Clears remote subscription URLs (preserving subscription names & override settings)
    pub fn scrubbed_for_ipc(&self) -> Self {
        let mut clean = self.clone();
        for node in &mut clean.nodes {
            node.reverse_hints = crate::ServerReverseHints::default();
        }
        clean.runtime.webdav.password.clear();
        clean.runtime.webdav.url.clear();
        for sub in &mut clean.subscriptions {
            sub.url.clear();
        }
        clean
    }
}
