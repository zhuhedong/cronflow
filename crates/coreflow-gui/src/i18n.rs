#![allow(dead_code)]

use coreflow_ir::{
    EngineMode, ProxyGroupKind, ProxyRunState, RoutingMode, ServiceUnlockStatus,
    SubscriptionImportMode, TrafficRuleKind,
};
use serde::{Deserialize, Serialize};

/// Supported UI display languages for live switching in `CoreFlowApp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum UiLang {
    #[default]
    #[serde(rename = "zh-CN", alias = "zh", alias = "zh_CN")]
    ZhCn,
    #[serde(rename = "en-US", alias = "en", alias = "en_US")]
    EnUs,
}

impl UiLang {
    /// Parses a BCP-47 / locale code (e.g. `"zh-CN"`, `"en-US"`, `"en"`) into `UiLang`.
    /// Defaults to `UiLang::ZhCn` for unrecognized or empty strings.
    pub fn from_code(code: &str) -> Self {
        let trimmed = code.trim();
        if trimmed.eq_ignore_ascii_case("en")
            || trimmed.eq_ignore_ascii_case("en-us")
            || trimmed.eq_ignore_ascii_case("en_us")
            || trimmed.eq_ignore_ascii_case("en-gb")
            || trimmed.eq_ignore_ascii_case("english")
            || trimmed
                .get(..3)
                .is_some_and(|p| p.eq_ignore_ascii_case("en-") || p.eq_ignore_ascii_case("en_"))
        {
            Self::EnUs
        } else {
            Self::ZhCn
        }
    }

    /// Canonical BCP-47 language tag stored in `ConfigOverride.ui_language`.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::EnUs => "en-US",
        }
    }

    /// Human-readable native language name.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::ZhCn => "简体中文",
            Self::EnUs => "English",
        }
    }

    /// Compact 2-char badge label for titlebar/sidebar quick toggles.
    pub const fn short_badge(self) -> &'static str {
        match self {
            Self::ZhCn => "中文",
            Self::EnUs => "EN",
        }
    }

    /// Toggles between `简体中文` and `English`.
    pub const fn toggle(self) -> Self {
        match self {
            Self::ZhCn => Self::EnUs,
            Self::EnUs => Self::ZhCn,
        }
    }

    /// Returns the static dictionary of common UI labels for this language.
    pub const fn strings(self) -> &'static UiStrings {
        strings(self)
    }
}

/// Selects between a static Simplified Chinese string and an English string.
#[inline]
pub const fn tr(lang: UiLang, zh: &'static str, en: &'static str) -> &'static str {
    match lang {
        UiLang::ZhCn => zh,
        UiLang::EnUs => en,
    }
}

/// Borrowed lifetime variant of [`tr`] for dynamic or non-`'static` string slices.
#[inline]
pub fn tr_str<'a>(lang: UiLang, zh: &'a str, en: &'a str) -> &'a str {
    match lang {
        UiLang::ZhCn => zh,
        UiLang::EnUs => en,
    }
}

/// Pre-translated dictionary covering CoreFlow's navigation, sections, modes, and actions.
#[derive(Debug, Clone, Copy)]
pub struct UiStrings {
    // Sidebar navigation & groups
    pub nav_group_proxy: &'static str,
    pub nav_group_system: &'static str,
    pub nav_dashboard: &'static str,
    pub nav_nodes: &'static str,
    pub nav_subscriptions: &'static str,
    pub nav_groups: &'static str,
    pub nav_chains: &'static str,
    pub nav_rules: &'static str,
    pub nav_monitor: &'static str,
    pub nav_settings: &'static str,

    // Page headers & subtitles
    pub dashboard_title: &'static str,
    pub dashboard_subtitle: &'static str,
    pub nodes_title: &'static str,
    pub nodes_subtitle: &'static str,
    pub chains_title: &'static str,
    pub chains_subtitle: &'static str,
    pub rules_title: &'static str,
    pub rules_subtitle: &'static str,
    pub monitor_title: &'static str,
    pub monitor_subtitle: &'static str,
    pub settings_title: &'static str,
    pub settings_subtitle: &'static str,

    // Routing & interception modes
    pub mode_rule: &'static str,
    pub mode_global: &'static str,
    pub mode_direct: &'static str,
    pub engine_system_proxy: &'static str,
    pub engine_utun: &'static str,
    pub engine_ne: &'static str,

    // Proxy runtime status & actions
    pub status_running: &'static str,
    pub status_starting: &'static str,
    pub status_stopped: &'static str,
    pub status_degraded: &'static str,
    pub action_start_proxy: &'static str,
    pub action_stop_proxy: &'static str,
    pub action_reload: &'static str,
    pub action_probe_latency: &'static str,
    pub action_new_node: &'static str,
    pub action_import: &'static str,
    pub action_export: &'static str,
    pub action_copy: &'static str,
    pub action_share_qr: &'static str,
    pub action_save: &'static str,
    pub action_cancel: &'static str,
    pub action_delete: &'static str,
    pub action_refresh: &'static str,

    // Workbench & desktop integration sections
    pub section_ip_intel: &'static str,
    pub section_streaming_unlock: &'static str,
    pub section_network_env: &'static str,
    pub section_subscriptions: &'static str,
    pub section_proxy_groups: &'static str,
    pub section_traffic_rules: &'static str,
    pub section_app_rules: &'static str,
    pub section_on_demand: &'static str,
    pub section_connections: &'static str,
    pub section_logs: &'static str,
    pub section_audit_dns: &'static str,
    pub section_mitm_ca: &'static str,
    pub section_webdav_sync: &'static str,
    pub section_config_override: &'static str,
    pub section_macos_desktop: &'static str,
    pub setting_launch_at_login: &'static str,
    pub setting_hide_dock_icon: &'static str,
    pub setting_ui_language: &'static str,
}

pub const ZH_CN: UiStrings = UiStrings {
    nav_group_proxy: "代理工作台",
    nav_group_system: "观测与系统",
    nav_dashboard: "总览",
    nav_nodes: "节点池",
    nav_subscriptions: "机场订阅",
    nav_groups: "策略组",
    nav_chains: "链式编排",
    nav_rules: "分流规则",
    nav_monitor: "监控审计",
    nav_settings: "内核设置",

    dashboard_title: "运行总览",
    dashboard_subtitle: "全能原生代理工作台：完整订阅拓扑与独立单机并重、实时吞吐与解锁检测",
    nodes_title: "节点、订阅与策略池",
    nodes_subtitle: "无损导入机场订阅拓扑、内置 Sub-Store 清洗，同时原生管理独立单机节点与 Smart 策略组",
    chains_title: "多跳链式编排",
    chains_subtitle: "自由串联订阅节点或独立单机，自动编译 sing-box detour / Mihomo dialer-proxy",
    rules_title: "精细分流与按需连接",
    rules_subtitle: "应用级分流、16 类复合域名/IP/ASN 规则、远程规则集与网络环境 On-Demand 策略",
    monitor_title: "连接监控与请求审计",
    monitor_subtitle: "活跃连接、历史请求回溯、DNS 解析审计、核心内存与 HTTP 抓包",
    settings_title: "内核、主题、覆写与同步",
    settings_subtitle: "三核热切、Theme Hub 主题商店、YAML 深度合并与 JS 脚本覆写、镜像加速与云同步",

    mode_rule: "规则分流",
    mode_global: "全局代理",
    mode_direct: "全局直连",
    engine_system_proxy: "系统代理",
    engine_utun: "TUN 虚拟网卡",
    engine_ne: "Network Extension",

    status_running: "运行中",
    status_starting: "启动中",
    status_stopped: "已停止",
    status_degraded: "异常降级",
    action_start_proxy: "启动代理",
    action_stop_proxy: "停止代理",
    action_reload: "热重载",
    action_probe_latency: "并发测速",
    action_new_node: "新建节点",
    action_import: "导入",
    action_export: "导出",
    action_copy: "复制",
    action_share_qr: "二维码",
    action_save: "保存",
    action_cancel: "取消",
    action_delete: "删除",
    action_refresh: "刷新",

    section_ip_intel: "出口 IP 与风险画像",
    section_streaming_unlock: "AI 与流媒体解锁检测",
    section_network_env: "本机网络与 Wi-Fi 环境",
    section_subscriptions: "远程订阅与 Sub-Store 清洗",
    section_proxy_groups: "策略组（Select / URL-Test / Fallback / Smart）",
    section_traffic_rules: "流量与 Geo 规则",
    section_app_rules: "应用与进程分流",
    section_on_demand: "网络环境按需触发（On-Demand）",
    section_connections: "实时活跃连接",
    section_logs: "内核实时日志",
    section_audit_dns: "请求历史与 DNS 审计",
    section_mitm_ca: "HTTP 抓包与 HTTPS 连接审计",
    section_webdav_sync: "WebDAV 加密云同步",
    section_config_override: "配置覆写与编译预览",
    section_macos_desktop: "macOS 桌面集成",
    setting_launch_at_login: "开机自动启动（LaunchAgent）",
    setting_hide_dock_icon: "隐藏程序坞图标（仅保留菜单栏）",
    setting_ui_language: "界面语言（Language）",
};

pub const EN_US: UiStrings = UiStrings {
    nav_group_proxy: "Proxy Workbench",
    nav_group_system: "Telemetry & System",
    nav_dashboard: "Dashboard",
    nav_nodes: "Nodes",
    nav_subscriptions: "Profiles",
    nav_groups: "Proxy Groups",
    nav_chains: "Proxy Chains",
    nav_rules: "Routing Rules",
    nav_monitor: "Monitor & Audit",
    nav_settings: "Settings",

    dashboard_title: "System Overview",
    dashboard_subtitle: "Live throughput, exit IP quality, AI/streaming unlock checks, and LAN status",
    nodes_title: "Nodes & Proxy Groups",
    nodes_subtitle: "Manage multi-protocol nodes, remote subscriptions, auto-selected groups, and QR sharing",
    chains_title: "Multi-Hop Chains",
    chains_subtitle: "Compose relay and landing hops into sing-box detour or Mihomo dialer-proxy pipelines",
    rules_title: "Routing & On-Demand Rules",
    rules_subtitle: "Per-app macOS routing, Domain/IP/Geo rule-sets, and Wi-Fi/Ethernet On-Demand triggers",
    monitor_title: "Connections & Request Audit",
    monitor_subtitle: "Live sockets, historical request log, DNS query audit, core RSS memory, and HTTP capture",
    settings_title: "Core, Sync & Preferences",
    settings_subtitle: "Dual-core engine, anti-leak DNS, config overrides, WebDAV cloud sync, and macOS options",

    mode_rule: "Rule",
    mode_global: "Global",
    mode_direct: "Direct",
    engine_system_proxy: "System Proxy",
    engine_utun: "TUN Interface",
    engine_ne: "Network Extension",

    status_running: "Running",
    status_starting: "Starting",
    status_stopped: "Stopped",
    status_degraded: "Degraded",
    action_start_proxy: "Start Proxy",
    action_stop_proxy: "Stop Proxy",
    action_reload: "Reload",
    action_probe_latency: "Test Latency",
    action_new_node: "New Node",
    action_import: "Import",
    action_export: "Export",
    action_copy: "Copy",
    action_share_qr: "QR Code",
    action_save: "Save",
    action_cancel: "Cancel",
    action_delete: "Delete",
    action_refresh: "Refresh",

    section_ip_intel: "Exit IP & Risk Profile",
    section_streaming_unlock: "AI & Streaming Unlock Matrix",
    section_network_env: "Local Network & Wi-Fi Environment",
    section_subscriptions: "Subscription Profiles",
    section_proxy_groups: "Policy Groups (Select / URL-Test / Fallback)",
    section_traffic_rules: "Traffic & Geo Rules",
    section_app_rules: "App & Process Split Tunneling",
    section_on_demand: "Network On-Demand Automation",
    section_connections: "Active Connections",
    section_logs: "Real-Time Core Logs",
    section_audit_dns: "Request History & DNS Audit",
    section_mitm_ca: "HTTP Capture & HTTPS Connection Audit",
    section_webdav_sync: "WebDAV Cloud Backup & Sync",
    section_config_override: "Config Overrides & Compiled Preview",
    section_macos_desktop: "macOS Desktop Integration",
    setting_launch_at_login: "Launch at Login (LaunchAgent)",
    setting_hide_dock_icon: "Hide Dock Icon (Menu Bar Mode)",
    setting_ui_language: "Interface Language",
};

/// Returns the static translation table for `lang`.
#[inline]
pub const fn strings(lang: UiLang) -> &'static UiStrings {
    match lang {
        UiLang::ZhCn => &ZH_CN,
        UiLang::EnUs => &EN_US,
    }
}

pub const fn routing_mode_label(lang: UiLang, mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::Rule => tr(lang, "规则模式", "Rule"),
        RoutingMode::Global => tr(lang, "全局代理", "Global"),
        RoutingMode::Direct => tr(lang, "全局直连", "Direct"),
    }
}

pub const fn engine_mode_label(lang: UiLang, mode: EngineMode) -> &'static str {
    match mode {
        EngineMode::UtunSplit => tr(lang, "方案 A · TUN 虚拟网卡分流", "TUN Split Tunnel"),
        EngineMode::SystemProxy => tr(lang, "轻量模式 · 系统代理", "System Proxy"),
        EngineMode::NeAppProxy => tr(lang, "方案 B · NE 透明代理", "Network Extension"),
        EngineMode::WinDivert => tr(lang, "方案 B · Windows 驱动分流", "Windows Driver Split"),
    }
}

pub const fn proxy_state_label(lang: UiLang, state: ProxyRunState) -> &'static str {
    match state {
        ProxyRunState::Running => tr(lang, "运行中", "Running"),
        ProxyRunState::Starting => tr(lang, "启动中", "Starting"),
        ProxyRunState::Reconciling => tr(lang, "热重载中", "Reloading"),
        ProxyRunState::Stopping => tr(lang, "停止中", "Stopping"),
        ProxyRunState::Stopped => tr(lang, "已停止", "Stopped"),
        ProxyRunState::Degraded => tr(lang, "异常降级", "Degraded"),
    }
}

pub const fn proxy_group_kind_label(lang: UiLang, kind: ProxyGroupKind) -> &'static str {
    match kind {
        ProxyGroupKind::Select => tr(lang, "手动选择 (Select)", "Manual Select"),
        ProxyGroupKind::UrlTest => tr(lang, "自动测速 (URL-Test)", "URL-Test (Auto)"),
        ProxyGroupKind::Fallback => tr(lang, "故障转移 (Fallback)", "Fallback"),
        ProxyGroupKind::LoadBalance => tr(lang, "负载均衡 (Load-Balance)", "Load-Balance"),
        ProxyGroupKind::Smart => tr(lang, "智能优选 (Smart)", "Smart (LightGBM)"),
    }
}

pub const fn import_mode_label(lang: UiLang, mode: SubscriptionImportMode) -> &'static str {
    match mode {
        SubscriptionImportMode::FullTopology => tr(
            lang,
            "完整拓扑 (节点+策略组+分流规则)",
            "Full Topology (Nodes+Groups+Rules)",
        ),
        SubscriptionImportMode::NodesOnly => tr(lang, "仅提取节点", "Nodes Only"),
    }
}

pub const fn unlock_status_label(lang: UiLang, st: ServiceUnlockStatus) -> &'static str {
    match st {
        ServiceUnlockStatus::Unlocked => tr(lang, "已解锁", "Unlocked"),
        ServiceUnlockStatus::Restricted => tr(lang, "受限", "Restricted"),
        ServiceUnlockStatus::Failed => tr(lang, "失败", "Failed"),
    }
}

pub fn traffic_rule_kind_label(lang: UiLang, kind: TrafficRuleKind) -> &'static str {
    match lang {
        UiLang::ZhCn => kind.display_name(),
        UiLang::EnUs => match kind {
            TrafficRuleKind::Domain => "Exact Domain (DOMAIN)",
            TrafficRuleKind::DomainSuffix => "Domain Suffix (DOMAIN-SUFFIX)",
            TrafficRuleKind::DomainKeyword => "Domain Keyword (DOMAIN-KEYWORD)",
            TrafficRuleKind::DomainRegex => "Domain Regex (DOMAIN-REGEX)",
            TrafficRuleKind::DomainWildcard => "Domain Wildcard (DOMAIN-WILDCARD)",
            TrafficRuleKind::IpCidr => "Dest CIDR (IP-CIDR)",
            TrafficRuleKind::SrcIpCidr => "Source CIDR (SRC-IP-CIDR)",
            TrafficRuleKind::IpSuffix => "IP Suffix (IP-SUFFIX)",
            TrafficRuleKind::GeoSite => "GeoSite Category (GEOSITE)",
            TrafficRuleKind::GeoIp => "GeoIP Country (GEOIP)",
            TrafficRuleKind::IpAsn => "Autonomous System (IP-ASN)",
            TrafficRuleKind::DstPort => "Dest Port (DST-PORT)",
            TrafficRuleKind::SrcPort => "Source Port (SRC-PORT)",
            TrafficRuleKind::Network => "Transport Protocol (NETWORK)",
            TrafficRuleKind::ProcessName => "Process Name (PROCESS-NAME)",
            TrafficRuleKind::ProcessPath => "Process Path (PROCESS-PATH)",
            TrafficRuleKind::RuleSet => "Rule-Set (RULE-SET)",
            TrafficRuleKind::LogicalAnd => "Compound AND",
            TrafficRuleKind::LogicalOr => "Compound OR",
            TrafficRuleKind::LogicalNot => "Compound NOT",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ui_lang_parsing_and_tr() {
        assert_eq!(UiLang::from_code("zh-CN"), UiLang::ZhCn);
        assert_eq!(UiLang::from_code("zh"), UiLang::ZhCn);
        assert_eq!(UiLang::from_code(""), UiLang::ZhCn);
        assert_eq!(UiLang::from_code("en-US"), UiLang::EnUs);
        assert_eq!(UiLang::from_code("en_us"), UiLang::EnUs);
        assert_eq!(UiLang::from_code("EN"), UiLang::EnUs);
        assert_eq!(UiLang::from_code("English"), UiLang::EnUs);

        assert_eq!(UiLang::ZhCn.toggle(), UiLang::EnUs);
        assert_eq!(UiLang::EnUs.toggle(), UiLang::ZhCn);

        assert_eq!(tr(UiLang::ZhCn, "总览", "Dashboard"), "总览");
        assert_eq!(tr(UiLang::EnUs, "总览", "Dashboard"), "Dashboard");
        assert_eq!(UiLang::ZhCn.strings().nav_nodes, "节点池");
        assert_eq!(UiLang::EnUs.strings().nav_nodes, "Nodes");
    }
}
