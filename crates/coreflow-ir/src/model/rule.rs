use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{default_true, is_false, is_true};
use crate::{ChainId, GroupId, NodeId, RoutingMode, SubId};

pub type RuleId = Uuid;
pub type TrafficRuleId = Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AppMatcher {
    /// macOS first-class identifier, e.g. `com.apple.Safari`, `dev.zed.Zed`.
    BundleId(String),
    /// Process basename, e.g. `curl`, `git`, `claude`.
    ProcessName(String),
    /// Exact executable path or prefix wildcard, e.g. `/Applications/Cursor.app/Contents/MacOS/*`.
    ExecutablePath(String),
}

impl AppMatcher {
    pub fn summary(&self) -> String {
        match self {
            Self::BundleId(b) => format!("Bundle: {b}"),
            Self::ProcessName(p) => crate::trf!("进程名: {p}", "Process: {p}"),
            Self::ExecutablePath(path) => crate::trf!("路径: {path}", "Path: {path}"),
        }
    }

    pub fn matches_process(
        &self,
        bundle_id: Option<&str>,
        process_name: &str,
        exe_path: &str,
    ) -> bool {
        match self {
            Self::BundleId(target) => bundle_id
                .map(|b| b.eq_ignore_ascii_case(target))
                .unwrap_or(false),
            Self::ProcessName(target) => process_name.eq_ignore_ascii_case(target),
            Self::ExecutablePath(pattern) => {
                let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
                let norm = |s: &str| {
                    let s = s.trim();
                    if case_insensitive {
                        s.to_ascii_lowercase()
                    } else {
                        s.to_string()
                    }
                };
                let pat = norm(pattern);
                let exe = norm(exe_path);
                if let Some(prefix) = pat.strip_suffix('*') {
                    if prefix.is_empty() {
                        return !exe.is_empty();
                    }
                    if prefix.ends_with('/') || prefix.ends_with('\\') {
                        exe.starts_with(prefix)
                    } else {
                        exe == prefix
                            || exe.starts_with(&format!("{prefix}/"))
                            || exe.starts_with(&format!("{prefix}\\"))
                            || exe.starts_with(prefix)
                                && exe
                                    .as_bytes()
                                    .get(prefix.len())
                                    .is_some_and(|&b| b == b'.' || b == b'-' || b == b'_')
                    }
                } else {
                    exe == pat
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum OutboundTarget {
    #[default]
    DefaultOutbound,
    Node(NodeId),
    Chain(ChainId),
    Group(GroupId),
    Direct,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRule {
    pub id: RuleId,
    pub display_name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    pub matcher: AppMatcher,
    pub target: OutboundTarget,
    #[serde(default = "default_true")]
    pub force_dns_hijack: bool,
    #[serde(default)]
    pub include_child_processes: bool,
    #[serde(default)]
    pub app_icon_path: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl AppRule {
    pub fn new(
        display_name: impl Into<String>,
        matcher: AppMatcher,
        target: OutboundTarget,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::now_v7(),
            display_name: display_name.into(),
            enabled: true,
            priority: 100,
            matcher,
            target,
            force_dns_hijack: true,
            include_child_processes: false,
            app_icon_path: None,
            created_at: now,
            updated_at: now,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficRuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    DomainWildcard,
    IpCidr,
    SrcIpCidr,
    IpSuffix,
    GeoSite,
    GeoIp,
    IpAsn,
    DstPort,
    SrcPort,
    Network,
    ProcessName,
    ProcessPath,
    RuleSet,
    LogicalAnd,
    LogicalOr,
    LogicalNot,
}

impl TrafficRuleKind {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Domain => crate::i18n::tr("完整域名 (DOMAIN)", "Domain (DOMAIN)"),
            Self::DomainSuffix => {
                crate::i18n::tr("域名后缀 (DOMAIN-SUFFIX)", "Domain suffix (DOMAIN-SUFFIX)")
            }
            Self::DomainKeyword => crate::i18n::tr(
                "域名关键字 (DOMAIN-KEYWORD)",
                "Domain keyword (DOMAIN-KEYWORD)",
            ),
            Self::DomainRegex => {
                crate::i18n::tr("域名正则 (DOMAIN-REGEX)", "Domain regex (DOMAIN-REGEX)")
            }
            Self::DomainWildcard => crate::i18n::tr(
                "通配符域名 (DOMAIN-WILDCARD)",
                "Domain wildcard (DOMAIN-WILDCARD)",
            ),
            Self::IpCidr => crate::i18n::tr("目标网段 (IP-CIDR)", "Destination CIDR (IP-CIDR)"),
            Self::SrcIpCidr => {
                crate::i18n::tr("源 IP 网段 (SRC-IP-CIDR)", "Source CIDR (SRC-IP-CIDR)")
            }
            Self::IpSuffix => crate::i18n::tr("IP 后缀 (IP-SUFFIX)", "IP suffix (IP-SUFFIX)"),
            Self::GeoSite => crate::i18n::tr("GeoSite 域名集", "GeoSite domain set"),
            Self::GeoIp => crate::i18n::tr("GeoIP 国家/地区", "GeoIP country/region"),
            Self::IpAsn => crate::i18n::tr("自治系统号 (IP-ASN)", "Autonomous system (IP-ASN)"),
            Self::DstPort => crate::i18n::tr("目标端口 (DST-PORT)", "Destination port (DST-PORT)"),
            Self::SrcPort => crate::i18n::tr("源端口 (SRC-PORT)", "Source port (SRC-PORT)"),
            Self::Network => crate::i18n::tr("传输层协议 (NETWORK)", "Transport (NETWORK)"),
            Self::ProcessName => {
                crate::i18n::tr("进程名称 (PROCESS-NAME)", "Process name (PROCESS-NAME)")
            }
            Self::ProcessPath => {
                crate::i18n::tr("进程路径 (PROCESS-PATH)", "Process path (PROCESS-PATH)")
            }
            Self::RuleSet => crate::i18n::tr("规则集 (RULE-SET)", "Rule set (RULE-SET)"),
            Self::LogicalAnd => crate::i18n::tr("逻辑与复合 (AND)", "Logical AND"),
            Self::LogicalOr => crate::i18n::tr("逻辑或复合 (OR)", "Logical OR"),
            Self::LogicalNot => crate::i18n::tr("逻辑非复合 (NOT)", "Logical NOT"),
        }
    }

    pub fn clash_type_name(self) -> &'static str {
        match self {
            Self::Domain => "DOMAIN",
            Self::DomainSuffix => "DOMAIN-SUFFIX",
            Self::DomainKeyword => "DOMAIN-KEYWORD",
            Self::DomainRegex => "DOMAIN-REGEX",
            Self::DomainWildcard => "DOMAIN-WILDCARD",
            Self::IpCidr => "IP-CIDR",
            Self::SrcIpCidr => "SRC-IP-CIDR",
            Self::IpSuffix => "IP-SUFFIX",
            Self::GeoSite => "GEOSITE",
            Self::GeoIp => "GEOIP",
            Self::IpAsn => "IP-ASN",
            Self::DstPort => "DST-PORT",
            Self::SrcPort => "SRC-PORT",
            Self::Network => "NETWORK",
            Self::ProcessName => "PROCESS-NAME",
            Self::ProcessPath => "PROCESS-PATH",
            Self::RuleSet => "RULE-SET",
            Self::LogicalAnd => "AND",
            Self::LogicalOr => "OR",
            Self::LogicalNot => "NOT",
        }
    }

    pub const fn all() -> [TrafficRuleKind; 20] {
        [
            Self::Domain,
            Self::DomainSuffix,
            Self::DomainKeyword,
            Self::DomainRegex,
            Self::DomainWildcard,
            Self::IpCidr,
            Self::SrcIpCidr,
            Self::IpSuffix,
            Self::GeoSite,
            Self::GeoIp,
            Self::IpAsn,
            Self::DstPort,
            Self::SrcPort,
            Self::Network,
            Self::ProcessName,
            Self::ProcessPath,
            Self::RuleSet,
            Self::LogicalAnd,
            Self::LogicalOr,
            Self::LogicalNot,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficRule {
    pub id: TrafficRuleId,
    pub kind: TrafficRuleKind,
    pub payload: String,
    #[serde(default)]
    pub target: OutboundTarget,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_resolve: bool,
    /// When true (from Clash `,src` modifier on `GEOIP` / `IP-ASN`), matches source IP instead of destination IP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub source_match: bool,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remark: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sub_id: Option<SubId>,
}

impl TrafficRule {
    pub fn new(kind: TrafficRuleKind, payload: impl Into<String>, target: OutboundTarget) -> Self {
        Self {
            id: Uuid::now_v7(),
            kind,
            payload: payload.into(),
            target,
            no_resolve: false,
            source_match: false,
            enabled: true,
            priority: 100,
            remark: String::new(),
            source_sub_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleProvider {
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_rule_behavior")]
    pub behavior: String,
    #[serde(default = "default_rule_format")]
    pub format: String,
    /// Inline rule entries when imported from a Clash `type: inline` rule-provider.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_payload: Vec<String>,
    /// Local path when imported from a Clash `type: file` rule-provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sub_id: Option<SubId>,
}

fn default_rule_behavior() -> String {
    "domain".to_string()
}

fn default_rule_format() -> String {
    "yaml".to_string()
}

impl RuleProvider {
    pub fn new(
        name: impl Into<String>,
        url: impl Into<String>,
        behavior: impl Into<String>,
        format: impl Into<String>,
    ) -> Self {
        let raw_url = url.into();
        let raw_fmt = format.into();
        let safe_fmt = normalize_ruleset_format(&raw_fmt, &raw_url)
            .unwrap_or("yaml")
            .to_string();
        let raw_beh = behavior.into();
        let safe_beh = normalize_ruleset_behavior(&raw_beh).to_string();
        Self {
            name: name.into(),
            url: raw_url,
            behavior: safe_beh,
            format: safe_fmt,
            inline_payload: Vec::new(),
            file_path: None,
            updated_at: None,
            enabled: true,
            source_sub_id: None,
        }
    }

    pub fn new_inline(
        name: impl Into<String>,
        behavior: impl Into<String>,
        inline_payload: Vec<String>,
    ) -> Self {
        let raw_beh = behavior.into();
        Self {
            name: name.into(),
            url: String::new(),
            behavior: normalize_ruleset_behavior(&raw_beh).to_string(),
            format: "inline".to_string(),
            inline_payload,
            file_path: None,
            updated_at: None,
            enabled: true,
            source_sub_id: None,
        }
    }

    pub fn new_file(
        name: impl Into<String>,
        file_path: impl Into<String>,
        behavior: impl Into<String>,
        format: impl Into<String>,
    ) -> Self {
        let path_str = file_path.into();
        let raw_fmt = format.into();
        let safe_fmt = normalize_ruleset_format(&raw_fmt, &path_str)
            .unwrap_or("yaml")
            .to_string();
        let raw_beh = behavior.into();
        Self {
            name: name.into(),
            url: String::new(),
            behavior: normalize_ruleset_behavior(&raw_beh).to_string(),
            format: safe_fmt,
            inline_payload: Vec::new(),
            file_path: Some(path_str),
            updated_at: None,
            enabled: true,
            source_sub_id: None,
        }
    }

    pub fn sanitized_stem(&self) -> String {
        sanitize_ruleset_stem(&self.name)
    }
}

/// Sanitizes an untrusted rule-set/provider name into a safe single filename stem (`[A-Za-z0-9_-]`,
/// capped at 80 chars, never `.` / `..` / containing path separators).
pub fn sanitize_ruleset_stem(name: &str) -> String {
    let safe: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    let trimmed = safe.trim_matches('_');
    if trimmed.is_empty() {
        "ruleset".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Strict allowlist for rule-provider file formats / extensions (blocks path traversal via `format`).
pub fn normalize_ruleset_format(format: &str, url: &str) -> Option<&'static str> {
    let f = format.trim().to_ascii_lowercase();
    match f.as_str() {
        "srs" | "binary" => Some("srs"),
        "mrs" => Some("mrs"),
        "yaml" | "yml" => Some("yaml"),
        "text" | "txt" | "list" => Some("txt"),
        "" => {
            let lower = url.trim().to_ascii_lowercase();
            let path_part = lower.split(['?', '#']).next().unwrap_or("");
            if path_part.ends_with(".srs") {
                Some("srs")
            } else if path_part.ends_with(".mrs") {
                Some("mrs")
            } else if path_part.ends_with(".txt") || path_part.ends_with(".list") {
                Some("txt")
            } else {
                Some("yaml")
            }
        }
        _ => None,
    }
}

/// Normalizes rule-provider `behavior` into an allowlisted value.
pub fn normalize_ruleset_behavior(behavior: &str) -> &'static str {
    match behavior.trim().to_ascii_lowercase().as_str() {
        "ipcidr" | "ip-cidr" => "ipcidr",
        "classical" => "classical",
        _ => "domain",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum OnDemandNetworkType {
    WifiSsid(String),
    Ethernet,
    #[default]
    AnyWifi,
}

impl OnDemandNetworkType {
    pub fn summary(&self) -> String {
        match self {
            Self::WifiSsid(ssid) => format!("Wi-Fi: {ssid}"),
            Self::Ethernet => crate::i18n::tr("有线以太网", "Wired Ethernet").to_string(),
            Self::AnyWifi => crate::i18n::tr("任意 Wi-Fi", "Any Wi-Fi").to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum OnDemandAction {
    #[default]
    Connect,
    Disconnect,
    SwitchMode(RoutingMode),
}

impl OnDemandAction {
    pub fn summary(&self) -> String {
        match self {
            Self::Connect => crate::i18n::tr("开启代理", "Connect proxy").to_string(),
            Self::Disconnect => crate::i18n::tr("断开代理", "Disconnect proxy").to_string(),
            Self::SwitchMode(mode) => {
                crate::trf!("切换模式: {}", "Switch mode: {}", mode.display_name())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnDemandRule {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub network_type: OnDemandNetworkType,
    #[serde(default)]
    pub action: OnDemandAction,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl OnDemandRule {
    pub fn new(
        name: impl Into<String>,
        network_type: OnDemandNetworkType,
        action: OnDemandAction,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            name: name.into(),
            network_type,
            action,
            enabled: true,
        }
    }
}
