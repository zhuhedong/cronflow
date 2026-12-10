use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub type NodeId = Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    Vless,
    Vmess,
    Hysteria2,
    TuicV5,
    AnyTls,
    Shadowsocks,
    WireGuard,
    Trojan,
    Socks5,
    #[serde(alias = "http")]
    HttpProxy,
    Ssh,
    Ssr,
    Snell,
    Hysteria,
    Mieru,
}

impl ProtocolKind {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Vless => "VLESS",
            Self::Vmess => "VMess",
            Self::Hysteria2 => "Hysteria2",
            Self::TuicV5 => "TUIC v5",
            Self::AnyTls => "AnyTLS",
            Self::Shadowsocks => "Shadowsocks",
            Self::WireGuard => "WireGuard",
            Self::Trojan => "Trojan",
            Self::Socks5 => "SOCKS5",
            Self::HttpProxy => "HTTP Proxy",
            Self::Ssh => "SSH",
            Self::Ssr => "ShadowsocksR",
            Self::Snell => "Snell",
            Self::Hysteria => "Hysteria v1",
            Self::Mieru => "Mieru",
        }
    }

    pub fn short_badge(self) -> &'static str {
        match self {
            Self::Vless => "VLESS",
            Self::Vmess => "VMESS",
            Self::Hysteria2 => "HY2",
            Self::TuicV5 => "TUIC5",
            Self::AnyTls => "ANYTLS",
            Self::Shadowsocks => "SS",
            Self::WireGuard => "WG",
            Self::Trojan => "TROJAN",
            Self::Socks5 => "SOCKS5",
            Self::HttpProxy => "HTTP",
            Self::Ssh => "SSH",
            Self::Ssr => "SSR",
            Self::Snell => "SNELL",
            Self::Hysteria => "HY1",
            Self::Mieru => "MIERU",
        }
    }

    pub const fn all() -> [ProtocolKind; 15] {
        [
            Self::Vless,
            Self::Vmess,
            Self::Hysteria2,
            Self::TuicV5,
            Self::AnyTls,
            Self::Shadowsocks,
            Self::WireGuard,
            Self::Trojan,
            Self::Socks5,
            Self::HttpProxy,
            Self::Ssh,
            Self::Ssr,
            Self::Snell,
            Self::Hysteria,
            Self::Mieru,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityConfig {
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub spider_x: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TlsSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub insecure: bool,
    /// uTLS browser client fingerprint (e.g. `chrome`, `firefox`, `safari`).
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// Optional TLS server certificate SHA-256 pin (distinct from uTLS browser fingerprint).
    #[serde(default)]
    pub cert_sha256_pin: Option<String>,
    #[serde(default)]
    pub reality: Option<RealityConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TransportSettings {
    #[default]
    Tcp,
    Ws {
        path: String,
        #[serde(default)]
        host: Option<String>,
    },
    Grpc {
        service_name: String,
    },
    HttpUpgrade {
        path: String,
        #[serde(default)]
        host: Option<String>,
    },
    Xhttp {
        path: String,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        mode: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessConfig {
    pub uuid: String,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub tls: TlsSettings,
    #[serde(default)]
    pub transport: TransportSettings,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hysteria2Obfs {
    #[serde(rename = "type")]
    pub obfs_type: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortHopping {
    pub start_port: u16,
    pub end_port: u16,
    #[serde(default = "default_hop_interval")]
    pub hop_interval_secs: u32,
}

fn default_hop_interval() -> u32 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hysteria2Config {
    pub password: String,
    #[serde(default)]
    pub obfs: Option<Hysteria2Obfs>,
    #[serde(default)]
    pub up_mbps: Option<u32>,
    #[serde(default)]
    pub down_mbps: Option<u32>,
    #[serde(default)]
    pub port_hopping: Option<PortHopping>,
    #[serde(default)]
    pub tls: TlsSettings,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuicV5Config {
    pub uuid: String,
    pub password: String,
    #[serde(default = "default_cc")]
    pub congestion_control: String,
    #[serde(default = "default_udp_relay")]
    pub udp_relay_mode: String,
    #[serde(default)]
    pub zero_rtt: bool,
    #[serde(default)]
    pub tls: TlsSettings,
}

fn default_cc() -> String {
    "bbr".to_string()
}

fn default_udp_relay() -> String {
    "native".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowsocksConfig {
    pub method: String,
    pub password: String,
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(default)]
    pub plugin_opts: Option<String>,
}

impl ShadowsocksConfig {
    pub fn is_ss2022(&self) -> bool {
        self.method.starts_with("2022-blake3-")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardConfig {
    pub private_key: String,
    pub peer_public_key: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default = "default_wg_addrs")]
    pub local_addresses: Vec<String>,
    #[serde(default = "default_wg_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub reserved: Option<[u8; 3]>,
}

fn default_wg_addrs() -> Vec<String> {
    vec!["10.0.0.2/32".to_string()]
}

fn default_wg_mtu() -> u16 {
    1280
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrojanConfig {
    pub password: String,
    #[serde(default)]
    pub tls: TlsSettings,
    #[serde(default)]
    pub transport: TransportSettings,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socks5Config {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub tls: Option<TlsSettings>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnyTlsConfig {
    pub password: String,
    #[serde(default)]
    pub tls: TlsSettings,
    #[serde(default)]
    pub idle_session_check_interval_secs: Option<u32>,
    #[serde(default)]
    pub idle_session_timeout_secs: Option<u32>,
    #[serde(default)]
    pub min_idle_session: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmessConfig {
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub alter_id: u16,
    #[serde(default = "default_vmess_security")]
    pub security: String,
    #[serde(default)]
    pub tls: TlsSettings,
    #[serde(default)]
    pub transport: TransportSettings,
}

fn default_vmess_security() -> String {
    "auto".to_string()
}

impl Default for VmessConfig {
    fn default() -> Self {
        Self {
            uuid: String::new(),
            alter_id: 0,
            security: default_vmess_security(),
            tls: TlsSettings::default(),
            transport: TransportSettings::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HttpProxyConfig {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub tls: TlsSettings,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshConfig {
    #[serde(default = "default_ssh_user")]
    pub user: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub host_key: Option<String>,
}

fn default_ssh_user() -> String {
    "root".to_string()
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            user: default_ssh_user(),
            password: None,
            private_key: None,
            host_key: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsrConfig {
    #[serde(default = "default_ssr_cipher")]
    pub method: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_ssr_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub protocol_param: Option<String>,
    #[serde(default = "default_ssr_obfs")]
    pub obfs: String,
    #[serde(default)]
    pub obfs_param: Option<String>,
}

fn default_ssr_cipher() -> String {
    "aes-256-cfb".to_string()
}

fn default_ssr_protocol() -> String {
    "origin".to_string()
}

fn default_ssr_obfs() -> String {
    "plain".to_string()
}

impl Default for SsrConfig {
    fn default() -> Self {
        Self {
            method: default_ssr_cipher(),
            password: String::new(),
            protocol: default_ssr_protocol(),
            protocol_param: None,
            obfs: default_ssr_obfs(),
            obfs_param: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnellConfig {
    #[serde(default)]
    pub psk: String,
    #[serde(default = "default_snell_version")]
    pub version: u8,
    #[serde(default)]
    pub obfs_mode: Option<String>,
    #[serde(default)]
    pub obfs_host: Option<String>,
}

fn default_snell_version() -> u8 {
    4
}

impl Default for SnellConfig {
    fn default() -> Self {
        Self {
            psk: String::new(),
            version: default_snell_version(),
            obfs_mode: None,
            obfs_host: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hysteria1Config {
    #[serde(default)]
    pub auth_str: String,
    #[serde(default = "default_hy1_proto")]
    pub protocol: String,
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default = "default_hy1_up_mbps")]
    pub up_mbps: Option<u32>,
    #[serde(default = "default_hy1_down_mbps")]
    pub down_mbps: Option<u32>,
    #[serde(default = "default_hy1_tls")]
    pub tls: TlsSettings,
}

fn default_hy1_proto() -> String {
    "udp".to_string()
}

fn default_hy1_up_mbps() -> Option<u32> {
    Some(50)
}

fn default_hy1_down_mbps() -> Option<u32> {
    Some(200)
}

fn default_hy1_tls() -> TlsSettings {
    TlsSettings {
        enabled: true,
        ..Default::default()
    }
}

impl Default for Hysteria1Config {
    fn default() -> Self {
        Self {
            auth_str: String::new(),
            protocol: default_hy1_proto(),
            obfs: None,
            up_mbps: default_hy1_up_mbps(),
            down_mbps: default_hy1_down_mbps(),
            tls: default_hy1_tls(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MieruConfig {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_mieru_transport")]
    pub transport: String,
    #[serde(default)]
    pub multiplexing: Option<String>,
    #[serde(default)]
    pub port_range: Option<String>,
}

fn default_mieru_transport() -> String {
    "TCP".to_string()
}

impl Default for MieruConfig {
    fn default() -> Self {
        Self {
            username: String::new(),
            password: String::new(),
            transport: default_mieru_transport(),
            multiplexing: None,
            port_range: None,
        }
    }
}

/// Optional dialer-level enhancements (smux/yamux/h2mux multiplexing, ECH, mTLS, TCP Fast Open).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NodeDialOptions {
    #[serde(default)]
    pub mux_enabled: bool,
    #[serde(default)]
    pub mux_protocol: Option<String>,
    #[serde(default)]
    pub mux_max_streams: Option<u16>,
    #[serde(default)]
    pub ech_enabled: bool,
    #[serde(default)]
    pub ech_config: Option<String>,
    #[serde(default)]
    pub mtls_cert_pem: Option<String>,
    #[serde(default)]
    pub mtls_key_pem: Option<String>,
    #[serde(default)]
    pub tfo: bool,
    #[serde(default)]
    pub udp_over_tcp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum ProtocolConfig {
    Vless(VlessConfig),
    Vmess(VmessConfig),
    Hysteria2(Hysteria2Config),
    TuicV5(TuicV5Config),
    AnyTls(AnyTlsConfig),
    Shadowsocks(ShadowsocksConfig),
    WireGuard(WireGuardConfig),
    Trojan(TrojanConfig),
    Socks5(Socks5Config),
    #[serde(alias = "http")]
    HttpProxy(HttpProxyConfig),
    Ssh(SshConfig),
    Ssr(SsrConfig),
    Snell(SnellConfig),
    Hysteria(Hysteria1Config),
    Mieru(MieruConfig),
}

impl ProtocolConfig {
    pub fn kind(&self) -> ProtocolKind {
        match self {
            Self::Vless(_) => ProtocolKind::Vless,
            Self::Vmess(_) => ProtocolKind::Vmess,
            Self::Hysteria2(_) => ProtocolKind::Hysteria2,
            Self::TuicV5(_) => ProtocolKind::TuicV5,
            Self::AnyTls(_) => ProtocolKind::AnyTls,
            Self::Shadowsocks(_) => ProtocolKind::Shadowsocks,
            Self::WireGuard(_) => ProtocolKind::WireGuard,
            Self::Trojan(_) => ProtocolKind::Trojan,
            Self::Socks5(_) => ProtocolKind::Socks5,
            Self::HttpProxy(_) => ProtocolKind::HttpProxy,
            Self::Ssh(_) => ProtocolKind::Ssh,
            Self::Ssr(_) => ProtocolKind::Ssr,
            Self::Snell(_) => ProtocolKind::Snell,
            Self::Hysteria(_) => ProtocolKind::Hysteria,
            Self::Mieru(_) => ProtocolKind::Mieru,
        }
    }
}

/// Optional server-side private fields used ONLY for VPS server config reverse export.
/// Strictly excluded from client outbound compilation and share-link export.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ServerReverseHints {
    #[serde(default)]
    pub reality_private_key: Option<String>,
    #[serde(default)]
    pub wireguard_server_private_key: Option<String>,
    #[serde(default)]
    pub tls_cert_path: Option<String>,
    #[serde(default)]
    pub tls_key_path: Option<String>,
    #[serde(default)]
    pub acme_domain: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub reality_handshake_dest: Option<String>,
}

impl std::fmt::Debug for ServerReverseHints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerReverseHints")
            .field(
                "reality_private_key",
                &self.reality_private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "wireguard_server_private_key",
                &self.wireguard_server_private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tls_cert_path", &self.tls_cert_path)
            .field("tls_key_path", &self.tls_key_path)
            .field("acme_domain", &self.acme_domain)
            .field("listen_port", &self.listen_port)
            .field("reality_handshake_dest", &self.reality_handshake_dest)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NodeProbeCache {
    #[serde(default)]
    pub tcping_ms: Option<u32>,
    #[serde(default)]
    pub http204_ms: Option<u32>,
    #[serde(default)]
    pub exit_ip: Option<String>,
    #[serde(default)]
    pub exit_region: Option<String>,
    #[serde(default)]
    pub checked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneNode {
    pub id: NodeId,
    pub name: String,
    #[serde(default = "default_group")]
    pub group: String,
    pub server: String,
    pub port: u16,
    pub protocol: ProtocolConfig,
    #[serde(default)]
    pub dial_opts: NodeDialOptions,
    #[serde(default)]
    pub source_sub_id: Option<Uuid>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub reverse_hints: ServerReverseHints,
    #[serde(default)]
    pub probe_cache: NodeProbeCache,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn default_group() -> String {
    "独立节点".to_string()
}

/// Encrypted credential payload extracted from a node before writing to SQLite.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct NodeSecretPayload {
    pub primary_secret: Option<String>,
    pub secondary_secret: Option<String>,
    pub preshared_secret: Option<String>,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    #[serde(default)]
    pub mtls_private_key: Option<String>,
    #[serde(default)]
    pub plugin_opts: Option<String>,
    #[serde(default)]
    pub ech_config: Option<String>,
    pub reverse_hints: ServerReverseHints,
}

impl std::fmt::Debug for NodeSecretPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeSecretPayload")
            .field("primary_secret", &self.primary_secret.as_ref().map(|_| "[REDACTED]"))
            .field("secondary_secret", &self.secondary_secret.as_ref().map(|_| "[REDACTED]"))
            .field("preshared_secret", &self.preshared_secret.as_ref().map(|_| "[REDACTED]"))
            .field("reality_public_key", &self.reality_public_key.as_ref().map(|_| "[REDACTED]"))
            .field("reality_short_id", &self.reality_short_id.as_ref().map(|_| "[REDACTED]"))
            .field("mtls_private_key", &self.mtls_private_key.as_ref().map(|_| "[REDACTED]"))
            .field("plugin_opts", &self.plugin_opts.as_ref().map(|_| "[REDACTED]"))
            .field("ech_config", &self.ech_config.as_ref().map(|_| "[REDACTED]"))
            .field("reverse_hints", &self.reverse_hints)
            .finish()
    }
}

impl Drop for NodeSecretPayload {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for s in [
            &mut self.primary_secret,
            &mut self.secondary_secret,
            &mut self.preshared_secret,
            &mut self.reality_public_key,
            &mut self.reality_short_id,
            &mut self.mtls_private_key,
            &mut self.plugin_opts,
            &mut self.ech_config,
            &mut self.reverse_hints.reality_private_key,
            &mut self.reverse_hints.wireguard_server_private_key,
        ].into_iter().flatten() {
            s.zeroize();
        }
    }
}

fn scrub_tls_reality(tls: &mut TlsSettings, secrets: &mut NodeSecretPayload) {
    if let Some(reality) = &mut tls.reality {
        secrets.reality_public_key = Some(std::mem::take(&mut reality.public_key));
        secrets.reality_short_id = Some(std::mem::take(&mut reality.short_id));
    }
}

fn rehydrate_tls_reality(tls: &mut TlsSettings, secrets: &mut NodeSecretPayload) {
    if let Some(reality) = &mut tls.reality {
        if let Some(pbk) = secrets.reality_public_key.take() {
            reality.public_key = pbk;
        }
        if let Some(sid) = secrets.reality_short_id.take() {
            reality.short_id = sid;
        }
    }
}

impl StandaloneNode {
    pub fn new(
        name: impl Into<String>,
        server: impl Into<String>,
        port: u16,
        protocol: ProtocolConfig,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::now_v7(),
            name: name.into(),
            group: default_group(),
            server: server.into(),
            port,
            protocol,
            dial_opts: NodeDialOptions::default(),
            source_sub_id: None,
            tags: Vec::new(),
            notes: String::new(),
            reverse_hints: ServerReverseHints::default(),
            probe_cache: NodeProbeCache::default(),
            created_at: now,
            updated_at: now,
        }
    }

    pub fn protocol_kind(&self) -> ProtocolKind {
        self.protocol.kind()
    }

    /// Splits sensitive secrets out of the node so the public JSON written to SQLite contains zero plaintext credentials.
    pub fn split_for_storage(&self) -> (StandaloneNode, NodeSecretPayload) {
        let mut scrubbed = self.clone();
        let mut secrets = NodeSecretPayload::default();
        secrets.reverse_hints = scrubbed.reverse_hints.clone();
        secrets.mtls_private_key = scrubbed.dial_opts.mtls_key_pem.take();
        secrets.ech_config = scrubbed.dial_opts.ech_config.take();
        scrubbed.reverse_hints = ServerReverseHints::default();

        match &mut scrubbed.protocol {
            ProtocolConfig::Vless(cfg) => {
                secrets.primary_secret = Some(std::mem::take(&mut cfg.uuid));
                scrub_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::Hysteria2(cfg) => {
                secrets.primary_secret = Some(std::mem::take(&mut cfg.password));
                if let Some(obfs) = &mut cfg.obfs {
                    secrets.secondary_secret = Some(std::mem::take(&mut obfs.password));
                }
                scrub_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::TuicV5(cfg) => {
                secrets.primary_secret = Some(std::mem::take(&mut cfg.uuid));
                secrets.secondary_secret = Some(std::mem::take(&mut cfg.password));
                scrub_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::AnyTls(cfg) => {
                secrets.primary_secret = Some(std::mem::take(&mut cfg.password));
                scrub_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::Shadowsocks(cfg) => {
                secrets.primary_secret = Some(std::mem::take(&mut cfg.password));
                secrets.plugin_opts = cfg.plugin_opts.take();
            }
            ProtocolConfig::WireGuard(cfg) => {
                secrets.primary_secret = Some(std::mem::take(&mut cfg.private_key));
                secrets.secondary_secret = Some(std::mem::take(&mut cfg.peer_public_key));
                secrets.preshared_secret = cfg.preshared_key.take();
            }
            ProtocolConfig::Trojan(cfg) => {
                secrets.primary_secret = Some(std::mem::take(&mut cfg.password));
                scrub_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::Socks5(cfg) => {
                secrets.primary_secret = cfg.username.take();
                secrets.secondary_secret = cfg.password.take();
                if let Some(tls) = &mut cfg.tls {
                    scrub_tls_reality(tls, &mut secrets);
                }
            }
            ProtocolConfig::Vmess(cfg) => {
                secrets.primary_secret = Some(std::mem::take(&mut cfg.uuid));
                scrub_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::HttpProxy(cfg) => {
                secrets.primary_secret = cfg.username.take();
                secrets.secondary_secret = cfg.password.take();
                scrub_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::Ssh(cfg) => {
                secrets.primary_secret = cfg.password.take();
                secrets.secondary_secret = cfg.private_key.take();
                secrets.preshared_secret = cfg.host_key.take();
            }
            ProtocolConfig::Ssr(cfg) => {
                secrets.primary_secret = Some(std::mem::take(&mut cfg.password));
                secrets.secondary_secret = cfg.protocol_param.take();
                secrets.preshared_secret = cfg.obfs_param.take();
            }
            ProtocolConfig::Snell(cfg) => {
                secrets.primary_secret = Some(std::mem::take(&mut cfg.psk));
            }
            ProtocolConfig::Hysteria(cfg) => {
                secrets.primary_secret = Some(std::mem::take(&mut cfg.auth_str));
                secrets.secondary_secret = cfg.obfs.take();
                scrub_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::Mieru(cfg) => {
                secrets.primary_secret = Some(std::mem::take(&mut cfg.username));
                secrets.secondary_secret = Some(std::mem::take(&mut cfg.password));
            }
        }

        (scrubbed, secrets)
    }

    /// Rehydrates a scrubbed node with its decrypted secret payload.
    pub fn rehydrate_secrets(&mut self, mut secrets: NodeSecretPayload) {
        self.reverse_hints = std::mem::take(&mut secrets.reverse_hints);
        if let Some(mtls_key) = secrets.mtls_private_key.take() {
            self.dial_opts.mtls_key_pem = Some(mtls_key);
        }
        if let Some(ech_cfg) = secrets.ech_config.take() {
            self.dial_opts.ech_config = Some(ech_cfg);
        }
        match &mut self.protocol {
            ProtocolConfig::Vless(cfg) => {
                if let Some(uuid) = secrets.primary_secret.take() {
                    cfg.uuid = uuid;
                }
                rehydrate_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::Vmess(cfg) => {
                if let Some(uuid) = secrets.primary_secret.take() {
                    cfg.uuid = uuid;
                }
                rehydrate_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::Hysteria2(cfg) => {
                if let Some(pw) = secrets.primary_secret.take() {
                    cfg.password = pw;
                }
                if let (Some(obfs), Some(obfs_pw)) = (&mut cfg.obfs, secrets.secondary_secret.take()) {
                    obfs.password = obfs_pw;
                }
                rehydrate_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::TuicV5(cfg) => {
                if let Some(uuid) = secrets.primary_secret.take() {
                    cfg.uuid = uuid;
                }
                if let Some(pw) = secrets.secondary_secret.take() {
                    cfg.password = pw;
                }
                rehydrate_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::AnyTls(cfg) => {
                if let Some(pw) = secrets.primary_secret.take() {
                    cfg.password = pw;
                }
                rehydrate_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::Shadowsocks(cfg) => {
                if let Some(pw) = secrets.primary_secret.take() {
                    cfg.password = pw;
                }
                if let Some(opts) = secrets.plugin_opts.take() {
                    cfg.plugin_opts = Some(opts);
                }
            }
            ProtocolConfig::WireGuard(cfg) => {
                if let Some(priv_key) = secrets.primary_secret.take() {
                    cfg.private_key = priv_key;
                }
                if let Some(peer_pub) = secrets.secondary_secret.take() {
                    cfg.peer_public_key = peer_pub;
                }
                cfg.preshared_key = secrets.preshared_secret.take();
            }
            ProtocolConfig::Trojan(cfg) => {
                if let Some(pw) = secrets.primary_secret.take() {
                    cfg.password = pw;
                }
                rehydrate_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::Socks5(cfg) => {
                cfg.username = secrets.primary_secret.take();
                cfg.password = secrets.secondary_secret.take();
                if let Some(tls) = &mut cfg.tls {
                    rehydrate_tls_reality(tls, &mut secrets);
                }
            }
            ProtocolConfig::HttpProxy(cfg) => {
                cfg.username = secrets.primary_secret.take();
                cfg.password = secrets.secondary_secret.take();
                rehydrate_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::Ssh(cfg) => {
                cfg.password = secrets.primary_secret.take();
                cfg.private_key = secrets.secondary_secret.take();
                cfg.host_key = secrets.preshared_secret.take();
            }
            ProtocolConfig::Ssr(cfg) => {
                if let Some(pw) = secrets.primary_secret.take() {
                    cfg.password = pw;
                }
                cfg.protocol_param = secrets.secondary_secret.take();
                cfg.obfs_param = secrets.preshared_secret.take();
            }
            ProtocolConfig::Snell(cfg) => {
                if let Some(psk) = secrets.primary_secret.take() {
                    cfg.psk = psk;
                }
            }
            ProtocolConfig::Hysteria(cfg) => {
                if let Some(auth) = secrets.primary_secret.take() {
                    cfg.auth_str = auth;
                }
                cfg.obfs = secrets.secondary_secret.take();
                rehydrate_tls_reality(&mut cfg.tls, &mut secrets);
            }
            ProtocolConfig::Mieru(cfg) => {
                if let Some(u) = secrets.primary_secret.take() {
                    cfg.username = u;
                }
                if let Some(p) = secrets.secondary_secret.take() {
                    cfg.password = p;
                }
            }
        }
    }
}
