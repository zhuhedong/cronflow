use chrono::Utc;
use coreflow_ir::{
    AnyTlsConfig, CoreKind, HttpProxyConfig, Hysteria1Config, Hysteria2Config, Hysteria2Obfs,
    MieruConfig, NodeId, OutboundTarget, PortHopping, ProtocolConfig, ProtocolKind, RealityConfig,
    ServerReverseHints, ShadowsocksConfig, SnellConfig, Socks5Config, SshConfig, SsrConfig,
    StandaloneNode, TlsSettings, TransportSettings, TrojanConfig, TuicV5Config, VlessConfig,
    VmessConfig, WireGuardConfig, generate_reality_keypair,
};
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use uuid::Uuid;

use crate::app::CoreFlowApp;
use crate::i18n::{UiLang, tr};
use crate::kubai::{KubaiHoverExt as _, KubaiIcon, KubaiIconName};
use crate::views::{alert_banner, btn_icon, btn_icon_muted, btn_icon_primary};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKindChoice {
    Tcp,
    Ws,
    Grpc,
    HttpUpgrade,
    Xhttp,
}

impl TransportKindChoice {
    fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Ws => "WebSocket",
            Self::Grpc => "gRPC",
            Self::HttpUpgrade => "HTTPUpgrade",
            Self::Xhttp => "XHTTP",
        }
    }

    fn all() -> [Self; 5] {
        [
            Self::Tcp,
            Self::Ws,
            Self::Grpc,
            Self::HttpUpgrade,
            Self::Xhttp,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsModeChoice {
    None,
    Tls,
    Reality,
}

impl TlsModeChoice {
    fn label(self) -> &'static str {
        match self {
            Self::None => "关闭",
            Self::Tls => "TLS",
            Self::Reality => "Reality",
        }
    }
}

/// Interactive state for the right-side Visual Node Editor Drawer supporting all 11 protocols
/// plus the segregated `ServerReverseHints` section for VPS server config generation.
pub struct NodeEditorState {
    pub editing_node_id: Option<NodeId>,
    pub protocol: ProtocolKind,

    // Common metadata
    pub name_input: Entity<InputState>,
    pub group_input: Entity<InputState>,
    pub server_input: Entity<InputState>,
    pub port_input: Entity<InputState>,
    pub tags_input: Entity<InputState>,
    pub notes_input: Entity<InputState>,

    // Shared auth inputs
    pub uuid_input: Entity<InputState>,
    pub password_input: Entity<InputState>,
    pub username_input: Entity<InputState>,

    // VLESS / VMess / Trojan transport & flow
    pub vless_flow: String,
    pub vmess_alter_id_input: Entity<InputState>,
    pub vmess_security: String,
    pub transport_kind: TransportKindChoice,
    pub transport_path_input: Entity<InputState>,
    pub transport_host_input: Entity<InputState>,
    pub grpc_service_input: Entity<InputState>,

    // TLS & Reality
    pub tls_mode: TlsModeChoice,
    pub sni_input: Entity<InputState>,
    pub alpn_input: Entity<InputState>,
    pub fp_input: Entity<InputState>,
    pub cert_sha256_pin_input: Entity<InputState>,
    pub tls_insecure: bool,
    pub reality_pbk_input: Entity<InputState>,
    pub reality_sid_input: Entity<InputState>,
    pub reality_spx_input: Entity<InputState>,

    // Hysteria2
    pub hy2_obfs_password_input: Entity<InputState>,
    pub hy2_up_mbps_input: Entity<InputState>,
    pub hy2_down_mbps_input: Entity<InputState>,
    pub hy2_hop_start_input: Entity<InputState>,
    pub hy2_hop_end_input: Entity<InputState>,
    pub hy2_hop_interval_input: Entity<InputState>,

    // TUIC v5
    pub tuic_cc: String,
    pub tuic_udp_mode: String,
    pub tuic_zero_rtt: bool,
    pub tuic_disable_sni: bool,

    // AnyTLS
    pub anytls_idle_check_input: Entity<InputState>,
    pub anytls_idle_timeout_input: Entity<InputState>,
    pub anytls_min_idle_input: Entity<InputState>,

    // Shadowsocks
    pub ss_method_input: Entity<InputState>,
    pub ss_plugin_input: Entity<InputState>,
    pub ss_plugin_opts_input: Entity<InputState>,

    // WireGuard
    pub wg_priv_key_input: Entity<InputState>,
    pub wg_peer_pub_key_input: Entity<InputState>,
    pub wg_psk_input: Entity<InputState>,
    pub wg_local_addrs_input: Entity<InputState>,
    pub wg_mtu_input: Entity<InputState>,
    pub wg_reserved_input: Entity<InputState>,

    // SSH
    pub ssh_user_input: Entity<InputState>,
    pub ssh_private_key_input: Entity<InputState>,
    pub ssh_key_passphrase_input: Entity<InputState>,
    pub ssh_host_key_input: Entity<InputState>,

    // SSR / Snell / Hysteria v1 / Mieru
    pub ssr_protocol_input: Entity<InputState>,
    pub ssr_protocol_param_input: Entity<InputState>,
    pub ssr_obfs_input: Entity<InputState>,
    pub ssr_obfs_param_input: Entity<InputState>,
    pub snell_version: u8,
    pub snell_obfs_mode_input: Entity<InputState>,
    pub snell_obfs_host_input: Entity<InputState>,
    pub hy1_protocol: String,
    pub hy1_obfs_input: Entity<InputState>,
    pub mieru_transport: String,
    pub mieru_multiplexing_input: Entity<InputState>,
    pub mieru_port_range_input: Entity<InputState>,

    // Dialer-level enhancements (UDP / Mux / TFO / UoT / Upstream Dialer)
    pub dial_udp: bool,
    pub dial_mux_enabled: bool,
    pub dial_tfo: bool,
    pub dial_udp_over_tcp: bool,
    pub dial_upstream: Option<OutboundTarget>,

    // VPS Server Reverse Hints (strictly excluded from client compilation & share links)
    pub show_reverse_hints: bool,
    pub rev_reality_priv_key_input: Entity<InputState>,
    pub rev_wg_server_priv_key_input: Entity<InputState>,
    pub rev_listen_port_input: Entity<InputState>,
    pub rev_acme_domain_input: Entity<InputState>,
    pub rev_tls_cert_input: Entity<InputState>,
    pub rev_tls_key_input: Entity<InputState>,

    pub validation_error: Option<String>,
}

fn make_input(
    initial: impl Into<String>,
    placeholder: impl Into<SharedString>,
    window: &mut Window,
    cx: &mut App,
) -> Entity<InputState> {
    let init = initial.into();
    let ph = placeholder.into();
    cx.new(|cx| {
        let mut s = InputState::new(window, cx).placeholder(ph);
        if !init.is_empty() {
            s.set_value(init, window, cx);
        }
        s
    })
}

fn make_masked_input(
    initial: impl Into<String>,
    placeholder: impl Into<SharedString>,
    window: &mut Window,
    cx: &mut App,
) -> Entity<InputState> {
    let init = initial.into();
    let ph = placeholder.into();
    cx.new(|cx| {
        let mut s = InputState::new(window, cx).placeholder(ph).masked(true);
        if !init.is_empty() {
            s.set_value(init, window, cx);
        }
        s
    })
}

impl NodeEditorState {
    pub fn open_new(window: &mut Window, cx: &mut App) -> Self {
        let default_uuid = Uuid::new_v4().to_string();
        Self {
            editing_node_id: None,
            protocol: ProtocolKind::Vless,
            name_input: make_input("", "节点名称，如：日本-东京-Reality", window, cx),
            group_input: make_input("独立节点", "分组名", window, cx),
            server_input: make_input("", "服务器域名或 IP，如 jp.example.com", window, cx),
            port_input: make_input("443", "端口 (1-65535)", window, cx),
            tags_input: make_input("", "标签，逗号分隔，如：低延迟,家宽", window, cx),
            notes_input: make_input("", "节点备注（可选）", window, cx),
            uuid_input: make_input(default_uuid, "UUID", window, cx),
            password_input: make_masked_input("", "连接密码 / PSK", window, cx),
            username_input: make_input("", "用户名（可选）", window, cx),
            vless_flow: "xtls-rprx-vision".to_string(),
            vmess_alter_id_input: make_input("0", "AlterID (推荐 0)", window, cx),
            vmess_security: "auto".to_string(),
            transport_kind: TransportKindChoice::Tcp,
            transport_path_input: make_input("/", "传输路径，如 /ws", window, cx),
            transport_host_input: make_input("", "Host 头（可选）", window, cx),
            grpc_service_input: make_input("", "gRPC ServiceName", window, cx),
            tls_mode: TlsModeChoice::Reality,
            sni_input: make_input("www.apple.com", "SNI / 握手伪装域名", window, cx),
            alpn_input: make_input("", "ALPN 逗号分隔，如 h2,http/1.1", window, cx),
            fp_input: make_input("chrome", "uTLS 指纹，如 chrome / safari", window, cx),
            cert_sha256_pin_input: make_input(
                "",
                "证书 SHA-256 指纹 Pin（可选，Hysteria2 / TLS）",
                window,
                cx,
            ),
            tls_insecure: false,
            reality_pbk_input: make_input("", "Reality PublicKey (Base64URL)", window, cx),
            reality_sid_input: make_input("", "Reality ShortID (Hex)", window, cx),
            reality_spx_input: make_input("/", "SpiderX 路径（可选）", window, cx),
            hy2_obfs_password_input: make_masked_input(
                "",
                "Salamander 混淆密码（留空不混淆）",
                window,
                cx,
            ),
            hy2_up_mbps_input: make_input("", "上行带宽 Mbps（可选）", window, cx),
            hy2_down_mbps_input: make_input("", "下行带宽 Mbps（可选）", window, cx),
            hy2_hop_start_input: make_input("", "跳跃起始端口，如 20000", window, cx),
            hy2_hop_end_input: make_input("", "跳跃结束端口，如 30000", window, cx),
            hy2_hop_interval_input: make_input("30", "跳跃间隔（秒）", window, cx),
            tuic_cc: "bbr".to_string(),
            tuic_udp_mode: "native".to_string(),
            tuic_zero_rtt: false,
            tuic_disable_sni: false,
            anytls_idle_check_input: make_input("30", "空闲检测间隔（秒，可选）", window, cx),
            anytls_idle_timeout_input: make_input("30", "空闲会话超时（秒，可选）", window, cx),
            anytls_min_idle_input: make_input("0", "最小保持空闲连接数（可选）", window, cx),
            ss_method_input: make_input("2022-blake3-aes-128-gcm", "加密方式", window, cx),
            ss_plugin_input: make_input("", "SIP003 插件名（可选）", window, cx),
            ss_plugin_opts_input: make_input("", "插件参数（可选）", window, cx),
            wg_priv_key_input: make_masked_input("", "WireGuard 客户端私钥", window, cx),
            wg_peer_pub_key_input: make_input("", "服务端对端公钥", window, cx),
            wg_psk_input: make_masked_input("", "预共享密钥 PresharedKey（可选）", window, cx),
            wg_local_addrs_input: make_input("10.0.0.2/32", "本地隧道 CIDR，逗号分隔", window, cx),
            wg_mtu_input: make_input("1280", "MTU (默认 1280)", window, cx),
            wg_reserved_input: make_input("", "Reserved 三字节，如 1,2,3（可选）", window, cx),
            ssh_user_input: make_input("root", "SSH 登录用户名", window, cx),
            ssh_private_key_input: make_masked_input(
                "",
                "OpenSSH 私钥 PEM 内容（可选）",
                window,
                cx,
            ),
            ssh_key_passphrase_input: make_masked_input(
                "",
                "SSH 私钥口令 Passphrase（可选）",
                window,
                cx,
            ),
            ssh_host_key_input: make_input("", "服务端 HostKey 指纹（可选）", window, cx),
            ssr_protocol_input: make_input(
                "origin",
                "SSR 协议插件，如 auth_aes128_md5",
                window,
                cx,
            ),
            ssr_protocol_param_input: make_input("", "协议参数 protocol-param（可选）", window, cx),
            ssr_obfs_input: make_input("plain", "SSR 混淆插件，如 tls1.2_ticket_auth", window, cx),
            ssr_obfs_param_input: make_input("", "混淆参数 obfs-param（可选）", window, cx),
            snell_version: 4,
            snell_obfs_mode_input: make_input("", "混淆模式 http / tls（留空关闭）", window, cx),
            snell_obfs_host_input: make_input("", "混淆 Host 域名（可选）", window, cx),
            hy1_protocol: "udp".to_string(),
            hy1_obfs_input: make_input("", "xplus 混淆口令（可选）", window, cx),
            mieru_transport: "TCP".to_string(),
            mieru_multiplexing_input: make_input(
                "MULTIPLEXING_MEDIUM",
                "多路复用级别（如 MULTIPLEXING_HIGH）",
                window,
                cx,
            ),
            mieru_port_range_input: make_input(
                "",
                "端口段，如 2012-2022（留空用单端口）",
                window,
                cx,
            ),
            dial_udp: true,
            dial_mux_enabled: false,
            dial_tfo: false,
            dial_udp_over_tcp: false,
            dial_upstream: None,
            show_reverse_hints: false,
            rev_reality_priv_key_input: make_masked_input(
                "",
                "VPS 服务端 Reality 私钥",
                window,
                cx,
            ),
            rev_wg_server_priv_key_input: make_masked_input(
                "",
                "VPS WireGuard 服务端私钥",
                window,
                cx,
            ),
            rev_listen_port_input: make_input("", "服务端监听端口（默认同客户端端口）", window, cx),
            rev_acme_domain_input: make_input("", "ACME 自动签发域名（可选）", window, cx),
            rev_tls_cert_input: make_input(
                "",
                "证书路径，如 /etc/ssl/certs/fullchain.pem",
                window,
                cx,
            ),
            rev_tls_key_input: make_input(
                "",
                "私钥路径，如 /etc/ssl/private/privkey.pem",
                window,
                cx,
            ),
            validation_error: None,
        }
    }

    pub fn open_edit(node: &StandaloneNode, window: &mut Window, cx: &mut App) -> Self {
        let mut st = Self::open_new(window, cx);
        st.editing_node_id = Some(node.id);
        st.protocol = node.protocol_kind();
        st.name_input = make_input(&node.name, "节点名称", window, cx);
        st.group_input = make_input(&node.group, "分组名", window, cx);
        st.server_input = make_input(&node.server, "服务器地址", window, cx);
        st.port_input = make_input(node.port.to_string(), "端口", window, cx);
        st.tags_input = make_input(node.tags.join(", "), "标签", window, cx);
        st.notes_input = make_input(&node.notes, "备注", window, cx);
        st.dial_udp = node.dial_opts.udp;
        st.dial_mux_enabled = node.dial_opts.mux_enabled;
        st.dial_tfo = node.dial_opts.tfo;
        st.dial_udp_over_tcp = node.dial_opts.udp_over_tcp;
        st.dial_upstream = node.dial_opts.dialer.clone();

        // Pre-fill ServerReverseHints
        let rh = &node.reverse_hints;
        st.show_reverse_hints = rh.reality_private_key.is_some()
            || rh.wireguard_server_private_key.is_some()
            || rh.acme_domain.is_some()
            || rh.tls_cert_path.is_some();
        st.rev_reality_priv_key_input = make_masked_input(
            rh.reality_private_key.as_deref().unwrap_or(""),
            "VPS 服务端 Reality 私钥",
            window,
            cx,
        );
        st.rev_wg_server_priv_key_input = make_masked_input(
            rh.wireguard_server_private_key.as_deref().unwrap_or(""),
            "VPS WireGuard 服务端私钥",
            window,
            cx,
        );
        st.rev_listen_port_input = make_input(
            rh.listen_port.map(|p| p.to_string()).unwrap_or_default(),
            "服务端监听端口",
            window,
            cx,
        );
        st.rev_acme_domain_input = make_input(
            rh.acme_domain.as_deref().unwrap_or(""),
            "ACME 域名",
            window,
            cx,
        );
        st.rev_tls_cert_input = make_input(
            rh.tls_cert_path.as_deref().unwrap_or(""),
            "证书路径",
            window,
            cx,
        );
        st.rev_tls_key_input = make_input(
            rh.tls_key_path.as_deref().unwrap_or(""),
            "私钥路径",
            window,
            cx,
        );

        match &node.protocol {
            ProtocolConfig::Vless(cfg) => {
                st.uuid_input = make_input(&cfg.uuid, "UUID", window, cx);
                st.vless_flow = cfg.flow.clone().unwrap_or_default();
                st.populate_tls(&cfg.tls, window, cx);
                st.populate_transport(&cfg.transport, window, cx);
            }
            ProtocolConfig::Vmess(cfg) => {
                st.uuid_input = make_input(&cfg.uuid, "UUID", window, cx);
                st.vmess_alter_id_input =
                    make_input(cfg.alter_id.to_string(), "AlterID", window, cx);
                st.vmess_security = if cfg.security.is_empty() {
                    "auto".to_string()
                } else {
                    cfg.security.clone()
                };
                st.populate_tls(&cfg.tls, window, cx);
                st.populate_transport(&cfg.transport, window, cx);
            }
            ProtocolConfig::Hysteria2(cfg) => {
                st.password_input = make_masked_input(&cfg.password, "密码", window, cx);
                if let Some(obfs) = &cfg.obfs {
                    st.hy2_obfs_password_input =
                        make_masked_input(&obfs.password, "Salamander 混淆密码", window, cx);
                }
                if let Some(up) = cfg.up_mbps {
                    st.hy2_up_mbps_input = make_input(up.to_string(), "上行 Mbps", window, cx);
                }
                if let Some(down) = cfg.down_mbps {
                    st.hy2_down_mbps_input = make_input(down.to_string(), "下行 Mbps", window, cx);
                }
                if let Some(hop) = &cfg.port_hopping {
                    st.hy2_hop_start_input =
                        make_input(hop.start_port.to_string(), "起始端口", window, cx);
                    st.hy2_hop_end_input =
                        make_input(hop.end_port.to_string(), "结束端口", window, cx);
                    st.hy2_hop_interval_input =
                        make_input(hop.hop_interval_secs.to_string(), "间隔秒", window, cx);
                }
                st.populate_tls(&cfg.tls, window, cx);
            }
            ProtocolConfig::TuicV5(cfg) => {
                st.uuid_input = make_input(&cfg.uuid, "UUID", window, cx);
                st.password_input = make_masked_input(&cfg.password, "密码", window, cx);
                st.tuic_cc = cfg.congestion_control.clone();
                st.tuic_udp_mode = cfg.udp_relay_mode.clone();
                st.tuic_zero_rtt = cfg.zero_rtt;
                st.tuic_disable_sni = cfg.disable_sni;
                st.populate_tls(&cfg.tls, window, cx);
            }
            ProtocolConfig::AnyTls(cfg) => {
                st.password_input = make_masked_input(&cfg.password, "AnyTLS 密码", window, cx);
                st.anytls_idle_check_input = make_input(
                    cfg.idle_session_check_interval_secs
                        .map(|v| v.to_string())
                        .unwrap_or_default(),
                    "空闲检测间隔（秒）",
                    window,
                    cx,
                );
                st.anytls_idle_timeout_input = make_input(
                    cfg.idle_session_timeout_secs
                        .map(|v| v.to_string())
                        .unwrap_or_default(),
                    "空闲会话超时（秒）",
                    window,
                    cx,
                );
                st.anytls_min_idle_input = make_input(
                    cfg.min_idle_session
                        .map(|v| v.to_string())
                        .unwrap_or_default(),
                    "最小空闲会话数",
                    window,
                    cx,
                );
                st.populate_tls(&cfg.tls, window, cx);
            }
            ProtocolConfig::Shadowsocks(cfg) => {
                st.ss_method_input = make_input(&cfg.method, "加密方式", window, cx);
                st.password_input = make_masked_input(&cfg.password, "密码 / PSK", window, cx);
                st.ss_plugin_input =
                    make_input(cfg.plugin.as_deref().unwrap_or(""), "插件名", window, cx);
                st.ss_plugin_opts_input = make_input(
                    cfg.plugin_opts.as_deref().unwrap_or(""),
                    "插件参数",
                    window,
                    cx,
                );
            }
            ProtocolConfig::WireGuard(cfg) => {
                st.wg_priv_key_input =
                    make_masked_input(&cfg.private_key, "客户端私钥", window, cx);
                st.wg_peer_pub_key_input =
                    make_input(&cfg.peer_public_key, "服务端公钥", window, cx);
                st.wg_psk_input = make_masked_input(
                    cfg.preshared_key.as_deref().unwrap_or(""),
                    "预共享密钥",
                    window,
                    cx,
                );
                st.wg_local_addrs_input =
                    make_input(cfg.local_addresses.join(", "), "隧道地址", window, cx);
                st.wg_mtu_input = make_input(cfg.mtu.to_string(), "MTU", window, cx);
                if let Some(res) = cfg.reserved {
                    st.wg_reserved_input = make_input(
                        format!("{},{},{}", res[0], res[1], res[2]),
                        "Reserved",
                        window,
                        cx,
                    );
                }
            }
            ProtocolConfig::Trojan(cfg) => {
                st.password_input = make_masked_input(&cfg.password, "Trojan 密码", window, cx);
                st.populate_tls(&cfg.tls, window, cx);
                st.populate_transport(&cfg.transport, window, cx);
            }
            ProtocolConfig::Socks5(cfg) => {
                st.username_input =
                    make_input(cfg.username.as_deref().unwrap_or(""), "用户名", window, cx);
                st.password_input =
                    make_masked_input(cfg.password.as_deref().unwrap_or(""), "密码", window, cx);
                if let Some(ref tls) = cfg.tls {
                    st.populate_tls(tls, window, cx);
                } else {
                    st.tls_mode = TlsModeChoice::None;
                }
            }
            ProtocolConfig::HttpProxy(cfg) => {
                st.username_input = make_input(
                    cfg.username.as_deref().unwrap_or(""),
                    "HTTP 用户名（可选）",
                    window,
                    cx,
                );
                st.password_input = make_masked_input(
                    cfg.password.as_deref().unwrap_or(""),
                    "HTTP 密码（可选）",
                    window,
                    cx,
                );
                st.populate_tls(&cfg.tls, window, cx);
            }
            ProtocolConfig::Ssh(cfg) => {
                st.ssh_user_input = make_input(&cfg.user, "SSH 用户名", window, cx);
                st.password_input = make_masked_input(
                    cfg.password.as_deref().unwrap_or(""),
                    "SSH 密码（可选）",
                    window,
                    cx,
                );
                st.ssh_private_key_input = make_masked_input(
                    cfg.private_key.as_deref().unwrap_or(""),
                    "SSH 私钥内容（可选）",
                    window,
                    cx,
                );
                st.ssh_key_passphrase_input = make_masked_input(
                    cfg.private_key_passphrase.as_deref().unwrap_or(""),
                    "SSH 私钥口令（可选）",
                    window,
                    cx,
                );
                st.ssh_host_key_input = make_input(
                    cfg.host_key.as_deref().unwrap_or(""),
                    "HostKey（可选）",
                    window,
                    cx,
                );
            }
            ProtocolConfig::Ssr(cfg) => {
                st.ss_method_input = make_input(&cfg.method, "SSR 加密方式", window, cx);
                st.password_input = make_masked_input(&cfg.password, "SSR 密码", window, cx);
                st.ssr_protocol_input = make_input(&cfg.protocol, "协议插件", window, cx);
                st.ssr_protocol_param_input = make_input(
                    cfg.protocol_param.as_deref().unwrap_or(""),
                    "协议参数",
                    window,
                    cx,
                );
                st.ssr_obfs_input = make_input(&cfg.obfs, "混淆插件", window, cx);
                st.ssr_obfs_param_input = make_input(
                    cfg.obfs_param.as_deref().unwrap_or(""),
                    "混淆参数",
                    window,
                    cx,
                );
            }
            ProtocolConfig::Snell(cfg) => {
                st.password_input = make_masked_input(&cfg.psk, "Snell PSK", window, cx);
                st.snell_version = cfg.version.clamp(3, 5);
                st.snell_obfs_mode_input = make_input(
                    cfg.obfs_mode.as_deref().unwrap_or(""),
                    "混淆模式",
                    window,
                    cx,
                );
                st.snell_obfs_host_input = make_input(
                    cfg.obfs_host.as_deref().unwrap_or(""),
                    "混淆 Host",
                    window,
                    cx,
                );
            }
            ProtocolConfig::Hysteria(cfg) => {
                st.password_input = make_masked_input(&cfg.auth_str, "auth-str", window, cx);
                st.hy1_protocol = cfg.protocol.clone();
                st.hy1_obfs_input =
                    make_input(cfg.obfs.as_deref().unwrap_or(""), "混淆口令", window, cx);
                if let Some(up) = cfg.up_mbps {
                    st.hy2_up_mbps_input = make_input(up.to_string(), "上行 Mbps", window, cx);
                }
                if let Some(down) = cfg.down_mbps {
                    st.hy2_down_mbps_input = make_input(down.to_string(), "下行 Mbps", window, cx);
                }
                st.populate_tls(&cfg.tls, window, cx);
            }
            ProtocolConfig::Mieru(cfg) => {
                st.username_input = make_input(&cfg.username, "Mieru 用户名", window, cx);
                st.password_input = make_masked_input(&cfg.password, "Mieru 密码", window, cx);
                st.mieru_transport = cfg.transport.clone();
                st.mieru_multiplexing_input = make_input(
                    cfg.multiplexing.as_deref().unwrap_or("MULTIPLEXING_MEDIUM"),
                    "多路复用级别",
                    window,
                    cx,
                );
                st.mieru_port_range_input = make_input(
                    cfg.port_range.as_deref().unwrap_or(""),
                    "端口段",
                    window,
                    cx,
                );
            }
        }
        st
    }

    fn populate_tls(&mut self, tls: &TlsSettings, window: &mut Window, cx: &mut App) {
        self.tls_mode = if tls.reality.is_some() {
            TlsModeChoice::Reality
        } else if tls.enabled {
            TlsModeChoice::Tls
        } else {
            TlsModeChoice::None
        };
        self.sni_input = make_input(tls.server_name.as_deref().unwrap_or(""), "SNI", window, cx);
        self.alpn_input = make_input(tls.alpn.join(","), "ALPN", window, cx);
        self.fp_input = make_input(
            tls.fingerprint.as_deref().unwrap_or(""),
            "uTLS 指纹",
            window,
            cx,
        );
        self.cert_sha256_pin_input = make_input(
            tls.cert_sha256_pin.as_deref().unwrap_or(""),
            "证书 SHA-256 指纹 Pin（可选）",
            window,
            cx,
        );
        self.tls_insecure = tls.insecure;
        if let Some(r) = &tls.reality {
            self.reality_pbk_input = make_input(&r.public_key, "Reality PublicKey", window, cx);
            self.reality_sid_input = make_input(&r.short_id, "Reality ShortID", window, cx);
            self.reality_spx_input =
                make_input(r.spider_x.as_deref().unwrap_or(""), "SpiderX", window, cx);
        }
    }

    fn populate_transport(
        &mut self,
        transport: &TransportSettings,
        window: &mut Window,
        cx: &mut App,
    ) {
        match transport {
            TransportSettings::Tcp => self.transport_kind = TransportKindChoice::Tcp,
            TransportSettings::Ws { path, host } => {
                self.transport_kind = TransportKindChoice::Ws;
                self.transport_path_input = make_input(path, "WS 路径", window, cx);
                self.transport_host_input =
                    make_input(host.as_deref().unwrap_or(""), "Host", window, cx);
            }
            TransportSettings::Grpc { service_name } => {
                self.transport_kind = TransportKindChoice::Grpc;
                self.grpc_service_input = make_input(service_name, "ServiceName", window, cx);
            }
            TransportSettings::HttpUpgrade { path, host } => {
                self.transport_kind = TransportKindChoice::HttpUpgrade;
                self.transport_path_input = make_input(path, "Path", window, cx);
                self.transport_host_input =
                    make_input(host.as_deref().unwrap_or(""), "Host", window, cx);
            }
            TransportSettings::Xhttp { path, host, .. } => {
                self.transport_kind = TransportKindChoice::Xhttp;
                self.transport_path_input = make_input(path, "Path", window, cx);
                self.transport_host_input =
                    make_input(host.as_deref().unwrap_or(""), "Host", window, cx);
            }
        }
    }

    /// Validates form inputs and builds a strongly-typed `StandaloneNode`.
    pub fn build_node(
        &self,
        existing: Option<&StandaloneNode>,
        cx: &App,
    ) -> Result<StandaloneNode, String> {
        let name = read_trimmed(&self.name_input, cx);
        let group = {
            let g = read_trimmed(&self.group_input, cx);
            if g.is_empty() {
                "独立节点".to_string()
            } else {
                g
            }
        };
        let server = read_trimmed(&self.server_input, cx);
        let port_str = read_trimmed(&self.port_input, cx);

        if name.is_empty() {
            return Err("节点名称不能为空".to_string());
        }
        if server.is_empty() {
            return Err("服务器地址（IP 或域名）不能为空".to_string());
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| "端口号无效（需为 1–65535 的整数）".to_string())?;
        if port == 0 {
            return Err("端口号不能为 0".to_string());
        }

        let tags: Vec<String> = read_trimmed(&self.tags_input, cx)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let notes = read_trimmed(&self.notes_input, cx);

        let protocol = match self.protocol {
            ProtocolKind::Vless => {
                let uuid = read_trimmed(&self.uuid_input, cx);
                if uuid.is_empty() {
                    return Err("VLESS 节点必须填写 UUID".to_string());
                }
                if Uuid::parse_str(&uuid).is_err() {
                    return Err("VLESS UUID 格式无效（需为标准 UUID）".to_string());
                }
                let tls = self.read_tls_settings(true, cx)?;
                let transport = self.read_transport(existing, cx);
                ProtocolConfig::Vless(VlessConfig {
                    uuid,
                    flow: opt_non_empty(&self.vless_flow),
                    tls,
                    transport,
                })
            }
            ProtocolKind::Vmess => {
                let uuid = read_trimmed(&self.uuid_input, cx);
                if uuid.is_empty() {
                    return Err("VMess 节点必须填写 UUID".to_string());
                }
                if Uuid::parse_str(&uuid).is_err() {
                    return Err("VMess UUID 格式无效（需为标准 UUID）".to_string());
                }
                let alter_id_raw = read_trimmed(&self.vmess_alter_id_input, cx);
                let alter_id = if alter_id_raw.is_empty() {
                    0
                } else {
                    alter_id_raw
                        .parse::<u16>()
                        .map_err(|_| "VMess AlterID 需为非负整数".to_string())?
                };
                let mut tls = self.read_tls_settings(false, cx)?;
                tls.reality = None;
                let transport = self.read_transport(existing, cx);
                ProtocolConfig::Vmess(VmessConfig {
                    uuid,
                    alter_id,
                    security: if self.vmess_security.is_empty() {
                        "auto".to_string()
                    } else {
                        self.vmess_security.clone()
                    },
                    tls,
                    transport,
                })
            }
            ProtocolKind::Hysteria2 => {
                let password = read_trimmed(&self.password_input, cx);
                if password.is_empty() {
                    return Err("Hysteria2 节点必须填写鉴权密码".to_string());
                }
                let obfs_pw = read_trimmed(&self.hy2_obfs_password_input, cx);
                let obfs = if obfs_pw.is_empty() {
                    None
                } else {
                    Some(Hysteria2Obfs {
                        obfs_type: "salamander".to_string(),
                        password: obfs_pw,
                    })
                };
                let up_mbps = parse_opt_u32(&self.hy2_up_mbps_input, "上行带宽", cx)?;
                let down_mbps = parse_opt_u32(&self.hy2_down_mbps_input, "下行带宽", cx)?;

                let hop_start = read_trimmed(&self.hy2_hop_start_input, cx);
                let hop_end = read_trimmed(&self.hy2_hop_end_input, cx);
                let port_hopping = if hop_start.is_empty() && hop_end.is_empty() {
                    None
                } else {
                    let s: u16 = hop_start
                        .parse()
                        .map_err(|_| "端口跳跃起始端口无效".to_string())?;
                    let e: u16 = hop_end
                        .parse()
                        .map_err(|_| "端口跳跃结束端口无效".to_string())?;
                    if s == 0 || e < s {
                        return Err("端口跳跃范围需满足 0 < 起始端口 <= 结束端口".to_string());
                    }
                    let interval = read_trimmed(&self.hy2_hop_interval_input, cx)
                        .parse::<u32>()
                        .unwrap_or(30)
                        .max(5);
                    Some(PortHopping {
                        start_port: s,
                        end_port: e,
                        hop_interval_secs: interval,
                    })
                };
                let mut tls = self.read_tls_settings(false, cx)?;
                tls.enabled = true;
                tls.reality = None;
                ProtocolConfig::Hysteria2(Hysteria2Config {
                    password,
                    obfs,
                    up_mbps,
                    down_mbps,
                    port_hopping,
                    tls,
                })
            }
            ProtocolKind::TuicV5 => {
                let uuid = read_trimmed(&self.uuid_input, cx);
                let password = read_trimmed(&self.password_input, cx);
                if uuid.is_empty() || password.is_empty() {
                    return Err("TUIC v5 必须填写 UUID 与密码".to_string());
                }
                if Uuid::parse_str(&uuid).is_err() {
                    return Err("TUIC v5 UUID 格式无效（需为标准 UUID）".to_string());
                }
                let mut tls = self.read_tls_settings(false, cx)?;
                tls.enabled = true;
                tls.reality = None;
                if tls.alpn.is_empty() {
                    tls.alpn = vec!["h3".to_string()];
                }
                ProtocolConfig::TuicV5(TuicV5Config {
                    uuid,
                    password,
                    congestion_control: self.tuic_cc.clone(),
                    udp_relay_mode: self.tuic_udp_mode.clone(),
                    zero_rtt: self.tuic_zero_rtt,
                    disable_sni: self.tuic_disable_sni,
                    tls,
                })
            }
            ProtocolKind::AnyTls => {
                let password = read_trimmed(&self.password_input, cx);
                if password.is_empty() {
                    return Err("AnyTLS 节点必须填写鉴权密码".to_string());
                }
                let mut tls = self.read_tls_settings(false, cx)?;
                tls.enabled = true;
                tls.reality = None;
                let idle_check = parse_opt_u32(&self.anytls_idle_check_input, "空闲检测间隔", cx)?;
                let idle_timeout = parse_opt_u32(&self.anytls_idle_timeout_input, "空闲超时", cx)?;
                let min_idle = parse_opt_u32(&self.anytls_min_idle_input, "最小空闲会话数", cx)?;
                ProtocolConfig::AnyTls(AnyTlsConfig {
                    password,
                    tls,
                    idle_session_check_interval_secs: idle_check,
                    idle_session_timeout_secs: idle_timeout,
                    min_idle_session: min_idle,
                })
            }
            ProtocolKind::Shadowsocks => {
                let method = read_trimmed(&self.ss_method_input, cx);
                let password = read_trimmed(&self.password_input, cx);
                if method.is_empty() || password.is_empty() {
                    return Err("Shadowsocks 必须填写加密方式与密码/PSK".to_string());
                }
                ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                    method,
                    password,
                    plugin: opt_non_empty(&read_trimmed(&self.ss_plugin_input, cx)),
                    plugin_opts: opt_non_empty(&read_trimmed(&self.ss_plugin_opts_input, cx)),
                })
            }
            ProtocolKind::WireGuard => {
                let private_key = read_trimmed(&self.wg_priv_key_input, cx);
                let peer_public_key = read_trimmed(&self.wg_peer_pub_key_input, cx);
                if private_key.is_empty() || peer_public_key.is_empty() {
                    return Err("WireGuard 必须填写客户端私钥与服务端公钥".to_string());
                }
                let local_addresses: Vec<String> = read_trimmed(&self.wg_local_addrs_input, cx)
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                let local_addresses = if local_addresses.is_empty() {
                    vec!["10.0.0.2/32".to_string()]
                } else {
                    local_addresses
                };
                let mtu_raw = read_trimmed(&self.wg_mtu_input, cx);
                let mtu: u16 = if mtu_raw.is_empty() {
                    1280
                } else {
                    let parsed = mtu_raw
                        .parse::<u16>()
                        .map_err(|_| "WireGuard MTU 需为 576–9000 的整数".to_string())?;
                    if !(576..=9000).contains(&parsed) {
                        return Err("WireGuard MTU 必须在 576–9000 之间".to_string());
                    }
                    parsed
                };
                let res_raw = read_trimmed(&self.wg_reserved_input, cx);
                let reserved = if res_raw.is_empty() {
                    None
                } else {
                    let nums: Result<Vec<u8>, _> =
                        res_raw.split(',').map(|s| s.trim().parse::<u8>()).collect();
                    let bytes = nums.map_err(|_| {
                        "WireGuard Reserved 需为 3 个 0-255 逗号分隔整数".to_string()
                    })?;
                    if bytes.len() != 3 {
                        return Err("WireGuard Reserved 必须恰好为 3 字节（如 1,2,3）".to_string());
                    }
                    Some([bytes[0], bytes[1], bytes[2]])
                };
                ProtocolConfig::WireGuard(WireGuardConfig {
                    private_key,
                    peer_public_key,
                    preshared_key: opt_non_empty(&read_trimmed(&self.wg_psk_input, cx)),
                    local_addresses,
                    mtu,
                    reserved,
                })
            }
            ProtocolKind::Trojan => {
                let password = read_trimmed(&self.password_input, cx);
                if password.is_empty() {
                    return Err("Trojan 必须填写密码".to_string());
                }
                let mut tls = self.read_tls_settings(false, cx)?;
                tls.enabled = true;
                tls.reality = None;
                let transport = self.read_transport(existing, cx);
                ProtocolConfig::Trojan(TrojanConfig {
                    password,
                    tls,
                    transport,
                })
            }
            ProtocolKind::Socks5 => {
                let mut tls_parsed = self.read_tls_settings(false, cx)?;
                tls_parsed.reality = None;
                let tls = tls_parsed.enabled.then_some(tls_parsed);
                ProtocolConfig::Socks5(Socks5Config {
                    username: opt_non_empty(&read_trimmed(&self.username_input, cx)),
                    password: opt_non_empty(&read_trimmed(&self.password_input, cx)),
                    tls,
                })
            }
            ProtocolKind::HttpProxy => {
                let mut tls = self.read_tls_settings(false, cx)?;
                tls.reality = None;
                ProtocolConfig::HttpProxy(HttpProxyConfig {
                    username: opt_non_empty(&read_trimmed(&self.username_input, cx)),
                    password: opt_non_empty(&read_trimmed(&self.password_input, cx)),
                    tls,
                })
            }
            ProtocolKind::Ssh => {
                let user = {
                    let u = read_trimmed(&self.ssh_user_input, cx);
                    if u.is_empty() { "root".to_string() } else { u }
                };
                let password = opt_non_empty(&read_trimmed(&self.password_input, cx));
                let private_key = opt_non_empty(&read_trimmed(&self.ssh_private_key_input, cx));
                if password.is_none() && private_key.is_none() {
                    return Err("SSH 节点必须填写登录密码或 OpenSSH 私钥".to_string());
                }
                let private_key_passphrase =
                    opt_non_empty(&read_trimmed(&self.ssh_key_passphrase_input, cx));
                let host_key = opt_non_empty(&read_trimmed(&self.ssh_host_key_input, cx));
                ProtocolConfig::Ssh(SshConfig {
                    user,
                    password,
                    private_key,
                    private_key_passphrase,
                    host_key,
                })
            }
            ProtocolKind::Ssr => {
                let method = {
                    let m = read_trimmed(&self.ss_method_input, cx);
                    if m.is_empty() {
                        "aes-256-cfb".to_string()
                    } else {
                        m
                    }
                };
                let password = read_trimmed(&self.password_input, cx);
                if password.is_empty() {
                    return Err("SSR 节点必须填写密码".to_string());
                }
                let protocol = {
                    let p = read_trimmed(&self.ssr_protocol_input, cx);
                    if p.is_empty() {
                        "origin".to_string()
                    } else {
                        p
                    }
                };
                let obfs = {
                    let o = read_trimmed(&self.ssr_obfs_input, cx);
                    if o.is_empty() { "plain".to_string() } else { o }
                };
                ProtocolConfig::Ssr(SsrConfig {
                    method,
                    password,
                    protocol,
                    protocol_param: opt_non_empty(&read_trimmed(
                        &self.ssr_protocol_param_input,
                        cx,
                    )),
                    obfs,
                    obfs_param: opt_non_empty(&read_trimmed(&self.ssr_obfs_param_input, cx)),
                })
            }
            ProtocolKind::Snell => {
                let psk = read_trimmed(&self.password_input, cx);
                if psk.is_empty() {
                    return Err("Snell 节点必须填写 PSK 密钥".to_string());
                }
                ProtocolConfig::Snell(SnellConfig {
                    psk,
                    version: self.snell_version.clamp(1, 5),
                    obfs_mode: opt_non_empty(&read_trimmed(&self.snell_obfs_mode_input, cx)),
                    obfs_host: opt_non_empty(&read_trimmed(&self.snell_obfs_host_input, cx)),
                })
            }
            ProtocolKind::Hysteria => {
                let auth_str = read_trimmed(&self.password_input, cx);
                let up_mbps = parse_opt_u32(&self.hy2_up_mbps_input, "上行带宽", cx)?;
                let down_mbps = parse_opt_u32(&self.hy2_down_mbps_input, "下行带宽", cx)?;
                let mut tls = self.read_tls_settings(false, cx)?;
                tls.enabled = true;
                tls.reality = None;
                ProtocolConfig::Hysteria(Hysteria1Config {
                    auth_str,
                    protocol: if self.hy1_protocol.is_empty() {
                        "udp".to_string()
                    } else {
                        self.hy1_protocol.clone()
                    },
                    obfs: opt_non_empty(&read_trimmed(&self.hy1_obfs_input, cx)),
                    up_mbps,
                    down_mbps,
                    tls,
                })
            }
            ProtocolKind::Mieru => {
                let username = read_trimmed(&self.username_input, cx);
                let password = read_trimmed(&self.password_input, cx);
                if username.is_empty() || password.is_empty() {
                    return Err("Mieru 节点必须填写用户名与密码".to_string());
                }
                ProtocolConfig::Mieru(MieruConfig {
                    username,
                    password,
                    transport: if self.mieru_transport.is_empty() {
                        "TCP".to_string()
                    } else {
                        self.mieru_transport.clone()
                    },
                    multiplexing: opt_non_empty(&read_trimmed(&self.mieru_multiplexing_input, cx)),
                    port_range: opt_non_empty(&read_trimmed(&self.mieru_port_range_input, cx)),
                })
            }
        };

        let listen_port = {
            let raw = read_trimmed(&self.rev_listen_port_input, cx);
            if raw.is_empty() {
                None
            } else {
                let parsed = raw
                    .parse::<u16>()
                    .map_err(|_| "服务端监听端口无效（需为 1–65535）".to_string())?;
                if parsed == 0 {
                    return Err("服务端监听端口不能为 0".to_string());
                }
                Some(parsed)
            }
        };

        let reality_handshake_dest = existing
            .and_then(|old| old.reverse_hints.reality_handshake_dest.clone())
            .or_else(|| opt_non_empty(&read_trimmed(&self.sni_input, cx)));

        let reverse_hints = ServerReverseHints {
            reality_private_key: opt_non_empty(&read_trimmed(&self.rev_reality_priv_key_input, cx)),
            wireguard_server_private_key: opt_non_empty(&read_trimmed(
                &self.rev_wg_server_priv_key_input,
                cx,
            )),
            tls_cert_path: opt_non_empty(&read_trimmed(&self.rev_tls_cert_input, cx)),
            tls_key_path: opt_non_empty(&read_trimmed(&self.rev_tls_key_input, cx)),
            acme_domain: opt_non_empty(&read_trimmed(&self.rev_acme_domain_input, cx)),
            listen_port,
            reality_handshake_dest,
        };

        let dial_opts = merge_editor_dial_opts(
            existing.map(|o| &o.dial_opts),
            self.dial_udp,
            self.dial_mux_enabled,
            self.dial_tfo,
            self.dial_udp_over_tcp,
            self.dial_upstream.clone(),
        );

        let now = Utc::now();
        let node = match existing {
            Some(old) => StandaloneNode {
                id: old.id,
                name,
                group,
                server,
                port,
                protocol,
                dial_opts,
                source_sub_id: old.source_sub_id,
                tags,
                notes,
                reverse_hints,
                probe_cache: old.probe_cache.clone(),
                created_at: old.created_at,
                updated_at: now,
            },
            None => {
                let mut n = StandaloneNode::new(name, server, port, protocol);
                n.group = group;
                n.dial_opts = dial_opts;
                n.tags = tags;
                n.notes = notes;
                n.reverse_hints = reverse_hints;
                n
            }
        };
        Ok(node)
    }

    fn read_tls_settings(&self, allow_reality: bool, cx: &App) -> Result<TlsSettings, String> {
        let sni = opt_non_empty(&read_trimmed(&self.sni_input, cx));
        let alpn: Vec<String> = read_trimmed(&self.alpn_input, cx)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let fingerprint = opt_non_empty(&read_trimmed(&self.fp_input, cx));
        let cert_sha256_pin = opt_non_empty(&read_trimmed(&self.cert_sha256_pin_input, cx));

        let reality = if allow_reality && self.tls_mode == TlsModeChoice::Reality {
            let pbk = read_trimmed(&self.reality_pbk_input, cx);
            if pbk.is_empty() {
                return Err(
                    "Reality 模式必须填写公钥 PublicKey（或点击下方一键生成密钥对）".to_string(),
                );
            }
            let short_id = read_trimmed(&self.reality_sid_input, cx);
            if !short_id.is_empty()
                && (short_id.len() > 16 || !short_id.chars().all(|c| c.is_ascii_hexdigit()))
            {
                return Err(
                    "Reality ShortID 必须为不超过 16 位的十六进制字符串（0-9 / a-f）".to_string(),
                );
            }
            Some(RealityConfig {
                public_key: pbk,
                short_id,
                spider_x: opt_non_empty(&read_trimmed(&self.reality_spx_input, cx)),
            })
        } else {
            None
        };

        Ok(TlsSettings {
            enabled: self.tls_mode != TlsModeChoice::None || reality.is_some(),
            server_name: sni,
            alpn,
            insecure: self.tls_insecure,
            fingerprint,
            cert_sha256_pin,
            reality,
        })
    }

    fn read_transport(&self, existing: Option<&StandaloneNode>, cx: &App) -> TransportSettings {
        let path = {
            let p = read_trimmed(&self.transport_path_input, cx);
            if p.is_empty() { "/".to_string() } else { p }
        };
        let host = opt_non_empty(&read_trimmed(&self.transport_host_input, cx));
        let preserved_xhttp_mode = existing.and_then(|old| match &old.protocol {
            ProtocolConfig::Vless(c) => match &c.transport {
                TransportSettings::Xhttp { mode, .. } => mode.clone(),
                _ => None,
            },
            ProtocolConfig::Vmess(c) => match &c.transport {
                TransportSettings::Xhttp { mode, .. } => mode.clone(),
                _ => None,
            },
            ProtocolConfig::Trojan(c) => match &c.transport {
                TransportSettings::Xhttp { mode, .. } => mode.clone(),
                _ => None,
            },
            _ => None,
        });
        match self.transport_kind {
            TransportKindChoice::Tcp => TransportSettings::Tcp,
            TransportKindChoice::Ws => TransportSettings::Ws { path, host },
            TransportKindChoice::Grpc => TransportSettings::Grpc {
                service_name: read_trimmed(&self.grpc_service_input, cx),
            },
            TransportKindChoice::HttpUpgrade => TransportSettings::HttpUpgrade { path, host },
            TransportKindChoice::Xhttp => TransportSettings::Xhttp {
                path,
                host,
                mode: preserved_xhttp_mode,
            },
        }
    }
}

/// Renders the right-side Visual Node Editor Drawer overlay when `app.node_editor` is `Some`.
pub fn render_node_editor_drawer(
    app: &CoreFlowApp,
    window: &Window,
    cx: &mut Context<CoreFlowApp>,
) -> Option<AnyElement> {
    let editor = app.node_editor.as_ref()?;
    let lang = app.store.ui_lang;
    let theme = cx.theme().clone();
    let is_edit = editor.editing_node_id.is_some();
    let proto = editor.protocol;
    let active_core = app.store.bundle.runtime.active_core;
    let xray_incompatible = active_core == CoreKind::Xray
        && matches!(
            proto,
            ProtocolKind::Hysteria2
                | ProtocolKind::TuicV5
                | ProtocolKind::AnyTls
                | ProtocolKind::Ssh
                | ProtocolKind::Ssr
                | ProtocolKind::Snell
                | ProtocolKind::Hysteria
                | ProtocolKind::Mieru
        );
    let singbox_incompatible = active_core == CoreKind::SingBox
        && matches!(
            proto,
            ProtocolKind::Ssr | ProtocolKind::Snell | ProtocolKind::Mieru
        );

    let viewport_w = window.viewport_size().width;
    let max_drawer_w = (viewport_w - px(48.)).max(px(320.));
    let drawer_w = (viewport_w * 0.56)
        .clamp(px(360.), px(560.))
        .min(max_drawer_w);

    let all_protocols = ProtocolKind::all();

    // Protocol-specific dynamic section
    let protocol_fields: AnyElement = match proto {
        ProtocolKind::Vless => v_flex()
            .gap_3()
            .child(
                v_flex().gap_1().child(field_label("UUID", &theme)).child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(Input::new(&editor.uuid_input)))
                        .child(
                            Button::new("ed-gen-uuid")
                                .small()
                                .outline()
                                .child(btn_icon("ico-ed-gen-uuid", KubaiIconName::Shuffle, cx))
                                .child("随机生成")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    if let Some(ed) = &this.node_editor {
                                        let fresh = Uuid::new_v4().to_string();
                                        ed.uuid_input.update(cx, |s, cx| {
                                            s.set_value(fresh, window, cx);
                                        });
                                        cx.notify();
                                    }
                                }))
                                .with_kubai_hover(),
                        ),
                ),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(field_label("流控 (Flow)", &theme))
                    .child(
                        h_flex().gap_2().children(
                            [("", "无流控"), ("xtls-rprx-vision", "xtls-rprx-vision")]
                                .into_iter()
                                .map(|(val, label)| {
                                    let active = editor.vless_flow == val;
                                    let btn =
                                        Button::new(SharedString::from(format!("ed-flow-{label}")))
                                            .xsmall()
                                            .label(label)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if let Some(ed) = &mut this.node_editor {
                                                    ed.vless_flow = val.to_string();
                                                    cx.notify();
                                                }
                                            }));
                                    if active { btn.primary() } else { btn.outline() }
                                }),
                        ),
                    ),
            )
            .child(render_transport_fields(editor, &theme, cx))
            .child(render_tls_fields(editor, true, true, &theme, cx))
            .into_any_element(),

        ProtocolKind::Vmess => v_flex()
            .gap_3()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "UUID *",
                        &editor.uuid_input,
                        &theme,
                    )))
                    .child(div().w(px(110.)).child(labeled_input(
                        "AlterID",
                        &editor.vmess_alter_id_input,
                        &theme,
                    ))),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(field_label("加密套件 (Security)", &theme))
                    .child(
                        h_flex().gap_1p5().flex_wrap().children(
                            ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"]
                                .into_iter()
                                .map(|sec| {
                                    let active = editor.vmess_security == sec;
                                    let btn = Button::new(SharedString::from(format!(
                                        "ed-vmess-sec-{sec}"
                                    )))
                                    .xsmall()
                                    .label(sec)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(ed) = &mut this.node_editor {
                                            ed.vmess_security = sec.to_string();
                                            cx.notify();
                                        }
                                    }));
                                    if active { btn.primary() } else { btn.outline() }
                                }),
                        ),
                    ),
            )
            .child(render_transport_fields(editor, &theme, cx))
            .child(render_tls_fields(editor, true, false, &theme, cx))
            .into_any_element(),

        ProtocolKind::Hysteria2 => v_flex()
            .gap_3()
            .child(labeled_masked_input(
                "鉴权密码 (Password)",
                &editor.password_input,
                &theme,
            ))
            .child(labeled_masked_input(
                "Salamander 混淆密码（可选）",
                &editor.hy2_obfs_password_input,
                &theme,
            ))
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "上行 Mbps（可选）",
                        &editor.hy2_up_mbps_input,
                        &theme,
                    )))
                    .child(div().flex_1().child(labeled_input(
                        "下行 Mbps（可选）",
                        &editor.hy2_down_mbps_input,
                        &theme,
                    ))),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(field_label("端口跳跃范围 (Port Hopping，可选)", &theme))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .child(Input::new(&editor.hy2_hop_start_input)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child("–"),
                            )
                            .child(div().flex_1().child(Input::new(&editor.hy2_hop_end_input)))
                            .child(
                                div()
                                    .w(px(90.))
                                    .child(Input::new(&editor.hy2_hop_interval_input)),
                            ),
                    ),
            )
            .child(render_tls_fields(editor, false, false, &theme, cx))
            .into_any_element(),

        ProtocolKind::TuicV5 => {
            v_flex()
                .gap_3()
                .child(labeled_input("UUID", &editor.uuid_input, &theme))
                .child(labeled_masked_input(
                    "密码 (Password)",
                    &editor.password_input,
                    &theme,
                ))
                .child(
                    h_flex()
                        .gap_4()
                        .child(
                            v_flex()
                                .gap_1()
                                .child(field_label("拥塞控制", &theme))
                                .child(h_flex().gap_1().children(
                                    ["bbr", "cubic", "new_reno"].into_iter().map(|cc| {
                                        let active = editor.tuic_cc == cc;
                                        let btn =
                                            Button::new(SharedString::from(format!("ed-cc-{cc}")))
                                                .xsmall()
                                                .label(cc)
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if let Some(ed) = &mut this.node_editor {
                                                        ed.tuic_cc = cc.to_string();
                                                        cx.notify();
                                                    }
                                                }));
                                        if active { btn.primary() } else { btn.outline() }
                                    }),
                                )),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(field_label("UDP 转发模式", &theme))
                                .child(h_flex().gap_1().children(
                                    ["native", "quic"].into_iter().map(|mode| {
                                        let active = editor.tuic_udp_mode == mode;
                                        let btn = Button::new(SharedString::from(format!(
                                            "ed-udp-{mode}"
                                        )))
                                        .xsmall()
                                        .label(mode)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(ed) = &mut this.node_editor {
                                                ed.tuic_udp_mode = mode.to_string();
                                                cx.notify();
                                            }
                                        }));
                                        if active { btn.primary() } else { btn.outline() }
                                    }),
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .gap_4()
                        .flex_wrap()
                        .child(
                            Switch::new("ed-tuic-0rtt")
                                .checked(editor.tuic_zero_rtt)
                                .label(tr(lang, "启用 0-RTT 握手", "Enable 0-RTT Handshake"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if let Some(ed) = &mut this.node_editor {
                                        ed.tuic_zero_rtt = !ed.tuic_zero_rtt;
                                        cx.notify();
                                    }
                                })),
                        )
                        .child(
                            Switch::new("ed-tuic-disable-sni")
                                .checked(editor.tuic_disable_sni)
                                .label(tr(lang, "禁用 SNI 发送 (disable_sni)", "Disable SNI"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if let Some(ed) = &mut this.node_editor {
                                        ed.tuic_disable_sni = !ed.tuic_disable_sni;
                                        cx.notify();
                                    }
                                })),
                        ),
                )
                .child(render_tls_fields(editor, false, false, &theme, cx))
                .into_any_element()
        }

        ProtocolKind::AnyTls => v_flex()
            .gap_3()
            .child(labeled_masked_input(
                "鉴权密码 (Password) *",
                &editor.password_input,
                &theme,
            ))
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .flex_wrap()
                    .gap_2()
                    .child(div().flex_1().min_w(px(120.)).child(labeled_input(
                        "空闲检测间隔 (秒)",
                        &editor.anytls_idle_check_input,
                        &theme,
                    )))
                    .child(div().flex_1().min_w(px(120.)).child(labeled_input(
                        "空闲超时 (秒)",
                        &editor.anytls_idle_timeout_input,
                        &theme,
                    )))
                    .child(div().flex_1().min_w(px(120.)).child(labeled_input(
                        "最小空闲连接数",
                        &editor.anytls_min_idle_input,
                        &theme,
                    ))),
            )
            .child(render_tls_fields(editor, false, false, &theme, cx))
            .into_any_element(),

        ProtocolKind::Shadowsocks => v_flex()
            .gap_3()
            .child(
                v_flex()
                    .gap_1()
                    .child(field_label("加密方式（含 SS-2022 常用套件）", &theme))
                    .child(
                        h_flex().gap_1().flex_wrap().children(
                            [
                                "2022-blake3-aes-128-gcm",
                                "2022-blake3-aes-256-gcm",
                                "aes-256-gcm",
                                "chacha20-ietf-poly1305",
                            ]
                            .into_iter()
                            .map(|m| {
                                Button::new(SharedString::from(format!("ed-ss-{m}")))
                                    .xsmall()
                                    .outline()
                                    .label(m)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        if let Some(ed) = &this.node_editor {
                                            ed.ss_method_input.update(cx, |s, cx| {
                                                s.set_value(m, window, cx);
                                            });
                                            cx.notify();
                                        }
                                    }))
                            }),
                        ),
                    )
                    .child(Input::new(&editor.ss_method_input)),
            )
            .child(labeled_masked_input(
                "密码 / SS-2022 PSK",
                &editor.password_input,
                &theme,
            ))
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "SIP003 插件（可选）",
                        &editor.ss_plugin_input,
                        &theme,
                    )))
                    .child(div().flex_1().child(labeled_input(
                        "插件参数（可选）",
                        &editor.ss_plugin_opts_input,
                        &theme,
                    ))),
            )
            .into_any_element(),

        ProtocolKind::WireGuard => v_flex()
            .gap_3()
            .child(labeled_masked_input(
                "客户端私钥 (PrivateKey)",
                &editor.wg_priv_key_input,
                &theme,
            ))
            .child(labeled_input(
                "服务端对端公钥 (PeerPublicKey)",
                &editor.wg_peer_pub_key_input,
                &theme,
            ))
            .child(labeled_masked_input(
                "预共享密钥 (PresharedKey，可选)",
                &editor.wg_psk_input,
                &theme,
            ))
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "隧道地址 CIDR",
                        &editor.wg_local_addrs_input,
                        &theme,
                    )))
                    .child(div().w(px(110.)).child(labeled_input(
                        "MTU",
                        &editor.wg_mtu_input,
                        &theme,
                    ))),
            )
            .child(labeled_input(
                "Reserved 三字节（可选，如 1,2,3）",
                &editor.wg_reserved_input,
                &theme,
            ))
            .into_any_element(),

        ProtocolKind::Trojan => v_flex()
            .gap_3()
            .child(labeled_masked_input(
                "Trojan 密码",
                &editor.password_input,
                &theme,
            ))
            .child(render_transport_fields(editor, &theme, cx))
            .child(render_tls_fields(editor, false, false, &theme, cx))
            .into_any_element(),

        ProtocolKind::Socks5 => v_flex()
            .gap_3()
            .child(labeled_input(
                "用户名（可选）",
                &editor.username_input,
                &theme,
            ))
            .child(labeled_masked_input(
                "密码（可选）",
                &editor.password_input,
                &theme,
            ))
            .child(render_tls_fields(editor, true, false, &theme, cx))
            .into_any_element(),

        ProtocolKind::HttpProxy => v_flex()
            .gap_3()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "HTTP 用户名（可选）",
                        &editor.username_input,
                        &theme,
                    )))
                    .child(div().flex_1().child(labeled_masked_input(
                        "HTTP 密码（可选）",
                        &editor.password_input,
                        &theme,
                    ))),
            )
            .child(render_tls_fields(editor, true, false, &theme, cx))
            .into_any_element(),

        ProtocolKind::Ssh => v_flex()
            .gap_3()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().w(px(160.)).child(labeled_input(
                        "SSH 用户名 *",
                        &editor.ssh_user_input,
                        &theme,
                    )))
                    .child(div().flex_1().child(labeled_masked_input(
                        "登录密码（与私钥二选一）",
                        &editor.password_input,
                        &theme,
                    ))),
            )
            .child(labeled_masked_input(
                tr(
                    lang,
                    "OpenSSH 私钥 PEM（可选）",
                    "OpenSSH Private Key PEM (Optional)",
                ),
                &editor.ssh_private_key_input,
                &theme,
            ))
            .child(labeled_masked_input(
                tr(
                    lang,
                    "SSH 私钥口令 Passphrase（可选）",
                    "Private Key Passphrase (Optional)",
                ),
                &editor.ssh_key_passphrase_input,
                &theme,
            ))
            .child(labeled_input(
                tr(lang, "服务端 HostKey（可选）", "Server HostKey (Optional)"),
                &editor.ssh_host_key_input,
                &theme,
            ))
            .into_any_element(),

        ProtocolKind::Ssr => v_flex()
            .gap_3()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "加密方式 (Cipher)",
                        &editor.ss_method_input,
                        &theme,
                    )))
                    .child(div().flex_1().child(labeled_masked_input(
                        "连接密码 *",
                        &editor.password_input,
                        &theme,
                    ))),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "协议插件 (Protocol)",
                        &editor.ssr_protocol_input,
                        &theme,
                    )))
                    .child(div().flex_1().child(labeled_input(
                        "协议参数（可选）",
                        &editor.ssr_protocol_param_input,
                        &theme,
                    ))),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "混淆插件 (Obfs)",
                        &editor.ssr_obfs_input,
                        &theme,
                    )))
                    .child(div().flex_1().child(labeled_input(
                        "混淆参数（可选）",
                        &editor.ssr_obfs_param_input,
                        &theme,
                    ))),
            )
            .into_any_element(),

        ProtocolKind::Snell => v_flex()
            .gap_3()
            .child(labeled_masked_input(
                "Snell PSK 密钥 *",
                &editor.password_input,
                &theme,
            ))
            .child(
                v_flex()
                    .gap_1()
                    .child(field_label("Snell 协议版本", &theme))
                    .child(
                        h_flex()
                            .gap_1p5()
                            .children([3u8, 4, 5].into_iter().map(|ver| {
                                let active = editor.snell_version == ver;
                                let btn =
                                    Button::new(SharedString::from(format!("ed-snell-v{ver}")))
                                        .xsmall()
                                        .label(format!("v{ver}"))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(ed) = &mut this.node_editor {
                                                ed.snell_version = ver;
                                                cx.notify();
                                            }
                                        }));
                                if active { btn.primary() } else { btn.outline() }
                            })),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "混淆模式（http / tls，可选）",
                        &editor.snell_obfs_mode_input,
                        &theme,
                    )))
                    .child(div().flex_1().child(labeled_input(
                        "混淆 Host（可选）",
                        &editor.snell_obfs_host_input,
                        &theme,
                    ))),
            )
            .into_any_element(),

        ProtocolKind::Hysteria => v_flex()
            .gap_3()
            .child(labeled_masked_input(
                "鉴权口令 (auth-str)",
                &editor.password_input,
                &theme,
            ))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        v_flex()
                            .gap_1()
                            .child(field_label("传输协议", &theme))
                            .child(h_flex().gap_1().children(
                                ["udp", "wechat-video", "faketcp"].into_iter().map(|p| {
                                    let active = editor.hy1_protocol == p;
                                    let btn =
                                        Button::new(SharedString::from(format!("ed-hy1-{p}")))
                                            .xsmall()
                                            .label(p)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if let Some(ed) = &mut this.node_editor {
                                                    ed.hy1_protocol = p.to_string();
                                                    cx.notify();
                                                }
                                            }));
                                    if active { btn.primary() } else { btn.outline() }
                                }),
                            )),
                    )
                    .child(div().flex_1().child(labeled_input(
                        "混淆口令 (obfs，可选)",
                        &editor.hy1_obfs_input,
                        &theme,
                    ))),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "上行 Mbps",
                        &editor.hy2_up_mbps_input,
                        &theme,
                    )))
                    .child(div().flex_1().child(labeled_input(
                        "下行 Mbps",
                        &editor.hy2_down_mbps_input,
                        &theme,
                    ))),
            )
            .child(render_tls_fields(editor, false, false, &theme, cx))
            .into_any_element(),

        ProtocolKind::Mieru => v_flex()
            .gap_3()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "用户名 *",
                        &editor.username_input,
                        &theme,
                    )))
                    .child(div().flex_1().child(labeled_masked_input(
                        "密码 *",
                        &editor.password_input,
                        &theme,
                    ))),
            )
            .child(
                v_flex().gap_1().child(field_label("传输层", &theme)).child(
                    h_flex()
                        .gap_1p5()
                        .children(["TCP", "UDP"].into_iter().map(|tr_p| {
                            let active = editor.mieru_transport.eq_ignore_ascii_case(tr_p);
                            let btn = Button::new(SharedString::from(format!("ed-mieru-{tr_p}")))
                                .xsmall()
                                .label(tr_p)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(ed) = &mut this.node_editor {
                                        ed.mieru_transport = tr_p.to_string();
                                        cx.notify();
                                    }
                                }));
                            if active { btn.primary() } else { btn.outline() }
                        })),
                ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "多路复用级别",
                        &editor.mieru_multiplexing_input,
                        &theme,
                    )))
                    .child(div().flex_1().child(labeled_input(
                        "端口范围（如 2012-2022，可选）",
                        &editor.mieru_port_range_input,
                        &theme,
                    ))),
            )
            .into_any_element(),
    };

    let upstream_dialer_desc = editor
        .dial_upstream
        .as_ref()
        .map(|up| app.store.describe_target(up));
    let dialer_opts_bar = v_flex()
        .pt_2()
        .border_t_1()
        .border_color(theme.border.opacity(0.55))
        .gap_2()
        .child(
            h_flex()
                .flex_wrap()
                .items_center()
                .gap_4()
                .child(
                    Switch::new("ed-dial-udp")
                        .checked(editor.dial_udp)
                        .label(tr(
                            lang,
                            "启用 UDP 转发 (QUIC / 语音)",
                            "Enable UDP Relay (QUIC / Voice)",
                        ))
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(ed) = &mut this.node_editor {
                                ed.dial_udp = !ed.dial_udp;
                                cx.notify();
                            }
                        })),
                )
                .child(
                    Switch::new("ed-dial-mux")
                        .checked(editor.dial_mux_enabled)
                        .label("多路复用 (smux / h2mux)")
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(ed) = &mut this.node_editor {
                                ed.dial_mux_enabled = !ed.dial_mux_enabled;
                                cx.notify();
                            }
                        })),
                )
                .child(
                    Switch::new("ed-dial-tfo")
                        .checked(editor.dial_tfo)
                        .label("TCP Fast Open")
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(ed) = &mut this.node_editor {
                                ed.dial_tfo = !ed.dial_tfo;
                                cx.notify();
                            }
                        })),
                )
                .child(
                    Switch::new("ed-dial-uot")
                        .checked(editor.dial_udp_over_tcp)
                        .label("UDP over TCP")
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(ed) = &mut this.node_editor {
                                ed.dial_udp_over_tcp = !ed.dial_udp_over_tcp;
                                cx.notify();
                            }
                        })),
                ),
        )
        .when_some(upstream_dialer_desc, |el, desc| {
            el.child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(theme.primary.opacity(0.08))
                    .border_1()
                    .border_color(theme.primary.opacity(0.3))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_xs()
                            .text_color(theme.foreground)
                            .child(match lang {
                                UiLang::ZhCn => {
                                    format!("前置代理 (dialer-proxy / detour)：{desc}")
                                }
                                UiLang::EnUs => format!("Upstream Dialer Proxy: {desc}"),
                            }),
                    )
                    .child(
                        Button::new("ed-clear-dialer-proxy")
                            .xsmall()
                            .outline()
                            .label(tr(lang, "清除前置代理", "Clear Dialer"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(ed) = &mut this.node_editor {
                                    ed.dial_upstream = None;
                                    cx.notify();
                                }
                            })),
                    ),
            )
        });

    // Segregated VPS Server Reverse Hints section
    let reverse_section = v_flex()
        .p_3()
        .gap_3()
        .rounded_md()
        .bg(theme.secondary.opacity(0.35))
        .border_1()
        .border_color(theme.border)
        .child(
            h_flex()
                .justify_between()
                .items_center()
                .child(
                    v_flex()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_xs()
                                .font_semibold()
                                .text_color(theme.foreground)
                                .child(tr(
                                    lang,
                                    "VPS 服务端反推扩展槽（加密保管 · 永不参与客户端编译）",
                                    "VPS Reverse Export Hints (Encrypted · Excluded from Client Config)",
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "用于一键生成服务端 sing-box / Xray / Hysteria2 配置文件",
                                    "Used to generate matching sing-box / Xray / Hysteria2 server configs",
                                )),
                        ),
                )
                .child(
                    Button::new("ed-toggle-reverse")
                        .xsmall()
                        .outline()
                        .child(btn_icon("ico-ed-reverse", KubaiIconName::Code, cx))
                        .child(if editor.show_reverse_hints {
                            tr(lang, "收起", "Collapse")
                        } else {
                            tr(lang, "展开配置", "Expand")
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(ed) = &mut this.node_editor {
                                ed.show_reverse_hints = !ed.show_reverse_hints;
                                cx.notify();
                            }
                        }))
                        .with_kubai_hover(),
                ),
        )
        .when(editor.show_reverse_hints, |el| {
            el.child(
                v_flex()
                    .gap_2()
                    .child(
                        h_flex()
                            .justify_between()
                            .items_center()
                            .child(field_label("Reality 服务端私钥 (x25519)", &theme))
                            .child(
                                Button::new("ed-gen-reality-kp")
                                    .xsmall()
                                    .primary()
                                    .child(btn_icon_primary(
                                        "ico-ed-gen-reality",
                                        KubaiIconName::Key,
                                        cx,
                                    ))
                                    .child("一键生成 Reality 密钥对并回填公钥")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        if let Some(ed) = &this.node_editor {
                                            let kp = generate_reality_keypair();
                                            let priv_k = kp.private_key.clone();
                                            let pub_k = kp.public_key.clone();
                                            ed.rev_reality_priv_key_input.update(cx, |s, cx| {
                                                s.set_value(priv_k, window, cx);
                                            });
                                            ed.reality_pbk_input.update(cx, |s, cx| {
                                                s.set_value(pub_k, window, cx);
                                            });
                                            cx.notify();
                                        }
                                    }))
                                    .with_kubai_hover(),
                            ),
                    )
                    .child(Input::new(&editor.rev_reality_priv_key_input).mask_toggle())
                    .child(labeled_masked_input(
                        "WireGuard 服务端私钥（可选）",
                        &editor.rev_wg_server_priv_key_input,
                        &theme,
                    ))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().w(px(140.)).child(labeled_input(
                                "服务端监听端口",
                                &editor.rev_listen_port_input,
                                &theme,
                            )))
                            .child(div().flex_1().child(labeled_input(
                                "ACME 域名（Hysteria2 / TLS）",
                                &editor.rev_acme_domain_input,
                                &theme,
                            ))),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().child(labeled_input(
                                "服务端 TLS 证书路径",
                                &editor.rev_tls_cert_input,
                                &theme,
                            )))
                            .child(div().flex_1().child(labeled_input(
                                "服务端 TLS 私钥路径",
                                &editor.rev_tls_key_input,
                                &theme,
                            ))),
                    ),
            )
        });

    let drawer = h_flex()
        .absolute()
        .top(px(34.))
        .left_0()
        .right_0()
        .bottom_0()
        .overflow_hidden()
        .child(
            // Subtle click-to-dismiss scrim on the left
            div()
                .id("node-editor-scrim")
                .flex_1()
                .min_w_0()
                .h_full()
                .bg(black().opacity(0.35))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.node_editor = None;
                    cx.notify();
                })),
        )
        .child(
            // Elevated right-side inspector drawer
            v_flex()
                .w(drawer_w)
                .flex_shrink_0()
                .min_w_0()
                .h_full()
                .min_h_0()
                .overflow_hidden()
                .bg(theme.background)
                .border_l_1()
                .border_color(theme.border)
                .child(
                    // Sticky Header
                    h_flex()
                        .w_full()
                        .min_w_0()
                        .flex_shrink_0()
                        .justify_between()
                        .items_center()
                        .gap_3()
                        .px_5()
                        .py_4()
                        .border_b_1()
                        .border_color(theme.border)
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .items_center()
                                .gap_2p5()
                                .child(
                                    KubaiIcon::new(
                                        "ico-ed-header",
                                        if is_edit {
                                            KubaiIconName::Pencil
                                        } else {
                                            KubaiIconName::Server
                                        },
                                    )
                                    .size(px(18.))
                                    .color(theme.primary)
                                    .surface(theme.background),
                                )
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(px(2.))
                                        .child(
                                            div()
                                                .text_base()
                                                .font_semibold()
                                                .text_color(theme.foreground)
                                                .child(if is_edit {
                                                    tr(lang, "编辑节点", "Edit Node")
                                                } else {
                                                    tr(lang, "新建节点", "New Node")
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(tr(
                                                    lang,
                                                    "填写连接参数，敏感凭据将在本地加密存储",
                                                    "Configure proxy parameters; credentials are encrypted locally",
                                                )),
                                        ),
                                )
                                .with_kubai_hover(),
                        )
                        .child(
                            Button::new("ed-close-top")
                                .small()
                                .ghost()
                                .child(btn_icon_muted("ico-ed-close", KubaiIconName::CircleX, cx))
                                .child(tr(lang, "关闭", "Close"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.node_editor = None;
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        ),
                )
                .child(
                    // Scrollable form body
                    v_flex()
                        .id("node-editor-scroll")
                        .flex_1()
                        .min_w_0()
                        .min_h_0()
                        .overflow_y_scroll()
                        .overflow_x_hidden()
                        .p_5()
                        .gap_4()
                        .when_some(editor.validation_error.clone(), |el, err| {
                            el.child(alert_banner(format!("表单校验失败：{err}"), theme.danger, cx))
                        })
                        .when(xray_incompatible, |el| {
                            el.child(alert_banner(
                                format!(
                                    "当前激活内核为 Xray-core，不支持 {}；保存后可在仪表盘一键切回 sing-box 或 Mihomo",
                                    proto.display_name()
                                ),
                                theme.warning,
                                cx,
                            ))
                        })
                        .when(singbox_incompatible, |el| {
                            el.child(alert_banner(
                                format!(
                                    "当前激活内核为 sing-box，不支持 {}；保存后将引导切换至 Mihomo 内核运行",
                                    proto.display_name()
                                ),
                                theme.warning,
                                cx,
                            ))
                        })
                        // Section 1: Common metadata
                        .child(
                            v_flex()
                                .w_full()
                                .min_w_0()
                                .gap_3()
                                .child(
                                    h_flex()
                                        .w_full()
                                        .min_w_0()
                                        .flex_wrap()
                                        .gap_2()
                                        .child(div().flex_1().min_w(px(180.)).child(labeled_input(
                                            tr(lang, "节点名称 *", "Node Name *"),
                                            &editor.name_input,
                                            &theme,
                                        )))
                                        .child(div().w(px(150.)).child(labeled_input(
                                            tr(lang, "分组", "Group"),
                                            &editor.group_input,
                                            &theme,
                                        ))),
                                )
                                .child(
                                    h_flex()
                                        .w_full()
                                        .min_w_0()
                                        .flex_wrap()
                                        .gap_2()
                                        .child(div().flex_1().min_w(px(180.)).child(labeled_input(
                                            tr(lang, "服务器地址 (IP / 域名) *", "Server Host / IP *"),
                                            &editor.server_input,
                                            &theme,
                                        )))
                                        .child(div().w(px(110.)).child(labeled_input(
                                            tr(lang, "端口 *", "Port *"),
                                            &editor.port_input,
                                            &theme,
                                        ))),
                                )
                                .child(
                                    h_flex()
                                        .w_full()
                                        .min_w_0()
                                        .flex_wrap()
                                        .gap_2()
                                        .child(div().flex_1().min_w(px(160.)).child(labeled_input(
                                            tr(lang, "标签（逗号分隔）", "Tags (Comma-separated)"),
                                            &editor.tags_input,
                                            &theme,
                                        )))
                                        .child(div().flex_1().min_w(px(160.)).child(labeled_input(
                                            tr(lang, "备注", "Notes"),
                                            &editor.notes_input,
                                            &theme,
                                        ))),
                                ),
                        )
                        // Section 2: Protocol selector (all protocols)
                        .child(
                            v_flex()
                                .gap_2()
                                .child(field_label(tr(lang, "协议类型", "Protocol"), &theme))
                                .child(h_flex().gap_1p5().flex_wrap().children(
                                    all_protocols.into_iter().map(|p| {
                                        let active = proto == p;
                                        let btn = Button::new(SharedString::from(format!(
                                            "ed-proto-{p:?}"
                                        )))
                                        .xsmall()
                                        .label(p.display_name())
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(ed) = &mut this.node_editor {
                                                ed.protocol = p;
                                                match p {
                                                    ProtocolKind::Hysteria2
                                                    | ProtocolKind::TuicV5
                                                    | ProtocolKind::AnyTls
                                                    | ProtocolKind::Trojan
                                                    | ProtocolKind::Hysteria => {
                                                        ed.tls_mode = TlsModeChoice::Tls;
                                                    }
                                                    ProtocolKind::Vmess
                                                    | ProtocolKind::HttpProxy
                                                    | ProtocolKind::Socks5 => {
                                                        if ed.tls_mode == TlsModeChoice::Reality {
                                                            ed.tls_mode = TlsModeChoice::None;
                                                        }
                                                    }
                                                    ProtocolKind::Shadowsocks
                                                    | ProtocolKind::WireGuard
                                                    | ProtocolKind::Ssh
                                                    | ProtocolKind::Ssr
                                                    | ProtocolKind::Snell
                                                    | ProtocolKind::Mieru => {
                                                        ed.tls_mode = TlsModeChoice::None;
                                                    }
                                                    ProtocolKind::Vless => {}
                                                }
                                                ed.validation_error = None;
                                                cx.notify();
                                            }
                                        }));
                                        if active { btn.primary() } else { btn.outline() }
                                    }),
                                )),
                        )
                        // Section 3: Protocol-specific dynamic fields
                        .child(
                            v_flex()
                                .p_4()
                                .gap_3()
                                .rounded_lg()
                                .bg(theme.secondary.opacity(0.22))
                                .border_1()
                                .border_color(theme.border.opacity(0.8))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_medium()
                                        .text_color(theme.foreground)
                                        .child(match lang {
                                            UiLang::ZhCn => format!("{} 参数", proto.display_name()),
                                            UiLang::EnUs => {
                                                format!("{} Settings", proto.display_name())
                                            }
                                        }),
                                )
                                .child(protocol_fields)
                                .child(dialer_opts_bar),
                        )
                        // Section 4: Server Reverse Hints
                        .child(reverse_section),
                )
                .child(
                    // Sticky Footer
                    h_flex()
                        .justify_end()
                        .items_center()
                        .gap_2()
                        .px_5()
                        .py_3()
                        .border_t_1()
                        .border_color(theme.border.opacity(0.8))
                        .child(
                            Button::new("ed-cancel-btn")
                                .small()
                                .outline()
                                .child(btn_icon("ico-ed-cancel", KubaiIconName::CircleX, cx))
                                .child(tr(lang, "取消", "Cancel"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.node_editor = None;
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        )
                        .child(
                            Button::new("ed-save-btn")
                                .small()
                                .primary()
                                .child(btn_icon_primary(
                                    "ico-ed-save",
                                    if is_edit {
                                        KubaiIconName::Save
                                    } else {
                                        KubaiIconName::CirclePlus
                                    },
                                    cx,
                                ))
                                .child(if is_edit {
                                    tr(lang, "保存更改", "Save Changes")
                                } else {
                                    tr(lang, "创建节点", "Create Node")
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let build_res = {
                                        let Some(ed) = &this.node_editor else {
                                            return;
                                        };
                                        let existing = ed.editing_node_id.and_then(|id| {
                                            this.store.bundle.nodes.iter().find(|n| n.id == id)
                                        });
                                        ed.build_node(existing, cx)
                                    };
                                    match build_res {
                                        Ok(node) => {
                                            if this.store.upsert_node_direct(node) {
                                                this.node_editor = None;
                                            }
                                        }
                                        Err(err) => {
                                            if let Some(ed) = &mut this.node_editor {
                                                ed.validation_error = Some(err);
                                            }
                                        }
                                    }
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        ),
                ),
        );

    Some(drawer.into_any_element())
}

fn render_transport_fields(
    editor: &NodeEditorState,
    theme: &gpui_kit::component::Theme,
    cx: &mut Context<CoreFlowApp>,
) -> Div {
    let kind = editor.transport_kind;
    let all_kinds = TransportKindChoice::all();
    let selected_idx = all_kinds.iter().position(|k| *k == kind).unwrap_or(0);

    v_flex()
        .gap_2()
        .child(field_label("传输层 (Transport)", theme))
        .child(
            TabBar::new("ed-transport-tabs")
                .segmented()
                .xsmall()
                .selected_index(selected_idx)
                .on_click(cx.listener(move |this, idx: &usize, _, cx| {
                    if let Some(&tk) = all_kinds.get(*idx)
                        && let Some(ed) = &mut this.node_editor
                    {
                        ed.transport_kind = tk;
                        cx.notify();
                    }
                }))
                .children(all_kinds.into_iter().map(|tk| Tab::new().label(tk.label()))),
        )
        .when(
            matches!(
                kind,
                TransportKindChoice::Ws
                    | TransportKindChoice::HttpUpgrade
                    | TransportKindChoice::Xhttp
            ),
            |el| {
                el.child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(labeled_input(
                            "路径 (Path)",
                            &editor.transport_path_input,
                            theme,
                        )))
                        .child(div().flex_1().child(labeled_input(
                            "Host 头（可选）",
                            &editor.transport_host_input,
                            theme,
                        ))),
                )
            },
        )
        .when(kind == TransportKindChoice::Grpc, |el| {
            el.child(labeled_input(
                "gRPC ServiceName",
                &editor.grpc_service_input,
                theme,
            ))
        })
}

fn render_tls_fields(
    editor: &NodeEditorState,
    allow_none: bool,
    allow_reality: bool,
    theme: &gpui_kit::component::Theme,
    cx: &mut Context<CoreFlowApp>,
) -> Div {
    let modes: Vec<TlsModeChoice> = if allow_reality {
        vec![
            TlsModeChoice::None,
            TlsModeChoice::Tls,
            TlsModeChoice::Reality,
        ]
    } else if allow_none {
        vec![TlsModeChoice::None, TlsModeChoice::Tls]
    } else {
        vec![TlsModeChoice::Tls]
    };

    let show_mode_selector = modes.len() > 1;
    let show_tls = !allow_none || editor.tls_mode != TlsModeChoice::None;
    let show_reality = allow_reality && editor.tls_mode == TlsModeChoice::Reality;
    let selected_tls_idx = modes
        .iter()
        .position(|m| *m == editor.tls_mode)
        .unwrap_or(0);
    let modes_for_click = modes.clone();

    v_flex()
        .gap_2()
        .when(show_mode_selector, |el| {
            el.child(field_label("传输安全 (TLS)", theme)).child(
                TabBar::new("ed-tls-tabs")
                    .segmented()
                    .xsmall()
                    .selected_index(selected_tls_idx)
                    .on_click(cx.listener(move |this, idx: &usize, _, cx| {
                        if let Some(&m) = modes_for_click.get(*idx)
                            && let Some(ed) = &mut this.node_editor
                        {
                            ed.tls_mode = m;
                            cx.notify();
                        }
                    }))
                    .children(modes.into_iter().map(|m| Tab::new().label(m.label()))),
            )
        })
        .when(show_tls, |el| {
            el.child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "SNI / 握手目标域名",
                        &editor.sni_input,
                        theme,
                    )))
                    .child(div().w(px(140.)).child(labeled_input(
                        "uTLS 指纹",
                        &editor.fp_input,
                        theme,
                    ))),
            )
            .child(labeled_input(
                "ALPN（逗号分隔，如 h2,http/1.1）",
                &editor.alpn_input,
                theme,
            ))
            .child(labeled_input(
                "证书 SHA-256 指纹 Pin（可选，Hysteria2 / TLS）",
                &editor.cert_sha256_pin_input,
                theme,
            ))
            .child(
                Switch::new("ed-tls-insecure")
                    .checked(editor.tls_insecure)
                    .label("跳过服务端证书校验 (allowInsecure，仅自签调试)")
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(ed) = &mut this.node_editor {
                            ed.tls_insecure = !ed.tls_insecure;
                            cx.notify();
                        }
                    })),
            )
        })
        .when(show_reality, |el| {
            el.child(labeled_input(
                "Reality PublicKey *",
                &editor.reality_pbk_input,
                theme,
            ))
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(labeled_input(
                        "Reality ShortID (Hex)",
                        &editor.reality_sid_input,
                        theme,
                    )))
                    .child(div().flex_1().child(labeled_input(
                        "SpiderX（可选）",
                        &editor.reality_spx_input,
                        theme,
                    ))),
            )
        })
}

fn field_label(text: impl Into<SharedString>, theme: &gpui_kit::component::Theme) -> Div {
    div()
        .text_xs()
        .font_medium()
        .text_color(theme.muted_foreground)
        .child(text.into())
}

fn labeled_input(
    label: impl Into<SharedString>,
    state: &Entity<InputState>,
    theme: &gpui_kit::component::Theme,
) -> Div {
    v_flex()
        .w_full()
        .min_w_0()
        .gap_1()
        .child(field_label(label, theme))
        .child(Input::new(state))
}

fn labeled_masked_input(
    label: impl Into<SharedString>,
    state: &Entity<InputState>,
    theme: &gpui_kit::component::Theme,
) -> Div {
    v_flex()
        .w_full()
        .min_w_0()
        .gap_1()
        .child(field_label(label, theme))
        .child(Input::new(state).mask_toggle())
}

fn read_trimmed(state: &Entity<InputState>, cx: &App) -> String {
    state.read(cx).value().trim().to_string()
}

fn opt_non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn parse_opt_u32(state: &Entity<InputState>, field: &str, cx: &App) -> Result<Option<u32>, String> {
    let raw = read_trimmed(state, cx);
    if raw.is_empty() {
        Ok(None)
    } else {
        raw.parse::<u32>()
            .map(Some)
            .map_err(|_| format!("{field} 必须为正整数"))
    }
}

pub(crate) fn merge_editor_dial_opts(
    existing: Option<&coreflow_ir::NodeDialOptions>,
    dial_udp: bool,
    dial_mux_enabled: bool,
    dial_tfo: bool,
    dial_udp_over_tcp: bool,
    dial_upstream: Option<OutboundTarget>,
) -> coreflow_ir::NodeDialOptions {
    let mut dial_opts = existing.cloned().unwrap_or_default();
    dial_opts.udp = dial_udp;
    dial_opts.mux_enabled = dial_mux_enabled;
    dial_opts.tfo = dial_tfo;
    dial_opts.udp_over_tcp = dial_udp_over_tcp;
    dial_opts.dialer = dial_upstream;
    dial_opts
}
