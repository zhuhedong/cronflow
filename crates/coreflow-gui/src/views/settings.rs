use coreflow_adapter::{OVERRIDE_HUB_TEMPLATES, OverrideTemplateKind};
use coreflow_ir::{CoreBinary, CoreKind, TunStack};
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, Textarea};
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::CoreFlowApp;
use crate::bridge::GuiCommand;
use crate::i18n::{UiLang, strings, tr};
use crate::kubai::{KubaiHoverExt as _, KubaiIcon, KubaiIconName};
use crate::theme_hub::{THEME_HUB_FAMILIES, apply_theme_selection, list_custom_theme_names};
use crate::views::{
    MONO_FONT, btn_icon, btn_icon_muted, btn_icon_primary, list_container, list_row, live_dot,
    page_header_with_icon, section_bar_with_icon, section_heading, status_pill, surface_card,
};

fn launch_at_login_subtitle(lang: UiLang) -> &'static str {
    #[cfg(target_os = "macos")]
    {
        tr(
            lang,
            "管理 ~/Library/LaunchAgents/com.coreflow.gui.plist，无需 root 即可登录自启",
            "Manages ~/Library/LaunchAgents/com.coreflow.gui.plist without root privileges",
        )
    }
    #[cfg(target_os = "windows")]
    {
        tr(
            lang,
            "管理当前用户注册表 HKCU\\...\\Run 自启动项，无需管理员权限",
            "Manages per-user HKCU\\...\\Run autostart entry without Administrator privileges",
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        tr(
            lang,
            "管理 ~/.config/autostart/coreflow.desktop (XDG Autostart)，登录桌面自动启动",
            "Manages ~/.config/autostart/coreflow.desktop (XDG Autostart) for desktop login",
        )
    }
}

fn privileged_service_os_label(lang: UiLang) -> &'static str {
    #[cfg(target_os = "macos")]
    {
        tr(lang, "macOS LaunchDaemon", "macOS LaunchDaemon")
    }
    #[cfg(target_os = "windows")]
    {
        tr(lang, "Windows 系统服务", "Windows Service")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        tr(lang, "Linux systemd 服务", "Linux systemd Service")
    }
}

pub fn render_settings(app: &CoreFlowApp, cx: &mut Context<CoreFlowApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;
    let dict = strings(lang);

    // 1. Standard Page Header
    let header = page_header_with_icon(
        "hdr-ico-settings",
        KubaiIconName::Settings,
        dict.settings_title,
        dict.settings_subtitle,
        h_flex()
            .items_center()
            .gap_2()
            .child(
                Button::new("set-check-app-update")
                    .small()
                    .ghost()
                    .child(btn_icon_muted(
                        "ico-set-check-update",
                        KubaiIconName::RotateCw,
                        cx,
                    ))
                    .child(tr(lang, "检查更新", "Check Updates"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.store.trigger_check_app_update();
                        cx.notify();
                    }))
                    .with_kubai_hover(),
            )
            .child(
                Button::new("set-refresh-cores")
                    .small()
                    .outline()
                    .child(btn_icon("ico-set-rescan-cores", KubaiIconName::Search, cx))
                    .child(tr(lang, "重新扫描内核", "Rescan Cores"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.store.bridge.send(GuiCommand::ListCores);
                        cx.notify();
                    }))
                    .with_kubai_hover(),
            ),
        cx,
    );

    // 2. Section 1: Proxy Core Binaries
    let cores_list = list_container(cx)
        .children(CoreKind::all().into_iter().enumerate().map(|(idx, kind)| {
            let found = store.cores.iter().find(|c| c.kind == kind);
            let is_active = store.bundle.runtime.active_core == kind;
            let detail = match found {
                Some(b) => {
                    if b.sha256.is_empty() {
                        format!("{}  ·  {}", b.version, b.binary_path)
                    } else {
                        format!(
                            "{}  ·  sha256:{}",
                            b.version,
                            b.sha256.chars().take(12).collect::<String>()
                        )
                    }
                }
                None => tr(lang, "尚未安装本地二进制", "Not installed locally").to_string(),
            };

            list_row(idx, cx)
                .child(
                    h_flex()
                        .min_w(px(220.))
                        .flex_1()
                        .items_center()
                        .gap_3()
                        .child(live_dot(if is_active {
                            theme.success
                        } else if found.is_some() {
                            theme.muted_foreground
                        } else {
                            theme.border
                        }))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(px(2.))
                                .child(
                                    h_flex()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            div()
                                                .text_sm()
                                                .font_medium()
                                                .text_color(theme.foreground)
                                                .child(kind.display_name()),
                                        )
                                        .when(is_active, |el| {
                                            el.child(status_pill(
                                                tr(lang, "当前使用", "Active"),
                                                theme.success,
                                            ))
                                        }),
                                )
                                .child(
                                    div()
                                        .font_family(MONO_FONT)
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(detail),
                                ),
                        ),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .when(!is_active, |el| {
                            el.child(
                                Button::new(SharedString::from(format!(
                                    "set-use-{}",
                                    kind.binary_name()
                                )))
                                .xsmall()
                                .ghost()
                                .child(btn_icon_muted(
                                    SharedString::from(format!(
                                        "ico-set-use-{}",
                                        kind.binary_name()
                                    )),
                                    KubaiIconName::CircleCheck,
                                    cx,
                                ))
                                .child(tr(lang, "设为默认", "Set Active"))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.store.set_active_core(kind);
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                            )
                        })
                        .child(
                            Button::new(SharedString::from(format!(
                                "set-dl-{}",
                                kind.binary_name()
                            )))
                            .xsmall()
                            .outline()
                            .child(btn_icon(
                                SharedString::from(format!(
                                    "ico-set-dl-{}",
                                    kind.binary_name()
                                )),
                                KubaiIconName::Download,
                                cx,
                            ))
                            .child(if found.is_some() {
                                tr(lang, "更新版本", "Update")
                            } else {
                                tr(lang, "下载安装", "Install")
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.store.download_core(kind);
                                cx.notify();
                            }))
                            .with_kubai_hover(),
                        ),
                )
        }))
        .child(
            list_row(CoreKind::all().len(), cx)
                .child(
                    v_flex()
                        .w(px(230.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "GitHub 镜像加速源", "GitHub Mirror Acceleration")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "用于内核与规则集下载加速；留空时直连失败将自动回退内置镜像",
                                    "Used for core & rule-set downloads; falls back to built-in mirrors automatically",
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(260.))
                        .flex_wrap()
                        .justify_end()
                        .items_center()
                        .gap_1p5()
                        .children(
                            [
                                ("ghfast", "https://ghfast.top/"),
                                ("gh-proxy", "https://gh-proxy.com/"),
                                (tr(lang, "直连", "Direct"), ""),
                            ]
                            .into_iter()
                            .map(|(lbl, prefix)| {
                                Button::new(SharedString::from(format!("set-mirror-preset-{lbl}")))
                                    .xsmall()
                                    .ghost()
                                    .label(lbl)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.github_mirror_input.update(cx, |s, cx| {
                                            s.set_value(prefix, window, cx);
                                        });
                                        this.store.save_github_mirror(prefix);
                                        cx.notify();
                                    }))
                            }),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(210.))
                                .child(Input::new(&app.github_mirror_input)),
                        )
                        .child(
                            Button::new("set-save-mirror-btn")
                                .xsmall()
                                .outline()
                                .child(btn_icon("ico-set-save-mirror", KubaiIconName::Save, cx))
                                .child(tr(lang, "保存镜像", "Save Mirror"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let val = this.github_mirror_input.read(cx).value().to_string();
                                    this.store.save_github_mirror(&val);
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        ),
                ),
        );

    let cores_section = v_flex()
        .w_full()
        .min_w_0()
        .gap_2p5()
        .child(section_bar_with_icon(
            "sec-ico-cores",
            KubaiIconName::Cpu,
            tr(lang, "代理内核", "Proxy Cores"),
            Some(SharedString::from(CoreBinary::current_arch())),
            None,
            cx,
        ))
        .child(cores_list);

    // 3. Section 2: Editable Local Ports, Upstream DNS, Bypass List & Independent Geo Routing
    let save_net_btn = Button::new("set-save-network")
        .xsmall()
        .primary()
        .child(btn_icon_primary(
            "ico-set-save-net",
            KubaiIconName::Save,
            cx,
        ))
        .child(tr(lang, "保存网络与 DNS 设置", "Save Network & DNS"))
        .on_click(cx.listener(|this, _, _, cx| {
            let port = this.mixed_port_input.read(cx).value().to_string();
            let ctrl_port = this.control_port_input.read(cx).value().to_string();
            let dom = this.domestic_dns_input.read(cx).value().to_string();
            let rem = this.remote_dns_input.read(cx).value().to_string();
            let fake_v4 = this.fake_ip_v4_input.read(cx).value().to_string();
            let bypass = this.system_proxy_bypass_input.read(cx).value().to_string();
            let ntp = this.ntp_server_input.read(cx).value().to_string();
            this.store.update_network_settings_full(
                &port, &ctrl_port, &dom, &rem, &fake_v4, &bypass, &ntp,
            );
            cx.notify();
        }))
        .with_kubai_hover()
        .into_any_element();

    let dns_list = list_container(cx)
        .child(
            list_row(0, cx)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(
                                    lang,
                                    "本地混合端口 / 控制面 API 端口",
                                    "Local Mixed Port / Control API Port",
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "仅监听 127.0.0.1；左侧为 HTTP+SOCKS5 入站端口，右侧为 Clash API 热切端口",
                                    "Bound to 127.0.0.1 only: HTTP+SOCKS5 mixed port (left) and Clash control API port (right)",
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(div().w(px(110.)).child(Input::new(&app.mixed_port_input)))
                        .child(div().w(px(110.)).child(Input::new(&app.control_port_input))),
                ),
        )
        .child(
            list_row(1, cx)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "上游 DNS 服务器", "Upstream DNS Servers")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "左侧为国内直连 DNS，右侧为经代理转发的海外防污染加密 DNS",
                                    "Left: domestic direct DNS; Right: proxied encrypted remote DNS",
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .w(px(210.))
                                .child(Input::new(&app.domestic_dns_input)),
                        )
                        .child(div().w(px(210.)).child(Input::new(&app.remote_dns_input))),
                ),
        )
        .child(
            list_row(2, cx)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "Fake-IP 加速与地址池", "Fake-IP Pool & Acceleration")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "仅在 TUN 全局分流下启用，消除连接建立前 DNS RTT，自动跳过局域网与 Apple 推送域名",
                                    "Active in TUN mode only; eliminates pre-connect DNS RTT while bypassing LAN & Apple push domains",
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .items_center()
                        .gap_2p5()
                        .child(div().w(px(160.)).child(Input::new(&app.fake_ip_v4_input)))
                        .child(
                            Switch::new("set-fake-ip")
                                .checked(store.bundle.runtime.dns.enable_fake_ip)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let fake_v4 =
                                        this.fake_ip_v4_input.read(cx).value().to_string();
                                    this.store.toggle_fake_ip(&fake_v4);
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child(
            list_row(3, cx)
                .child(
                    v_flex()
                        .w(px(230.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "系统代理绕过列表 (Bypass)", "System Proxy Bypass List")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "以英文逗号分隔不走系统代理的域名后缀或内网 CIDR",
                                    "Comma-separated host patterns or private CIDRs excluded from system proxy",
                                )),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w(px(260.))
                        .child(Input::new(&app.system_proxy_bypass_input)),
                ),
        )
        .child(
            list_row(4, cx)
                .child(
                    v_flex()
                        .w(px(210.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "内置智能分流与净网策略", "Built-in Geo & Ad Routing")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "独立控制内网直连、大陆分流与广告拦截开关",
                                    "Independently toggle LAN bypass, Mainland China direct, and ad blocking",
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(260.))
                        .flex_wrap()
                        .justify_end()
                        .items_center()
                        .gap_4()
                        .child(
                            Switch::new("set-bypass-lan")
                                .checked(store.bundle.runtime.geo_routing.bypass_lan)
                                .label(tr(lang, "私有局域网直连", "Bypass Private LAN"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.toggle_bypass_lan();
                                    cx.notify();
                                })),
                        )
                        .child(
                            Switch::new("set-bypass-cn")
                                .checked(store.bundle.runtime.geo_routing.bypass_cn)
                                .label(tr(lang, "中国大陆直连", "Bypass Mainland CN"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.toggle_bypass_cn();
                                    cx.notify();
                                })),
                        )
                        .child(
                            Switch::new("set-block-ads")
                                .checked(store.bundle.runtime.geo_routing.block_ads)
                                .label(tr(lang, "广告域名拦截", "Block Ads"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.toggle_block_ads();
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child({
            let tun_stacks = TunStack::all();
            let active_stack_idx = tun_stacks
                .iter()
                .position(|s| *s == store.bundle.runtime.tun_stack)
                .unwrap_or(0);
            list_row(5, cx)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(
                                    lang,
                                    "TUN 虚拟网卡用户态协议栈 (TUN Stack)",
                                    "TUN Userspace TCP/UDP Stack",
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "Mixed 兼顾系统 TCP 高吞吐与 gVisor UDP 稳定性（游戏与 QUIC 推荐 Mixed）",
                                    "Mixed combines System TCP throughput with gVisor UDP stability (recommended)",
                                )),
                        ),
                )
                .child(
                    TabBar::new("set-tun-stack-tabs")
                        .segmented()
                        .xsmall()
                        .selected_index(active_stack_idx)
                        .on_click(cx.listener(move |this, idx: &usize, _, cx| {
                            if let Some(&st) = tun_stacks.get(*idx) {
                                this.store.set_tun_stack(st);
                                cx.notify();
                            }
                        }))
                        .children(
                            tun_stacks
                                .into_iter()
                                .map(|st| Tab::new().label(st.display_name())),
                        ),
                )
        })
        .child(
            list_row(6, cx)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(
                                    lang,
                                    "流量协议域名嗅探 (TLS / HTTP / QUIC Sniffer)",
                                    "Protocol Domain Sniffer (TLS / HTTP / QUIC)",
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "对硬编码 IP 请求提取真实握手 SNI / Host，避免域名分流规则失效",
                                    "Extracts SNI/Host from raw-IP connections so domain routing rules still match",
                                )),
                        ),
                )
                .child(
                    Switch::new("set-sniffer-enabled")
                        .checked(store.bundle.runtime.sniffer.enabled)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.toggle_sniffer();
                            cx.notify();
                        })),
                ),
        );

    let dns_section = v_flex()
        .w_full()
        .min_w_0()
        .gap_2p5()
        .child(section_bar_with_icon(
            "sec-ico-network",
            KubaiIconName::Network,
            tr(lang, "端口、DNS 与路由", "Ports, DNS & Geo Routing"),
            None,
            Some(save_net_btn),
            cx,
        ))
        .child(dns_list);

    // 4. Section 3: Desktop & System Integration (Autostart, Dock Icon, NTP, Language, Tray)
    let lang_idx = match lang {
        UiLang::ZhCn => 0,
        UiLang::EnUs => 1,
    };

    let desktop_list = list_container(cx)
        .child(
            list_row(0, cx)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(dict.setting_launch_at_login),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(launch_at_login_subtitle(lang)),
                        ),
                )
                .child(
                    Switch::new("set-launch-at-login")
                        .checked(store.bundle.runtime.launch_at_login)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.toggle_launch_at_login();
                            cx.notify();
                        })),
                ),
        )
        .when(cfg!(target_os = "macos"), |list| {
            list.child(
                list_row(1, cx)
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w(px(200.))
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_sm()
                                    .font_medium()
                                    .text_color(theme.foreground)
                                    .child(dict.setting_hide_dock_icon),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(tr(
                                        lang,
                                        "即时切换 NSApplicationActivationPolicyAccessory，隐藏 Dock 图标并保留顶部菜单栏控制",
                                        "Switches to NSApplicationActivationPolicyAccessory while keeping Menu Bar control",
                                    )),
                            ),
                    )
                    .child(
                        Switch::new("set-hide-dock-icon")
                            .checked(store.bundle.runtime.hide_dock_icon)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.store.toggle_hide_dock_icon();
                                cx.notify();
                            })),
                    ),
            )
        })
        .child(
            list_row(2, cx)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "NTP 时间同步", "NTP Clock Synchronization")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "为 VMess / TLS / Reality 握手提供内核级时钟校准（默认 time.apple.com）",
                                    "Core-level NTP clock sync for VMess / TLS / Reality handshakes",
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .items_center()
                        .gap_2p5()
                        .child(div().w(px(180.)).child(Input::new(&app.ntp_server_input)))
                        .child(
                            Switch::new("set-ntp-enabled")
                                .checked(store.bundle.runtime.config_override.ntp_enabled)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let srv = this.ntp_server_input.read(cx).value().to_string();
                                    this.store.toggle_ntp_sync(&srv);
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child(
            list_row(3, cx)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(dict.setting_ui_language),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "即时切换全局导航、运行状态栏与页面操作文案语言",
                                    "Switch navigation, status bar, and control labels immediately",
                                )),
                        ),
                )
                .child(
                    TabBar::new("set-ui-lang-tabs")
                        .segmented()
                        .xsmall()
                        .selected_index(lang_idx)
                        .on_click(cx.listener(|this, idx: &usize, _, cx| {
                            let target = if *idx == 1 {
                                UiLang::EnUs
                            } else {
                                UiLang::ZhCn
                            };
                            if this.store.ui_lang != target {
                                this.store.toggle_ui_language();
                                cx.notify();
                            }
                        }))
                        .child(Tab::new().label("简体中文"))
                        .child(Tab::new().label("English")),
                ),
        )
        .child(
            list_row(4, cx)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(
                                    lang,
                                    "托盘 / 菜单栏图标旁实时显示上下行网速",
                                    "Show Live Throughput Beside Tray / Menu Bar Icon",
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "代理运行时在系统托盘/状态栏紧凑展示实时速率（量化节流刷新，零菜单抖动）",
                                    "Displays quantized live throughput in the system tray when proxy is running",
                                )),
                        ),
                )
                .child(
                    Switch::new("set-tray-speed-switch")
                        .checked(store.bundle.runtime.tray_show_speed)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.toggle_tray_show_speed();
                            cx.notify();
                        })),
                ),
        );

    let desktop_section = v_flex()
        .w_full()
        .min_w_0()
        .gap_2p5()
        .child(section_bar_with_icon(
            "sec-ico-desktop",
            KubaiIconName::Dock,
            tr(lang, "桌面与系统集成", "Desktop & OS Integration"),
            None,
            None,
            cx,
        ))
        .child(desktop_list);

    // 4b. Theme Hub Section (6 Dual-Mode Presets + Custom JSON Themes)
    let cur_theme_id = store.bundle.runtime.config_override.theme_name.clone();
    let cur_mode_pref = store.bundle.runtime.config_override.theme_mode_pref.clone();
    let mode_prefs = [
        ("system", tr(lang, "跟随系统", "System")),
        ("light", tr(lang, "浅色 Light", "Light")),
        ("dark", tr(lang, "深色 Dark", "Dark")),
    ];
    let selected_mode_idx = mode_prefs
        .iter()
        .position(|(k, _)| cur_mode_pref.eq_ignore_ascii_case(k))
        .unwrap_or(0);

    let custom_themes = list_custom_theme_names();
    let theme_list = list_container(cx)
        .child(
            list_row(0, cx)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "明暗外观策略", "Appearance Mode")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "支持放置自定义 .json 主题文件至数据目录 themes/ 文件夹扩展配色",
                                    "Drop custom .json theme files into the data dir themes/ folder to extend palettes",
                                )),
                        ),
                )
                .child(
                    TabBar::new("set-theme-mode-pref")
                        .segmented()
                        .xsmall()
                        .selected_index(selected_mode_idx)
                        .on_click(cx.listener(move |this, idx: &usize, window, cx| {
                            if let Some((pref, _)) = mode_prefs.get(*idx) {
                                let fam = this
                                    .store
                                    .bundle
                                    .runtime
                                    .config_override
                                    .theme_name
                                    .clone();
                                this.store.set_theme_preferences(&fam, pref);
                                apply_theme_selection(&fam, pref, Some(window), cx);
                                cx.notify();
                            }
                        }))
                        .children(mode_prefs.into_iter().map(|(_, lbl)| Tab::new().label(lbl))),
                ),
        )
        .child(
            list_row(1, cx)
                .child(
                    v_flex()
                        .w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "Theme Hub 精选双模配色", "Theme Hub Dual-Mode Palettes")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "每套主题均含独立日间与夜间调色板",
                                    "Each preset includes paired Light and Dark palettes",
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(260.))
                        .flex_wrap()
                        .justify_end()
                        .gap_2()
                        .children(THEME_HUB_FAMILIES.iter().map(|preset| {
                            let active = cur_theme_id.eq_ignore_ascii_case(preset.id);
                            let pid = preset.id;
                            let swatch = rgb(preset.swatch_hex);
                            let lbl = match lang {
                                UiLang::ZhCn => preset.display_zh,
                                UiLang::EnUs => preset.display_en,
                            };
                            let btn = Button::new(SharedString::from(format!("theme-hub-{pid}")))
                                .xsmall()
                                .label(lbl)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    let pref = this
                                        .store
                                        .bundle
                                        .runtime
                                        .config_override
                                        .theme_mode_pref
                                        .clone();
                                    this.store.set_theme_preferences(pid, &pref);
                                    apply_theme_selection(pid, &pref, Some(window), cx);
                                    cx.notify();
                                }));
                            h_flex()
                                .items_center()
                                .gap_1()
                                .child(live_dot(swatch.into()))
                                .child(if active { btn.primary() } else { btn.outline() })
                        })),
                ),
        )
        .child(
            list_row(2, cx)
                .child(
                    v_flex()
                        .w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "自定义主题 (themes/*.json)", "Custom Themes (themes/*.json)")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(if custom_themes.is_empty() {
                                    tr(lang, "当前未发现自定义主题文件", "No custom theme files found")
                                        .to_string()
                                } else {
                                    match lang {
                                        UiLang::ZhCn => {
                                            format!("已发现 {} 套自定义主题", custom_themes.len())
                                        }
                                        UiLang::EnUs => {
                                            format!("Loaded {} custom themes", custom_themes.len())
                                        }
                                    }
                                }),
                        ),
                )
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(260.))
                        .flex_wrap()
                        .justify_end()
                        .items_center()
                        .gap_2()
                        .children(custom_themes.into_iter().enumerate().map(|(idx, name)| {
                            let active = cur_theme_id.eq_ignore_ascii_case(&name);
                            let name_for_click = name.clone();
                            let btn = Button::new(SharedString::from(format!(
                                "theme-custom-{idx}"
                            )))
                            .xsmall()
                            .label(name)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                let pref = this
                                    .store
                                    .bundle
                                    .runtime
                                    .config_override
                                    .theme_mode_pref
                                    .clone();
                                this.store.set_theme_preferences(&name_for_click, &pref);
                                apply_theme_selection(&name_for_click, &pref, Some(window), cx);
                                cx.notify();
                            }));
                            if active { btn.primary() } else { btn.outline() }
                        }))
                        .child(
                            Button::new("theme-reload-custom")
                                .xsmall()
                                .ghost()
                                .child(btn_icon_muted(
                                    "ico-theme-reload-custom",
                                    KubaiIconName::RotateCw,
                                    cx,
                                ))
                                .child(tr(lang, "重载自定义主题", "Reload Custom"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.bridge.send(GuiCommand::ReloadCustomThemes);
                                    this.store.set_notice(
                                        tr(
                                            this.store.ui_lang,
                                            "正在后台扫描 themes/ 目录并加载自定义主题...",
                                            "Scanning themes/ directory in background...",
                                        ),
                                        false,
                                    );
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        ),
                ),
        );

    let theme_section = v_flex()
        .w_full()
        .min_w_0()
        .gap_2p5()
        .child(section_bar_with_icon(
            "sec-ico-theme-hub",
            KubaiIconName::Paintbrush,
            tr(lang, "Theme Hub 主题外观", "Theme Hub & Appearance"),
            Some(SharedString::from(cur_theme_id)),
            None,
            cx,
        ))
        .child(theme_list);

    // 5. Section 4: Compiled Config Preview & Multi-line YAML Deep Merge / JS Script / JSON Overrides
    let app_ent_tpl = cx.entity().clone();
    let override_hub_btn = Button::new("set-override-hub-menu")
        .xsmall()
        .outline()
        .child(btn_icon("ico-set-override-hub", KubaiIconName::Code, cx))
        .child(tr(lang, "Override Hub 预设模板 ▾", "Override Hub ▾"))
        .dropdown_menu(move |mut menu, _, cx| {
            let lang = app_ent_tpl.read(cx).store.ui_lang;
            menu = menu.scrollable(true).item(PopupMenuItem::label(tr(
                lang,
                "一键载入常用覆写与 JS 扩展模板",
                "Load Built-in YAML / JS / JSON Override Templates",
            )));
            for tpl in OVERRIDE_HUB_TEMPLATES {
                let ent = app_ent_tpl.clone();
                let tid = tpl.id;
                let ttitle = tpl.localized_title();
                let tkind = tpl.kind;
                let tcontent = tpl.content;
                menu = menu.item(PopupMenuItem::new(ttitle).on_click(move |_, window, cx| {
                    ent.update(cx, |this, cx| {
                        match tkind {
                            OverrideTemplateKind::Yaml => {
                                this.store.bundle.runtime.config_override.enabled = true;
                                this.yaml_override_input.update(cx, |s, cx| {
                                    s.set_value(tcontent, window, cx);
                                });
                            }
                            OverrideTemplateKind::JavaScript => {
                                this.store.bundle.runtime.config_override.js_enabled = true;
                                this.js_override_input.update(cx, |s, cx| {
                                    s.set_value(tcontent, window, cx);
                                });
                            }
                            OverrideTemplateKind::Json => {
                                this.store.bundle.runtime.config_override.enabled = true;
                                this.json_override_input.update(cx, |s, cx| {
                                    s.set_value(tcontent, window, cx);
                                });
                            }
                        }
                        let jp = this.json_override_input.read(cx).value().to_string();
                        let ya = this.yaml_override_input.read(cx).value().to_string();
                        let js = this.js_override_input.read(cx).value().to_string();
                        let ntp = this.ntp_server_input.read(cx).value().to_string();
                        if this.store.save_config_override(&jp, &ya, &js, &ntp) {
                            let msg = match this.store.ui_lang {
                                UiLang::ZhCn => {
                                    format!("已载入并启用覆写模板：{ttitle} ({tid})")
                                }
                                UiLang::EnUs => {
                                    format!("Loaded & enabled override template: {ttitle} ({tid})")
                                }
                            };
                            this.store.set_notice(msg, false);
                        }
                        cx.notify();
                    });
                }));
            }
            menu
        });

    let override_actions = h_flex()
        .items_center()
        .gap_2()
        .child(override_hub_btn.with_kubai_hover())
        .child(
            Button::new("set-preview-compiled-cfg")
                .xsmall()
                .outline()
                .child(btn_icon("ico-set-preview-cfg", KubaiIconName::Eye, cx))
                .child(tr(lang, "预览当前编译配置", "Preview Compiled Config"))
                .on_click(cx.listener(|this, _, _, cx| {
                    let jp = this.json_override_input.read(cx).value().to_string();
                    let ya = this.yaml_override_input.read(cx).value().to_string();
                    let js = this.js_override_input.read(cx).value().to_string();
                    let ntp = this.ntp_server_input.read(cx).value().to_string();
                    this.store
                        .request_compiled_config_preview(&jp, &ya, &js, &ntp);
                    cx.notify();
                }))
                .with_kubai_hover(),
        )
        .child(
            Button::new("set-save-override-cfg")
                .xsmall()
                .primary()
                .child(btn_icon_primary(
                    "ico-set-save-override",
                    KubaiIconName::Save,
                    cx,
                ))
                .child(tr(lang, "保存覆写配置", "Save Overrides"))
                .on_click(cx.listener(|this, _, _, cx| {
                    let jp = this.json_override_input.read(cx).value().to_string();
                    let ya = this.yaml_override_input.read(cx).value().to_string();
                    let js = this.js_override_input.read(cx).value().to_string();
                    let ntp = this.ntp_server_input.read(cx).value().to_string();
                    let _ = this.store.save_config_override(&jp, &ya, &js, &ntp);
                    cx.notify();
                }))
                .with_kubai_hover(),
        )
        .into_any_element();

    let override_list = list_container(cx)
        .child(
            list_row(0, cx)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(
                                    lang,
                                    "启用结构化深度合并覆写 (YAML Deep Merge / RFC 7396 JSON)",
                                    "Enable Structured Deep-Merge Overrides (YAML / RFC 7396 JSON)",
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "递归合并字典字段，原生支持 prepend-rules / append-rules 与 PROXY 出口占位符替换",
                                    "Recursively merges maps and supports prepend-rules / append-rules with PROXY outbound substitution",
                                )),
                        ),
                )
                .child(
                    Switch::new("set-override-enabled")
                        .checked(store.bundle.runtime.config_override.enabled)
                        .on_click(cx.listener(|this, _, _, cx| {
                            let jp = this.json_override_input.read(cx).value().to_string();
                            let ya = this.yaml_override_input.read(cx).value().to_string();
                            let js = this.js_override_input.read(cx).value().to_string();
                            let ntp = this.ntp_server_input.read(cx).value().to_string();
                            this.store
                                .toggle_config_override_enabled(&jp, &ya, &js, &ntp);
                            cx.notify();
                        })),
                ),
        )
        .child(
            list_row(1, cx)
                .child(
                    v_flex()
                        .w(px(230.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "YAML 深度合并编辑器", "YAML Deep-Merge Editor")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "适用于 Mihomo 规则注入、DNS 策略与实验特性",
                                    "Injects Mihomo rules, DNS policies, and experimental options",
                                )),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w(px(260.))
                        .font_family(MONO_FONT)
                        .child(Textarea::new(&app.yaml_override_input).h(px(124.))),
                ),
        )
        .child(
            list_row(2, cx)
                .child(
                    v_flex()
                        .w(px(230.))
                        .gap_2()
                        .child(
                            v_flex()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_medium()
                                        .text_color(theme.foreground)
                                        .child(tr(
                                            lang,
                                            "JavaScript 脚本覆写引擎",
                                            "JavaScript Override Engine",
                                        )),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(tr(
                                            lang,
                                            "完整兼容 Clash Party / Sub-Store 的 function main(config, profileName) 编程管道",
                                            "Sandboxed Boa JS pipeline compatible with function main(config, profileName)",
                                        )),
                                ),
                        )
                        .child(
                            Switch::new("set-js-override-enabled")
                                .checked(store.bundle.runtime.config_override.js_enabled)
                                .label(tr(lang, "启用 main(config) 脚本", "Enable main(config)"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let jp = this.json_override_input.read(cx).value().to_string();
                                    let ya = this.yaml_override_input.read(cx).value().to_string();
                                    let js = this.js_override_input.read(cx).value().to_string();
                                    let ntp = this.ntp_server_input.read(cx).value().to_string();
                                    this.store.toggle_js_override_enabled(&jp, &ya, &js, &ntp);
                                    cx.notify();
                                })),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w(px(260.))
                        .font_family(MONO_FONT)
                        .child(Textarea::new(&app.js_override_input).h(px(148.))),
                ),
        )
        .child(
            list_row(3, cx)
                .child(
                    v_flex()
                        .w(px(230.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "JSON Merge Patch 编辑器", "JSON Merge Patch Editor")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "适用于 sing-box / Xray-core 深度键值覆写（null 自动删除键）",
                                    "RFC 7396 deep merge patch for sing-box / Xray-core (null removes keys)",
                                )),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w(px(260.))
                        .font_family(MONO_FONT)
                        .child(Textarea::new(&app.json_override_input).h(px(104.))),
                ),
        );

    let mut override_section = v_flex()
        .w_full()
        .min_w_0()
        .gap_2p5()
        .child(section_bar_with_icon(
            "sec-ico-overrides",
            KubaiIconName::FileCode,
            dict.section_config_override,
            Some(SharedString::from(
                store.bundle.runtime.active_core.display_name(),
            )),
            Some(override_actions),
            cx,
        ))
        .child(override_list);

    if let Some(preview) = &store.compiled_preview {
        let preview_text = preview.content.clone();
        let copy_text = preview.content.clone();
        override_section = override_section.child(
            surface_card(cx)
                .child(
                    h_flex()
                        .w_full()
                        .min_w_0()
                        .flex_wrap()
                        .justify_between()
                        .items_center()
                        .gap_2()
                        .child(section_heading(
                            format!(
                                "{} · {}",
                                tr(lang, "当前编译产物预览", "Compiled Config Preview"),
                                preview.filename
                            ),
                            tr(
                                lang,
                                "与下发给代理内核的实际运行配置完全一致",
                                "Exact configuration generated for the selected proxy core",
                            ),
                            cx,
                        ))
                        .child(
                            h_flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    Button::new("set-copy-compiled-preview")
                                        .xsmall()
                                        .outline()
                                        .child(btn_icon(
                                            "ico-set-copy-preview",
                                            KubaiIconName::Copy,
                                            cx,
                                        ))
                                        .child(tr(lang, "复制配置", "Copy Config"))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                copy_text.clone(),
                                            ));
                                            this.store.set_notice(
                                                tr(
                                                    this.store.ui_lang,
                                                    "已复制编译后配置",
                                                    "Copied compiled configuration",
                                                ),
                                                false,
                                            );
                                            cx.notify();
                                        }))
                                        .with_kubai_hover(),
                                )
                                .child(
                                    Button::new("set-close-compiled-preview")
                                        .xsmall()
                                        .ghost()
                                        .child(btn_icon_muted(
                                            "ico-set-close-preview",
                                            KubaiIconName::CircleX,
                                            cx,
                                        ))
                                        .child(tr(lang, "关闭预览", "Close"))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.store.compiled_preview = None;
                                            cx.notify();
                                        }))
                                        .with_kubai_hover(),
                                ),
                        ),
                )
                .child(
                    div()
                        .id("compiled-config-preview-scroll")
                        .w_full()
                        .min_w_0()
                        .max_h(px(320.))
                        .overflow_y_scroll()
                        .overflow_x_hidden()
                        .p_3()
                        .rounded_md()
                        .bg(theme.background)
                        .border_1()
                        .border_color(theme.border.opacity(0.75))
                        .font_family(MONO_FONT)
                        .text_xs()
                        .text_color(theme.foreground)
                        .child(preview_text),
                ),
        );
    }

    // 6. Section 5: Daemon, Local `.cfbak` Backup/Restore & WebDAV Encrypted Cloud Sync
    let is_root_daemon = store.capabilities.as_ref().is_some_and(|c| c.is_privileged);
    let svc_os_name = privileged_service_os_label(lang);
    let (daemon_dot, daemon_title, daemon_sub) = match &store.capabilities {
        Some(caps) => (
            theme.success,
            format!(
                "coreflow-service v{} ({})",
                caps.service_version,
                if caps.is_privileged {
                    tr(lang, "系统提权模式", "Privileged Mode")
                } else {
                    tr(lang, "普通用户模式 · 自动拉起", "User Mode · Auto-Spawned")
                }
            ),
            if caps.is_privileged {
                match lang {
                    UiLang::ZhCn => {
                        format!("已由 {svc_os_name} 托管运行，具备 TUN 虚拟网卡与全局进程分流权限")
                    }
                    UiLang::EnUs => {
                        format!("Managed by {svc_os_name} with full TUN split-tunneling privileges")
                    }
                }
            } else {
                match lang {
                    UiLang::ZhCn => format!(
                        "系统代理与内核管理已就绪；如需 TUN 虚拟网卡全局分流，点击右侧授权安装 {svc_os_name}"
                    ),
                    UiLang::EnUs => format!(
                        "System Proxy ready; click 'Install TUN Service' to authorize {svc_os_name} for TUN mode"
                    ),
                }
            },
        ),
        None => (
            theme.warning,
            tr(lang, "守护服务连接中", "Connecting to Service...").to_string(),
            match lang {
                UiLang::ZhCn => format!(
                    "正在自动拉起本地守护进程，也可点击右侧按钮一键安装系统级 {svc_os_name}"
                ),
                UiLang::EnUs => format!(
                    "Auto-spawning local sidecar daemon, or click 'Install TUN Service' to set up {svc_os_name}"
                ),
            },
        ),
    };

    let backup_and_webdav_list = list_container(cx)
        .child(
            list_row(0, cx)
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(220.))
                        .items_center()
                        .gap_3()
                        .child(
                            KubaiIcon::new("ico-set-daemon", KubaiIconName::Shield)
                                .size(px(16.))
                                .color(daemon_dot)
                                .surface(theme.background),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_medium()
                                        .text_color(theme.foreground)
                                        .child(daemon_title),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(daemon_sub),
                                ),
                        ),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .when(!is_root_daemon, |el| {
                            el.child(
                                Button::new("set-install-priv-daemon")
                                    .xsmall()
                                    .primary()
                                    .child(btn_icon_primary(
                                        "ico-set-install-tun",
                                        KubaiIconName::Shield,
                                        cx,
                                    ))
                                    .child(tr(lang, "一键授权安装 TUN 服务", "Install TUN Service"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.store.trigger_privileged_daemon_setup(true);
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            )
                        })
                        .when(is_root_daemon, |el| {
                            el.child(
                                Button::new("set-uninstall-priv-daemon")
                                    .xsmall()
                                    .ghost()
                                    .child(btn_icon_muted(
                                        "ico-set-uninstall-tun",
                                        KubaiIconName::Trash,
                                        cx,
                                    ))
                                    .child(tr(lang, "卸载系统服务", "Uninstall Service"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.store.trigger_privileged_daemon_setup(false);
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            )
                        })
                        .child(
                            Button::new("set-fail-safe-recover")
                                .xsmall()
                                .outline()
                                .child(btn_icon(
                                    "ico-set-fail-safe",
                                    KubaiIconName::Wrench,
                                    cx,
                                ))
                                .child(tr(lang, "恢复宿主网络", "Recover Network"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.bridge.send(GuiCommand::NetworkRecover);
                                    this.store.set_notice(
                                        tr(
                                            this.store.ui_lang,
                                            "正在执行宿主机网络快照还原...",
                                            "Restoring host network snapshot...",
                                        ),
                                        false,
                                    );
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        ),
                ),
        )
        .child(
            list_row(1, cx)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(
                                    lang,
                                    "备份与云同步端到端加密密码 (Argon2id + AES-256-GCM)",
                                    "E2EE Backup Passphrase (Argon2id + AES-256-GCM, >= 8 chars)",
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "本地 .cfbak 备份导入导出与 WebDAV 云同步共用此加密口令（至少 8 位）；云端仅存储密文",
                                    "Shared passphrase (>= 8 chars) for local .cfbak archives and zero-knowledge WebDAV sync",
                                )),
                        ),
                )
                .child(
                    div()
                        .w(px(260.))
                        .child(Input::new(&app.backup_password_input).mask_toggle()),
                ),
        )
        .child(
            list_row(2, cx)
                .child(
                    v_flex()
                        .w(px(240.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(
                                    lang,
                                    "本地备份导出与导入恢复 (.cfbak)",
                                    "Local Backup Export & Restore (.cfbak)",
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "留空路径将自动定位数据目录下最新的备份包",
                                    "Leave path blank on restore to pick the newest .cfbak in the data directory",
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(260.))
                        .flex_wrap()
                        .justify_end()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(200.))
                                .child(Input::new(&app.backup_restore_path_input)),
                        )
                        .child(
                            Button::new("set-export-backup")
                                .small()
                                .outline()
                                .child(btn_icon("ico-set-export-bak", KubaiIconName::Upload, cx))
                                .child(tr(lang, "导出备份", "Export .cfbak"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let pw =
                                        this.backup_password_input.read(cx).value().to_string();
                                    this.store.export_encrypted_backup(&pw);
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        )
                        .child(
                            Button::new("set-import-restore-backup")
                                .small()
                                .primary()
                                .child(btn_icon_primary(
                                    "ico-set-restore-bak",
                                    KubaiIconName::Download,
                                    cx,
                                ))
                                .child(tr(lang, "导入恢复备份", "Restore .cfbak"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let pw =
                                        this.backup_password_input.read(cx).value().to_string();
                                    let path = this
                                        .backup_restore_path_input
                                        .read(cx)
                                        .value()
                                        .to_string();
                                    let _ = this.store.restore_local_backup(&pw, &path);
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        ),
                ),
        )
        .child(
            list_row(3, cx)
                .child(
                    v_flex()
                        .w(px(220.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "WebDAV 服务器与远端路径", "WebDAV Server & Remote Path")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "支持坚果云、Nextcloud、ownCloud、Alist 等标准 HTTPS WebDAV",
                                    "Supports Nextcloud, ownCloud, Jianguoyun, Alist, and standard HTTPS WebDAV",
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(260.))
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(210.))
                                .child(Input::new(&app.webdav_url_input)),
                        )
                        .child(
                            div()
                                .w(px(190.))
                                .child(Input::new(&app.webdav_path_input)),
                        ),
                ),
        )
        .child(
            list_row(4, cx)
                .child(
                    v_flex()
                        .w(px(220.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "WebDAV 账号与密码", "WebDAV Credentials")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "WebDAV 密码经系统凭证库 / SecretVault 独立加密存储",
                                    "Encrypted at rest via OS credential store / SecretVault",
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(260.))
                        .flex_wrap()
                        .justify_end()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(150.))
                                .child(Input::new(&app.webdav_user_input)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(150.))
                                .child(Input::new(&app.webdav_pass_input).mask_toggle()),
                        )
                        .child(
                            Button::new("set-webdav-save")
                                .xsmall()
                                .ghost()
                                .child(btn_icon_muted(
                                    "ico-set-webdav-save",
                                    KubaiIconName::Save,
                                    cx,
                                ))
                                .child(tr(lang, "保存 WebDAV", "Save WebDAV"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let url = this.webdav_url_input.read(cx).value().to_string();
                                    let user = this.webdav_user_input.read(cx).value().to_string();
                                    let pass = this.webdav_pass_input.read(cx).value().to_string();
                                    let path = this.webdav_path_input.read(cx).value().to_string();
                                    this.store.save_webdav_settings(&url, &user, &pass, &path);
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        )
                        .child(
                            Button::new("set-webdav-upload")
                                .xsmall()
                                .primary()
                                .child(btn_icon_primary(
                                    "ico-set-webdav-up",
                                    KubaiIconName::CloudUpload,
                                    cx,
                                ))
                                .child(tr(lang, "加密上传至云端", "Upload Encrypted"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let url = this.webdav_url_input.read(cx).value().to_string();
                                    let user = this.webdav_user_input.read(cx).value().to_string();
                                    let pass = this.webdav_pass_input.read(cx).value().to_string();
                                    let path = this.webdav_path_input.read(cx).value().to_string();
                                    let bpw =
                                        this.backup_password_input.read(cx).value().to_string();
                                    this.store
                                        .trigger_webdav_upload(&url, &user, &pass, &path, &bpw);
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        )
                        .child(
                            Button::new("set-webdav-download")
                                .xsmall()
                                .outline()
                                .child(btn_icon(
                                    "ico-set-webdav-dl",
                                    KubaiIconName::CloudDownload,
                                    cx,
                                ))
                                .child(tr(lang, "从云端拉取恢复", "Pull & Restore"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let url = this.webdav_url_input.read(cx).value().to_string();
                                    let user = this.webdav_user_input.read(cx).value().to_string();
                                    let pass = this.webdav_pass_input.read(cx).value().to_string();
                                    let path = this.webdav_path_input.read(cx).value().to_string();
                                    let bpw =
                                        this.backup_password_input.read(cx).value().to_string();
                                    this.store
                                        .trigger_webdav_download(&url, &user, &pass, &path, &bpw);
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        ),
                ),
        );

    let security_section = v_flex()
        .w_full()
        .min_w_0()
        .gap_2p5()
        .child(section_bar_with_icon(
            "sec-ico-security",
            KubaiIconName::Archive,
            format!(
                "{} · {}",
                tr(lang, "守护服务与本地备份", "Service & Local Backup"),
                dict.section_webdav_sync
            ),
            None,
            None,
            cx,
        ))
        .child(backup_and_webdav_list);

    v_flex()
        .gap_6()
        .w_full()
        .min_w_0()
        .child(header)
        .child(cores_section)
        .child(dns_section)
        .child(theme_section)
        .child(desktop_section)
        .child(override_section)
        .child(security_section)
}
