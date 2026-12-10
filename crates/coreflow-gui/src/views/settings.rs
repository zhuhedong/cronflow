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
use crate::theme_hub::{
    THEME_HUB_FAMILIES, apply_theme_selection, list_custom_theme_names, reload_custom_themes,
};
use crate::views::{
    MONO_FONT, btn_icon, btn_icon_muted, btn_icon_primary, list_container, list_row, live_dot,
    page_header_with_icon, section_bar_with_icon, section_heading, status_pill, surface_card,
};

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
    let cores_list = list_container(cx).children(
        CoreKind::all()
            .into_iter()
            .enumerate()
            .map(|(idx, kind)| {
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
                    None => "尚未安装本地二进制".to_string(),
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
            }),
    )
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
                            .child("GitHub 镜像加速源"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child("用于内核与规则集下载加速；留空时直连失败将自动回退内置镜像"),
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
                            ("直连", ""),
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

    // 3. Section 2: Editable Local Port, Upstream DNS & Routing Preferences
    let save_net_btn = Button::new("set-save-network")
        .xsmall()
        .outline()
        .child(btn_icon("ico-set-save-net", KubaiIconName::Save, cx))
        .child(tr(lang, "保存端口与 DNS", "Save Port & DNS"))
        .on_click(cx.listener(|this, _, _, cx| {
            let port = this.mixed_port_input.read(cx).value().to_string();
            let dom = this.domestic_dns_input.read(cx).value().to_string();
            let rem = this.remote_dns_input.read(cx).value().to_string();
            this.store.update_network_settings(&port, &dom, &rem);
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
                                .child("本地混合入站端口 (HTTP / SOCKS5)"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("监听 127.0.0.1，供系统代理与终端命令行共用"),
                        ),
                )
                .child(div().w(px(120.)).child(Input::new(&app.mixed_port_input))),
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
                                .child("上游 DNS 服务器"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("左侧为国内直连 DNS，右侧为经代理转发的海外加密 DNS"),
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
                                .child("Fake-IP 加速"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(format!(
                                    "仅在 utun 全局分流下启用（{}），自动跳过 Apple 与局域网域名",
                                    store.bundle.runtime.dns.fake_ip_v4_range
                                )),
                        ),
                )
                .child(
                    Switch::new("set-fake-ip")
                        .checked(store.bundle.runtime.dns.enable_fake_ip)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.toggle_fake_ip();
                            cx.notify();
                        })),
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
                                .child("私有局域网与中国大陆直连"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("自动绕过内网网段与直连白名单，降低日常访问延迟"),
                        ),
                )
                .child(
                    Switch::new("set-bypass-cn")
                        .checked(store.bundle.runtime.geo_routing.bypass_cn)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.toggle_bypass_cn();
                            cx.notify();
                        })),
                ),
        )
        .child({
            let tun_stacks = TunStack::all();
            let active_stack_idx = tun_stacks
                .iter()
                .position(|s| *s == store.bundle.runtime.tun_stack)
                .unwrap_or(0);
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
                                .child("TUN 虚拟网卡用户态协议栈 (TUN Stack)"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("Mixed 兼顾系统 TCP 高吞吐与 gVisor UDP 稳定性（游戏与 QUIC 推荐 Mixed）"),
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
                                .child("流量协议域名嗅探 (TLS / HTTP / QUIC Sniffer)"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("对硬编码 IP 请求提取真实握手 SNI / Host，避免域名分流规则失效"),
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

    // 4. Section 3: macOS Desktop & System Integration (`LaunchAgent`, Dock Icon, NTP, Language)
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
                                .child("管理 ~/Library/LaunchAgents/com.coreflow.gui.plist，无需 root 即可登录自启"),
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
                                .child(dict.setting_hide_dock_icon),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("即时切换 NSApplicationActivationPolicyAccessory，隐藏 Dock 图标并保留右上角菜单栏控制"),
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
                                .child("NTP 时间同步"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("为 VMess / TLS / Reality 握手提供内核级时钟校准（默认 time.apple.com）"),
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
                                .child("即时切换导航栏、运行状态栏与核心操作文案语言（也可在顶部标题栏一键切换）"),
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
                                .child("菜单栏图标旁实时显示上下行网速"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("代理运行时在系统顶部状态栏紧凑展示实时吞吐（如 ↑12K ↓3.4M）"),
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
            dict.section_macos_desktop,
            None,
            None,
            cx,
        ))
        .child(desktop_list);

    // 4b. Theme Hub Section (6 Dual-Mode Presets + Custom JSON Themes)
    let cur_theme_id = store.bundle.runtime.config_override.theme_name.clone();
    let cur_mode_pref = store
        .bundle
        .runtime
        .config_override
        .theme_mode_pref
        .clone();
    let mode_prefs = [("system", "跟随系统"), ("light", "浅色 Light"), ("dark", "深色 Dark")];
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
                                .child("明暗外观策略"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("支持放置自定义 .json 主题文件至数据目录 themes/ 文件夹扩展配色"),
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
                                .child("Theme Hub 精选双模配色"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("每套主题均含独立日间与夜间调色板"),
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
                                .child("自定义主题 (themes/*.json)"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(if custom_themes.is_empty() {
                                    "当前未发现自定义主题文件".to_string()
                                } else {
                                    format!("已发现 {} 套自定义主题", custom_themes.len())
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
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let loaded = reload_custom_themes(cx);
                                    let fam = this
                                        .store
                                        .bundle
                                        .runtime
                                        .config_override
                                        .theme_name
                                        .clone();
                                    let pref = this
                                        .store
                                        .bundle
                                        .runtime
                                        .config_override
                                        .theme_mode_pref
                                        .clone();
                                    apply_theme_selection(&fam, &pref, Some(window), cx);
                                    this.store.set_notice(
                                        format!("已重新扫描 themes/ 目录，载入 {loaded} 套自定义主题"),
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
        .dropdown_menu(move |mut menu, _, _| {
            menu = menu
                .scrollable(true)
                .item(PopupMenuItem::label("一键载入常用覆写与 JS 扩展模板"));
            for tpl in OVERRIDE_HUB_TEMPLATES {
                let ent = app_ent_tpl.clone();
                let tid = tpl.id;
                let ttitle = tpl.title;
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
                            this.store.set_notice(
                                format!("已载入并启用覆写模板：{ttitle} ({tid})"),
                                false,
                            );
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
                    this.store.request_compiled_config_preview();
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
                                .child("启用结构化深度合并覆写 (YAML Deep Merge / RFC 7396 JSON)"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("递归合并字典字段，原生支持 prepend-rules / append-rules 与 PROXY 出口占位符替换"),
                        ),
                )
                .child(
                    Switch::new("set-override-enabled")
                        .checked(store.bundle.runtime.config_override.enabled)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.toggle_config_override_enabled();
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
                                .child("YAML 深度合并编辑器"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("适用于 Mihomo 规则注入、DNS 策略与实验特性"),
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
                                        .child("JavaScript 脚本覆写引擎"),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child("完整兼容 Clash Party / Sub-Store 的 function main(config, profileName) 编程管道"),
                                ),
                        )
                        .child(
                            Switch::new("set-js-override-enabled")
                                .checked(store.bundle.runtime.config_override.js_enabled)
                                .label("启用 main(config) 脚本")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.toggle_js_override_enabled();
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
                                .child("JSON Merge Patch 编辑器"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("适用于 sing-box / Xray-core 深度键值覆写（null 自动删除键）"),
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
                            format!("当前编译产物预览 · {}", preview.filename),
                            "与下发给代理内核的实际运行配置完全一致",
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
                                        .child("复制配置")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                copy_text.clone(),
                                            ));
                                            this.store.set_notice("已复制编译后配置", false);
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
                                        .child("关闭预览")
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
    let is_root_daemon = store
        .capabilities
        .as_ref()
        .is_some_and(|c| c.is_privileged);
    let (daemon_dot, daemon_title, daemon_sub) = match &store.capabilities {
        Some(caps) => (
            theme.success,
            format!(
                "coreflow-service v{}（{}）",
                caps.service_version,
                if caps.is_privileged {
                    "root 提权模式"
                } else {
                    "普通用户模式（自动拉起）"
                }
            ),
            if caps.is_privileged {
                "已具备 utun 虚拟网卡与全局分流权限".to_string()
            } else {
                "系统代理与内核管理已就绪；如需 TUN 虚拟网卡全局分流，点击右侧「一键授权安装 TUN 服务」即可".to_string()
            },
        ),
        None => (
            theme.warning,
            "守护服务连接中".to_string(),
            "正在自动拉起本地守护进程，也可点击右侧按钮一键安装系统级 LaunchDaemon".to_string(),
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
                                    this.store
                                        .set_notice("正在执行宿主机网络快照还原...", false);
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
                                .child("备份与云同步端到端加密密码 (Argon2id + AES-256-GCM)"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("本地 .cfbak 备份导入导出与 WebDAV 云同步共用此加密口令；云端仅存储密文，零明文泄露"),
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
                                .child("本地备份导出与导入恢复 (.cfbak)"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("留空路径将自动定位数据目录下最新的备份包"),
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
                                .child("WebDAV 服务器与远端路径"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("支持坚果云、Nextcloud、ownCloud、Alist 等标准 WebDAV"),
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
                                .child("WebDAV 账号与密码"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("WebDAV 密码经本地 Keychain / SecretVault 独立加密存储"),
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
            format!("守护服务 · 本地备份 · {}", dict.section_webdav_sync),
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
