use chrono::Local;
use coreflow_ir::{CoreKind, DiagnosticSeverity, EngineMode, OutboundTarget, mask_host};
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::chart::AreaChart;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::CoreFlowApp;
use crate::bridge::GuiCommand;
use crate::i18n::{UiLang, strings, tr};
use crate::kubai::{KubaiHoverExt as _, KubaiIcon, KubaiIconName};
use crate::store::{ActivePage, RulesTab, format_bytes, format_rate};
use crate::views::ip_panel::render_ip_intel_panel;
use crate::views::{
    MONO_FONT, alert_banner, btn_icon, btn_icon_muted, btn_icon_primary, list_container, list_row,
    live_dot, mono_tag, page_header_with_icon, section_bar_with_icon, status_pill, surface_card,
};

#[derive(Clone)]
struct ThroughputPoint {
    x_label: SharedString,
    clock_label: SharedString,
    down_bps: f64,
    up_bps: f64,
}

pub fn render_dashboard(app: &CoreFlowApp, cx: &mut Context<CoreFlowApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;
    let dict = strings(lang);
    let active_core = store.effective_active_core();
    let engine_mode = store.effective_engine_mode();
    let effective_port = store.effective_mixed_port();
    let effective_outbound = store.effective_default_outbound();
    let mismatch_banner = store.runtime_mismatch_banner();
    let whitelist_only = store.bundle.runtime.app_whitelist_only;

    let latest_tick = store.traffic_history.back();
    let down_rate = latest_tick.map(|t| t.down_bytes_per_sec).unwrap_or(0);
    let up_rate = latest_tick.map(|t| t.up_bytes_per_sec).unwrap_or(0);
    let total_down = latest_tick.map(|t| t.total_down_bytes).unwrap_or(0);
    let total_up = latest_tick.map(|t| t.total_up_bytes).unwrap_or(0);
    let active_conns = latest_tick
        .map(|t| t.active_connections as usize)
        .unwrap_or(store.connections.len());

    let iface_label = store
        .network_guard
        .as_ref()
        .and_then(|g| g.primary_interface.clone())
        .or_else(|| store.service_status.active_interface.clone())
        .unwrap_or_else(|| "en0".to_string());

    let core_mem = store.audit_snapshot.core_memory_bytes;
    let mem_value = if core_mem > 0 {
        format_bytes(core_mem)
    } else {
        format!("0 B ({iface_label})")
    };

    let ssid_part = store
        .audit_snapshot
        .current_ssid
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!("Wi-Fi {s}"))
        .unwrap_or_else(|| iface_label.clone());

    let lan_ip_part = store
        .audit_snapshot
        .intranet_ips
        .first()
        .cloned()
        .unwrap_or_else(|| "LAN —".to_string());

    let env_sub = format!("{ssid_part} · {lan_ip_part}");

    // 1. Standard Page Header
    let header = page_header_with_icon(
        "hdr-ico-dashboard",
        KubaiIconName::Gauge,
        dict.dashboard_title,
        dict.dashboard_subtitle,
        Button::new("dash-recover-net")
            .small()
            .outline()
            .child(btn_icon("ico-dash-recover", KubaiIconName::Wrench, cx))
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
        cx,
    );

    // 2. Unified 4-Column Stat Strip (one calm hairline container)
    let stats_strip = h_flex()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .rounded_lg()
        .overflow_hidden()
        .bg(theme.secondary.opacity(0.22))
        .border_1()
        .border_color(theme.border.opacity(0.8))
        .child(stat_cell(
            0,
            "stat-ico-down",
            KubaiIconName::Download,
            theme.primary,
            tr(lang, "下行速率", "Download Rate"),
            format_rate(down_rate),
            format!("{} {}", tr(lang, "累计", "Total"), format_bytes(total_down)),
            cx,
        ))
        .child(stat_cell(
            1,
            "stat-ico-up",
            KubaiIconName::Upload,
            theme.success,
            tr(lang, "上行速率", "Upload Rate"),
            format_rate(up_rate),
            format!("{} {}", tr(lang, "累计", "Total"), format_bytes(total_up)),
            cx,
        ))
        .child(stat_cell(
            2,
            "stat-ico-conn",
            KubaiIconName::Activity,
            theme.primary,
            tr(lang, "活跃连接", "Active Sockets"),
            active_conns.to_string(),
            format!("127.0.0.1:{effective_port}"),
            cx,
        ))
        .child(stat_cell(
            3,
            "stat-ico-mem",
            KubaiIconName::Cpu,
            theme.muted_foreground,
            tr(lang, "内核内存与网络环境", "Core Memory & Network"),
            mem_value,
            env_sub,
            cx,
        ));

    // 3. Asymmetric Split: Left = Smooth GPU AreaChart, Right = Segmented Core & Mode Panel
    let max_bps = store
        .traffic_history
        .iter()
        .map(|t| t.down_bytes_per_sec.max(t.up_bytes_per_sec))
        .max()
        .unwrap_or(1024)
        .max(1024);

    let history_len = store.traffic_history.len();
    let chart_points: Vec<ThroughputPoint> = store
        .traffic_history
        .iter()
        .enumerate()
        .map(|(idx, tick)| {
            let secs_ago = history_len.saturating_sub(1 + idx);
            let x_label = if secs_ago == 0 {
                SharedString::from(tr(lang, "现在", "now"))
            } else {
                SharedString::from(format!("-{secs_ago}s"))
            };
            let clock_label = SharedString::from(
                tick.timestamp
                    .with_timezone(&Local)
                    .format("%H:%M:%S")
                    .to_string(),
            );
            ThroughputPoint {
                x_label,
                clock_label,
                down_bps: tick.down_bytes_per_sec as f64,
                up_bps: tick.up_bytes_per_sec as f64,
            }
        })
        .collect();

    let area_chart = AreaChart::new(chart_points)
        .id("dashboard-throughput-area-chart")
        .x(|p| p.x_label.clone())
        .y(|p| p.down_bps)
        .stroke(theme.primary)
        .fill(linear_gradient(
            180.,
            linear_color_stop(theme.primary.opacity(0.28), 0.),
            linear_color_stop(theme.primary.opacity(0.01), 1.),
        ))
        .natural()
        .name(tr(lang, "下行速率", "Download"))
        .y(|p| p.up_bps)
        .stroke(theme.muted_foreground.opacity(0.75))
        .fill(linear_gradient(
            180.,
            linear_color_stop(theme.muted_foreground.opacity(0.14), 0.),
            linear_color_stop(theme.muted_foreground.opacity(0.01), 1.),
        ))
        .natural()
        .name(tr(lang, "上行速率", "Upload"))
        .tick_margin(15)
        .grid(true)
        .tooltip_title(|p| SharedString::from(format!("Time {}", p.clock_label)))
        .tooltip_value(|_, _, val| SharedString::from(format_rate(val.max(0.0) as u64)));

    let chart_panel = surface_card(cx)
        .flex_1()
        .min_w(px(360.))
        .gap_3()
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .flex_wrap()
                .justify_between()
                .items_center()
                .gap_2()
                .child(
                    v_flex()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "实时吞吐曲线", "Live Throughput")),
                        )
                        .child(div().text_xs().text_color(theme.muted_foreground).child(tr(
                            lang,
                            "最近 60 秒 · 移动鼠标可查看逐秒速率",
                            "Last 60s · Hover to inspect per-second bandwidth",
                        ))),
                )
                .child(
                    h_flex()
                        .items_center()
                        .gap_4()
                        .child(
                            h_flex()
                                .items_center()
                                .gap_1p5()
                                .child(live_dot(theme.primary))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(tr(lang, "下行", "Down")),
                                ),
                        )
                        .child(
                            h_flex()
                                .items_center()
                                .gap_1p5()
                                .child(live_dot(theme.muted_foreground.opacity(0.7)))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(tr(lang, "上行", "Up")),
                                ),
                        )
                        .child(
                            div()
                                .font_family(MONO_FONT)
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(format!(
                                    "{} {}",
                                    tr(lang, "峰值", "Peak"),
                                    format_rate(max_bps)
                                )),
                        ),
                ),
        )
        .child(
            div()
                .h(px(212.))
                .w_full()
                .min_w_0()
                .pt_2()
                .child(area_chart),
        );

    let all_cores = CoreKind::all();
    let selected_core_idx = all_cores
        .iter()
        .position(|k| *k == active_core)
        .unwrap_or(0);

    let mode_items: [(EngineMode, &'static str, &'static str); 4] = [
        (
            EngineMode::SystemProxy,
            dict.engine_system_proxy,
            tr(
                lang,
                "免管理员即开即用，覆盖浏览器与桌面应用",
                "Zero-privilege mode for browsers and desktop apps",
            ),
        ),
        (
            EngineMode::UtunSplit,
            dict.engine_utun,
            tr(
                lang,
                "需系统守护服务，接管全部命令行与 UDP 流量",
                "Privileged daemon capturing all CLI & UDP sockets",
            ),
        ),
        (
            EngineMode::WinDivert,
            tr(lang, "Wintun 进程分流", "Wintun Process Split"),
            tr(
                lang,
                "Windows 虚拟网卡按进程精细分流（需系统服务）",
                "Per-process Wintun split routing via Windows service",
            ),
        ),
        (
            EngineMode::NeAppProxy,
            dict.engine_ne,
            tr(
                lang,
                "透明应用代理（需签名系统扩展）",
                "Signed macOS Network Extension transparent proxy",
            ),
        ),
    ];

    // Active outbound quick summary inside the right-hand instrument panel
    let mask = store.bundle.runtime.privacy_mask_hosts;
    let exit_summary = match &effective_outbound {
        OutboundTarget::Node(nid) => store.bundle.nodes.iter().find(|n| n.id == *nid).map(|n| {
            let addr = if mask {
                format!("{}:{}", mask_host(&n.server), n.port)
            } else {
                format!("{}:{}", n.server, n.port)
            };
            let lat = n
                .probe_cache
                .http204_ms
                .or(n.probe_cache.tcping_ms)
                .map(|ms| format!("{ms} ms"))
                .unwrap_or_else(|| tr(lang, "未测速", "Untested").to_string());
            (
                n.name.clone(),
                Some(n.protocol_kind().short_badge().to_string()),
                format!("{addr}  ·  {lat}"),
            )
        }),
        OutboundTarget::Group(gid) => {
            store
                .bundle
                .proxy_groups
                .iter()
                .find(|g| g.id == *gid)
                .map(|g| {
                    let node_cnt = store.group_active_matching_nodes(g).len();
                    let badge = match lang {
                        UiLang::ZhCn => format!("{node_cnt} 节点"),
                        UiLang::EnUs => format!("{node_cnt} nodes"),
                    };
                    let sub = match store.resolve_group_active_target(*gid) {
                        Some(act) => format!(
                            "{}  ·  {}: {}",
                            g.kind.display_name(),
                            tr(lang, "当前", "Active"),
                            store.describe_target_short(&act)
                        ),
                        None => g.kind.display_name().to_string(),
                    };
                    (g.name.clone(), Some(badge), sub)
                })
        }
        OutboundTarget::Chain(cid) => store.bundle.chains.iter().find(|c| c.id == *cid).map(|c| {
            let hops = c.hop_len();
            let badge = match lang {
                UiLang::ZhCn => format!("{hops} 跳"),
                UiLang::EnUs => format!("{hops} hops"),
            };
            (
                c.name.clone(),
                Some(badge),
                tr(lang, "多跳串联代理链路", "Multi-hop proxy chain").to_string(),
            )
        }),
        _ => None,
    };

    let control_panel = list_container(cx)
        .w(px(336.))
        .flex_shrink_0()
        .child(
            v_flex()
                .w_full()
                .px_4()
                .py_3p5()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .font_medium()
                        .text_color(theme.muted_foreground)
                        .child(tr(lang, "代理内核", "Proxy Core")),
                )
                .child(
                    TabBar::new("dash-core-segmented")
                        .segmented()
                        .small()
                        .selected_index(selected_core_idx)
                        .on_click(cx.listener(move |this, idx: &usize, _, cx| {
                            if let Some(&kind) = all_cores.get(*idx) {
                                this.store.set_active_core(kind);
                                cx.notify();
                            }
                        }))
                        .children(
                            all_cores
                                .into_iter()
                                .map(|kind| Tab::new().label(kind.display_name())),
                        ),
                ),
        )
        .child(
            v_flex()
                .w_full()
                .border_t_1()
                .border_color(theme.border.opacity(0.65))
                .children(
                    mode_items
                        .into_iter()
                        .filter(|(mode, _, _)| {
                            *mode == engine_mode || store.engine_mode_available(*mode)
                        })
                        .enumerate()
                        .map(|(idx, (mode, label, desc))| {
                            let active = engine_mode == mode;
                            h_flex()
                                .id(SharedString::from(format!("dash-mode-{mode:?}")))
                                .w_full()
                                .min_w_0()
                                .px_4()
                                .py_2p5()
                                .gap_3()
                                .items_center()
                                .cursor_pointer()
                                .when(idx > 0, |el| {
                                    el.border_t_1().border_color(theme.border.opacity(0.55))
                                })
                                .bg(if active {
                                    theme.secondary.opacity(0.45)
                                } else {
                                    transparent_black()
                                })
                                .hover(|s| s.bg(theme.secondary.opacity(0.4)))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.store.set_engine_mode(mode);
                                    cx.notify();
                                }))
                                .child(live_dot(if active { theme.primary } else { theme.border }))
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(px(2.))
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(if active {
                                                    FontWeight::MEDIUM
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .text_color(theme.foreground)
                                                .child(label),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(desc),
                                        ),
                                )
                        }),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .px_4()
                .py_3()
                .justify_between()
                .items_center()
                .gap_2()
                .bg(theme.background.opacity(0.35))
                .border_t_1()
                .border_color(theme.border.opacity(0.65))
                .child(match exit_summary {
                    Some((name, badge, sub)) => v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.))
                        .child(
                            h_flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_medium()
                                        .text_color(theme.foreground)
                                        .child(name),
                                )
                                .when_some(badge, |el, b| el.child(mono_tag(b, cx))),
                        )
                        .child(
                            div()
                                .font_family(MONO_FONT)
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(sub),
                        )
                        .into_any_element(),
                    None => div()
                        .flex_1()
                        .min_w_0()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(tr(
                            lang,
                            "当前默认出口为直连，尚未选择代理节点",
                            "Default exit is Direct — select a node or group",
                        ))
                        .into_any_element(),
                })
                .child(
                    Button::new("dash-jump-nodes")
                        .xsmall()
                        .ghost()
                        .child(btn_icon_muted("ico-dash-nodes", KubaiIconName::Server, cx))
                        .child(tr(lang, "管理节点", "Nodes"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.active_page = ActivePage::Nodes;
                            cx.notify();
                        }))
                        .with_kubai_hover(),
                ),
        );

    let main_split = h_flex()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .items_start()
        .gap_5()
        .child(chart_panel)
        .child(control_panel);

    let ip_intel_section = render_ip_intel_panel(app, cx).into_any_element();

    let needs_tun_privilege =
        (matches!(engine_mode, EngineMode::UtunSplit | EngineMode::WinDivert)
            || store.unprivileged_mode_fallback)
            && !store.capabilities.as_ref().is_some_and(|c| c.is_privileged);
    let missing_active_core = !store.cores.iter().any(|c| c.kind == active_core);

    let mut root = v_flex().gap_6().w_full().min_w_0().child(header);

    if let Some(banner) = mismatch_banner {
        root = root.child(alert_banner(banner, theme.danger, cx));
    }

    if whitelist_only {
        root = root.child(
            list_container(cx).child(
                list_row(0, cx)
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w(px(220.))
                            .items_center()
                            .gap_2p5()
                            .child(status_pill(
                                tr(lang, "应用白名单模式", "App Whitelist Active"),
                                theme.warning,
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_xs()
                                    .text_color(theme.foreground)
                                    .child(tr(
                                        lang,
                                        "当前已开启「仅代理白名单应用」：不在应用分流列表内的浏览器或其他进程将全部走物理网卡直连。",
                                        "App Whitelist Mode is enabled: processes not explicitly listed in App Rules bypass the proxy via Direct.",
                                    )),
                            ),
                    )
                    .child(
                        Button::new("dash-jump-app-whitelist")
                            .xsmall()
                            .outline()
                            .label(tr(lang, "查看应用规则", "App Rules"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.store.active_page = ActivePage::Rules;
                                this.store.rules_tab = RulesTab::Apps;
                                cx.notify();
                            }))
                            .with_kubai_hover(),
                    ),
            ),
        );
    }

    if needs_tun_privilege || missing_active_core {
        let mut setup_rows = list_container(cx);
        let mut row_idx = 0usize;
        if needs_tun_privilege {
            setup_rows = setup_rows.child(
                list_row(row_idx, cx)
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w(px(220.))
                            .items_center()
                            .gap_2p5()
                            .child(status_pill(tr(lang, "向导", "Setup"), theme.warning))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_xs()
                                    .text_color(theme.foreground)
                                    .child(tr(
                                        lang,
                                        "当前选择了 TUN 虚拟网卡全局分流，但后台服务尚未提权。可点击右侧一键弹出系统授权安装系统服务，或直接切换为免授权「系统代理」即刻使用。",
                                        "TUN mode requires root service privileges. Click Authorize to install the system daemon via native OS prompt, or switch to zero-privilege System Proxy.",
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("dash-switch-sysproxy")
                                    .xsmall()
                                    .outline()
                                    .child(btn_icon(
                                        "ico-dash-sysproxy",
                                        KubaiIconName::Network,
                                        cx,
                                    ))
                                    .child(tr(lang, "改用系统代理", "Use System Proxy"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.store.set_engine_mode(EngineMode::SystemProxy);
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            )
                            .child(
                                Button::new("dash-auth-tun-daemon")
                                    .xsmall()
                                    .primary()
                                    .child(btn_icon_primary(
                                        "ico-dash-auth-tun",
                                        KubaiIconName::Shield,
                                        cx,
                                    ))
                                    .child(tr(lang, "一键授权启用 TUN 服务", "Authorize TUN Service"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.store.trigger_privileged_daemon_setup(true);
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            ),
                    ),
            );
            row_idx += 1;
        }
        if missing_active_core {
            setup_rows = setup_rows.child(
                list_row(row_idx, cx)
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w(px(220.))
                            .items_center()
                            .gap_2p5()
                            .child(status_pill(tr(lang, "内核", "Core"), theme.primary))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_xs()
                                    .text_color(theme.foreground)
                                    .child(format!(
                                        "尚未检测到本地 {} 二进制文件。点击右侧按钮即可自动通过加速源下载并完成 SHA-256 校验安装。",
                                        active_core.display_name()
                                    )),
                            ),
                    )
                    .child(
                        Button::new("dash-quick-dl-core")
                            .xsmall()
                            .primary()
                            .child(btn_icon_primary(
                                "ico-dash-dl-core",
                                KubaiIconName::Download,
                                cx,
                            ))
                            .child(format!("一键下载 {}", active_core.display_name()))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.store.download_core(active_core);
                                cx.notify();
                            }))
                            .with_kubai_hover(),
                    ),
            );
        }
        root = root.child(setup_rows);
    }

    root = root
        .child(stats_strip)
        .child(main_split)
        .child(ip_intel_section);

    // 4. Compatibility Diagnostics (only shown when warnings/errors exist)
    if !store.diagnostics.is_empty() {
        let diag_block = v_flex()
            .w_full()
            .min_w_0()
            .gap_2p5()
            .child(section_bar_with_icon(
                "sec-ico-diag",
                KubaiIconName::ShieldAlert,
                tr(lang, "协议兼容性提示", "Compatibility Diagnostics"),
                Some(SharedString::from(format!("{}", store.diagnostics.len()))),
                None,
                cx,
            ))
            .child(
                list_container(cx).children(store.diagnostics.iter().enumerate().map(
                    |(idx, diag)| {
                        let color = match diag.severity {
                            DiagnosticSeverity::Error => theme.danger,
                            DiagnosticSeverity::Warning => theme.warning,
                            DiagnosticSeverity::Info => theme.primary,
                        };
                        let sev_label = match diag.severity {
                            DiagnosticSeverity::Error => tr(lang, "阻断", "Blocked"),
                            DiagnosticSeverity::Warning => tr(lang, "提示", "Warning"),
                            DiagnosticSeverity::Info => tr(lang, "信息", "Info"),
                        };
                        let mut row = list_row(idx, cx).child(
                            h_flex()
                                .flex_1()
                                .min_w(px(220.))
                                .items_center()
                                .gap_2p5()
                                .child(status_pill(sev_label, color))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .text_color(theme.foreground)
                                        .child(diag.message.clone()),
                                ),
                        );
                        if let Some(rec) = diag.recommended_core {
                            row = row.child(
                                Button::new(SharedString::from(format!("diag-rec-{idx}")))
                                    .xsmall()
                                    .outline()
                                    .label(format!(
                                        "{} {}",
                                        tr(lang, "切换至", "Switch to"),
                                        rec.display_name()
                                    ))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.set_active_core(rec);
                                        cx.notify();
                                    })),
                            );
                        }
                        row
                    },
                )),
            );
        root = root.child(diag_block);
    }

    root
}

#[allow(clippy::too_many_arguments)]
fn stat_cell(
    index: usize,
    icon_id: &'static str,
    icon: KubaiIconName,
    icon_color: Hsla,
    label: impl Into<SharedString>,
    value: impl Into<SharedString>,
    sub: impl Into<SharedString>,
    cx: &App,
) -> impl IntoElement {
    let theme = cx.theme();
    v_flex()
        .flex_1()
        .min_w(px(188.))
        .px_4()
        .py_3p5()
        .gap_1()
        .when(index > 0, |el| {
            el.border_l_1().border_color(theme.border.opacity(0.65))
        })
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(label.into()),
                )
                .child(
                    KubaiIcon::new(icon_id, icon)
                        .size(px(14.5))
                        .color(icon_color)
                        .surface(theme.background),
                ),
        )
        .child(
            div()
                .font_family(MONO_FONT)
                .text_lg()
                .font_semibold()
                .text_color(theme.foreground)
                .child(value.into()),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(sub.into()),
        )
        .with_kubai_hover()
}
