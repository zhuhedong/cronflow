use chrono::Local;
use coreflow_ir::{LogLevel, mask_host};
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::CoreFlowApp;
use crate::bridge::GuiCommand;
use crate::i18n::{strings, tr};
use crate::kubai::{KubaiHoverExt as _, KubaiIcon, KubaiIconName};
use crate::store::{MonitorTab, format_bytes};
use crate::views::{
    MONO_FONT, btn_icon, btn_icon_muted, btn_icon_primary, empty_state_row, list_container,
    list_row, mono_tag, page_header_with_icon, section_bar_with_icon, status_pill,
};

pub fn render_monitor(app: &CoreFlowApp, cx: &mut Context<CoreFlowApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;
    let dict = strings(lang);
    let privacy_mask = store.bundle.runtime.privacy_mask_hosts;
    let display_host = move |raw: &str| -> String {
        if privacy_mask {
            mask_host(raw)
        } else {
            raw.to_string()
        }
    };
    let filter_q = app
        .monitor_filter_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();

    // 1. Standard Page Header
    let header_actions = h_flex()
        .flex_wrap()
        .items_center()
        .gap_2()
        .when(store.monitor_tab == MonitorTab::Connections, |el| {
            el.child(
                Button::new("mon-close-all")
                    .small()
                    .outline()
                    .child(btn_icon("ico-mon-close-all", KubaiIconName::OctagonX, cx))
                    .child(tr(lang, "断开全部连接", "Close All"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.store.bridge.send(GuiCommand::CloseAllConnections);
                        this.store.connections.clear();
                        cx.notify();
                    }))
                    .with_kubai_hover(),
            )
        })
        .when(store.monitor_tab == MonitorTab::HistoryDns, |el| {
            el.child(
                Button::new("mon-refresh-audit")
                    .small()
                    .outline()
                    .child(btn_icon(
                        "ico-mon-refresh-audit",
                        KubaiIconName::RotateCw,
                        cx,
                    ))
                    .child(tr(lang, "刷新审计快照", "Refresh Audit"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.store.bridge.send(GuiCommand::RequestAuditSnapshot);
                        cx.notify();
                    }))
                    .with_kubai_hover(),
            )
        })
        .when(store.monitor_tab == MonitorTab::Logs, |el| {
            el.child(
                Button::new("mon-pause-logs")
                    .small()
                    .ghost()
                    .child(
                        btn_icon_muted(
                            "ico-mon-pause-logs",
                            if store.logs_paused {
                                KubaiIconName::Play
                            } else {
                                KubaiIconName::Pause
                            },
                            cx,
                        )
                        .pulse_key(if store.logs_paused { 1 } else { 2 }),
                    )
                    .child(if store.logs_paused {
                        tr(lang, "继续滚动", "Resume")
                    } else {
                        tr(lang, "暂停滚动", "Pause")
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.store.logs_paused = !this.store.logs_paused;
                        cx.notify();
                    }))
                    .with_kubai_hover(),
            )
            .child(
                Button::new("mon-clear-logs")
                    .small()
                    .ghost()
                    .child(btn_icon_muted("ico-mon-clear-logs", KubaiIconName::Trash, cx))
                    .child(tr(lang, "清空", "Clear"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.store.logs.clear();
                        cx.notify();
                    }))
                    .with_kubai_hover(),
            )
            .child(
                Button::new("mon-export-diag")
                    .small()
                    .primary()
                    .child(btn_icon_primary(
                        "ico-mon-export-diag",
                        KubaiIconName::FileDown,
                        cx,
                    ))
                    .child(tr(lang, "导出诊断包", "Export Diagnostics"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.store.export_sanitized_diagnostics();
                        cx.notify();
                    }))
                    .with_kubai_hover(),
            )
        })
        .when(store.monitor_tab == MonitorTab::Mitm, |el| {
            el.child(
                Button::new("mon-refresh-mitm")
                    .small()
                    .outline()
                    .child(btn_icon("ico-mon-refresh-mitm", KubaiIconName::RotateCw, cx))
                    .child(tr(lang, "刷新抓包状态", "Refresh CA"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.store
                            .bridge
                            .send(GuiCommand::MitmStatusOrGenerateCa { regenerate: false });
                        cx.notify();
                    }))
                    .with_kubai_hover(),
            )
        });

    let header = page_header_with_icon(
        "hdr-ico-monitor",
        KubaiIconName::Activity,
        dict.monitor_title,
        dict.monitor_subtitle,
        header_actions,
        cx,
    );

    // 2. 4-Way Segmented TabBar + Live Filter Input
    let all_tabs = [
        MonitorTab::Connections,
        MonitorTab::HistoryDns,
        MonitorTab::Logs,
        MonitorTab::Mitm,
    ];
    let tab_idx = all_tabs
        .iter()
        .position(|t| *t == store.monitor_tab)
        .unwrap_or(0);

    let log_levels = [
        (None, "全部"),
        (Some(LogLevel::Error), "ERROR"),
        (Some(LogLevel::Warn), "WARN"),
        (Some(LogLevel::Info), "INFO"),
    ];
    let selected_lvl_idx = log_levels
        .iter()
        .position(|(l, _)| *l == store.log_level_filter)
        .unwrap_or(0);

    let captured_len = store
        .mitm_ca
        .as_ref()
        .map(|m| m.captured_requests.len())
        .unwrap_or(0);

    let toolbar = h_flex()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .justify_between()
        .items_center()
        .gap_3()
        .px_4()
        .py_2p5()
        .bg(theme.background.opacity(0.45))
        .border_b_1()
        .border_color(theme.border.opacity(0.65))
        .child(
            h_flex()
                .flex_wrap()
                .items_center()
                .gap_3()
                .child(
                    TabBar::new("monitor-view-tabs")
                        .segmented()
                        .small()
                        .selected_index(tab_idx)
                        .on_click(cx.listener(move |this, idx: &usize, _, cx| {
                            if let Some(&next_tab) = all_tabs.get(*idx) {
                                this.store.monitor_tab = next_tab;
                                if next_tab == MonitorTab::HistoryDns && this.store.service_connected
                                {
                                    this.store.bridge.send(GuiCommand::RequestAuditSnapshot);
                                } else if next_tab == MonitorTab::Mitm {
                                    this.store.bridge.send(
                                        GuiCommand::MitmStatusOrGenerateCa { regenerate: false },
                                    );
                                }
                                cx.notify();
                            }
                        }))
                        .child(Tab::new().label(format!(
                            "{} ({})",
                            tr(lang, "活跃连接", "Active"),
                            store.connections.len()
                        )))
                        .child(Tab::new().label(format!(
                            "{} ({})",
                            tr(lang, "历史请求与 DNS", "History & DNS"),
                            store.audit_snapshot.history.len()
                        )))
                        .child(Tab::new().label(format!(
                            "{} ({})",
                            tr(lang, "运行日志", "Logs"),
                            store.logs.len()
                        )))
                        .child(Tab::new().label(format!(
                            "{} ({})",
                            tr(lang, "HTTPS 抓包与证书", "HTTPS & CA"),
                            captured_len
                        ))),
                )
                .when(store.monitor_tab == MonitorTab::Logs, |el| {
                    el.child(
                        TabBar::new("monitor-log-level-tabs")
                            .pill()
                            .xsmall()
                            .selected_index(selected_lvl_idx)
                            .on_click(cx.listener(move |this, idx: &usize, _, cx| {
                                if let Some((lvl, _)) = log_levels.get(*idx) {
                                    this.store.log_level_filter = *lvl;
                                    cx.notify();
                                }
                            }))
                            .children(
                                log_levels
                                    .into_iter()
                                    .map(|(_, label)| Tab::new().label(label)),
                            ),
                    )
                }),
        )
        .child(
            div()
                .w(px(240.))
                .child(Input::new(&app.monitor_filter_input)),
        );

    let mut panel = list_container(cx).child(toolbar);
    let mut extra_below: Option<AnyElement> = None;

    match store.monitor_tab {
        MonitorTab::Connections => {
            let filtered_conns: Vec<_> = store
                .connections
                .iter()
                .filter(|c| {
                    filter_q.is_empty()
                        || c.app_name.to_ascii_lowercase().contains(&filter_q)
                        || c.target_host.to_ascii_lowercase().contains(&filter_q)
                        || c.outbound_label.to_ascii_lowercase().contains(&filter_q)
                })
                .take(80)
                .collect();

            if store.connections.is_empty() {
                panel = panel.child(empty_state_row(
                    tr(
                        lang,
                        "暂无活跃连接，启动代理后将自动刷新",
                        "No active connections. Start the proxy to inspect live sockets.",
                    ),
                    cx,
                ));
            } else if filtered_conns.is_empty() {
                panel = panel.child(empty_state_row("没有匹配当前过滤关键字的活跃连接", cx));
            } else {
                panel = panel.children(filtered_conns.into_iter().enumerate().map(
                    |(idx, conn)| {
                        let cid = conn.id.clone();
                        list_row(idx, cx)
                            .py_2p5()
                            .child(
                                h_flex()
                                    .min_w(px(220.))
                                    .flex_1()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_2p5()
                                    .child(mono_tag(conn.network.to_uppercase(), cx))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .text_color(theme.foreground)
                                            .child(conn.app_name.clone()),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(format!(
                                                "{}:{}",
                                                display_host(&conn.target_host),
                                                conn.target_port
                                            )),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_2p5()
                                    .child(mono_tag(conn.outbound_label.clone(), cx))
                                    .child(
                                        div()
                                            .w(px(120.))
                                            .text_right()
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(format!(
                                                "↓{} ↑{}",
                                                format_bytes(conn.down_bytes),
                                                format_bytes(conn.up_bytes)
                                            )),
                                    )
                                    .child(
                                        Button::new(SharedString::from(format!(
                                            "conn-kill-{cid}"
                                        )))
                                        .xsmall()
                                        .ghost()
                                        .child(btn_icon_muted(
                                            SharedString::from(format!("ico-conn-kill-{cid}")),
                                            KubaiIconName::CircleX,
                                            cx,
                                        ))
                                        .child(tr(lang, "断开", "Close"))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.store
                                                .bridge
                                                .send(GuiCommand::CloseConnection(cid.clone()));
                                            cx.notify();
                                        }))
                                        .with_kubai_hover(),
                                    ),
                            )
                    },
                ));
            }
        }

        MonitorTab::HistoryDns => {
            let filtered_hist: Vec<_> = store
                .audit_snapshot
                .history
                .iter()
                .filter(|r| {
                    filter_q.is_empty()
                        || r.app_name.to_ascii_lowercase().contains(&filter_q)
                        || r.target_host.to_ascii_lowercase().contains(&filter_q)
                        || r.matched_rule.to_ascii_lowercase().contains(&filter_q)
                        || r.outbound_label.to_ascii_lowercase().contains(&filter_q)
                        || r.status.to_ascii_lowercase().contains(&filter_q)
                })
                .take(80)
                .collect();

            if let Some(sel_id) = &store.selected_audit_req_id
                && let Some(sel) = store
                    .audit_snapshot
                    .history
                    .iter()
                    .find(|item| &item.id == sel_id)
                {
                    let started_str = sel
                        .started_at
                        .with_timezone(&Local)
                        .format("%H:%M:%S")
                        .to_string();
                    let ended_str = sel
                        .ended_at
                        .map(|t| t.with_timezone(&Local).format("%H:%M:%S").to_string())
                        .unwrap_or_else(|| "进行中".to_string());
                    let dur_str = sel
                        .duration_ms
                        .map(|d| format!("{d} ms"))
                        .unwrap_or_else(|| "—".to_string());

                    panel = panel.child(
                        v_flex()
                            .w_full()
                            .min_w_0()
                            .px_4()
                            .py_3()
                            .gap_1p5()
                            .bg(theme.secondary.opacity(0.38))
                            .border_b_1()
                            .border_color(theme.border.opacity(0.65))
                            .child(
                                h_flex()
                                    .w_full()
                                    .justify_between()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .font_semibold()
                                            .text_color(theme.foreground)
                                            .child(format!(
                                                "请求详情 · {}:{} ({})",
                                                display_host(&sel.target_host),
                                                sel.target_port,
                                                sel.network.to_uppercase()
                                            )),
                                    )
                                    .child(
                                        Button::new("audit-detail-close")
                                            .xsmall()
                                            .ghost()
                                            .child(btn_icon_muted(
                                                "ico-audit-close",
                                                KubaiIconName::CircleX,
                                                cx,
                                            ))
                                            .child("收起详情")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.store.selected_audit_req_id = None;
                                                cx.notify();
                                            }))
                                            .with_kubai_hover(),
                                    ),
                            )
                            .child(
                                div()
                                    .font_family(MONO_FONT)
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(format!(
                                        "ID: {}  |  进程: {}  |  命中规则: {}  |  出口: {}  |  状态: {}  |  耗时: {}  |  时间: {} → {}  |  流量: ↓{} ↑{}",
                                        sel.id,
                                        if sel.app_name.is_empty() { "unknown" } else { &sel.app_name },
                                        if sel.matched_rule.is_empty() { "FINAL" } else { &sel.matched_rule },
                                        sel.outbound_label,
                                        sel.status,
                                        dur_str,
                                        started_str,
                                        ended_str,
                                        format_bytes(sel.down_bytes),
                                        format_bytes(sel.up_bytes),
                                    )),
                            ),
                    );
                }

            if store.audit_snapshot.history.is_empty() {
                panel = panel.child(empty_state_row(
                    "暂无历史连接审计记录。启动代理产生流量后，此处将自动记录连接生命周期与命中规则（点击任意行可展开完整元数据）",
                    cx,
                ));
            } else if filtered_hist.is_empty() {
                panel = panel.child(empty_state_row("没有匹配当前过滤关键字的历史请求", cx));
            } else {
                panel = panel.children(filtered_hist.into_iter().enumerate().map(|(idx, req)| {
                    let req_id = req.id.clone();
                    let is_selected =
                        store.selected_audit_req_id.as_deref() == Some(req.id.as_str());
                    let st_lower = req.status.to_ascii_lowercase();
                    let (st_label, st_color) = if st_lower.contains("active") {
                        ("Active", theme.success)
                    } else if st_lower.contains("fail") || st_lower.contains("err") {
                        ("Failed", theme.danger)
                    } else {
                        ("Closed", theme.muted_foreground)
                    };
                    let dur_text = req
                        .duration_ms
                        .map(|ms| format!("{ms} ms"))
                        .unwrap_or_else(|| "—".to_string());
                    let rule_hit = if req.matched_rule.is_empty() {
                        "MATCH".to_string()
                    } else {
                        req.matched_rule.clone()
                    };

                    list_row(idx, cx)
                        .id(SharedString::from(format!("audit-hist-row-{idx}")))
                        .py_2p5()
                        .cursor_pointer()
                        .when(is_selected, |el| el.bg(theme.secondary.opacity(0.45)))
                        .hover(|s| s.bg(theme.secondary.opacity(0.35)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if this.store.selected_audit_req_id.as_deref() == Some(req_id.as_str())
                            {
                                this.store.selected_audit_req_id = None;
                            } else {
                                this.store.selected_audit_req_id = Some(req_id.clone());
                            }
                            cx.notify();
                        }))
                        .child(
                            h_flex()
                                .min_w(px(240.))
                                .flex_1()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .child(status_pill(st_label, st_color))
                                .child(mono_tag(req.network.to_uppercase(), cx))
                                .when(!req.app_name.is_empty(), |el| {
                                    el.child(
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .text_color(theme.foreground)
                                            .child(req.app_name.clone()),
                                    )
                                })
                                .child(
                                    div()
                                        .font_family(MONO_FONT)
                                        .text_xs()
                                        .text_color(theme.foreground)
                                        .child(format!(
                                            "{}:{}",
                                            display_host(&req.target_host),
                                            req.target_port
                                        )),
                                ),
                        )
                        .child(
                            h_flex()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .child(mono_tag(rule_hit, cx))
                                .child(mono_tag(req.outbound_label.clone(), cx))
                                .child(
                                    div()
                                        .w(px(68.))
                                        .text_right()
                                        .font_family(MONO_FONT)
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(dur_text),
                                )
                                .child(
                                    div()
                                        .w(px(116.))
                                        .text_right()
                                        .font_family(MONO_FONT)
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(format!(
                                            "↓{} ↑{}",
                                            format_bytes(req.down_bytes),
                                            format_bytes(req.up_bytes)
                                        )),
                                ),
                        )
                }));
            }

            // Lower DNS Query Audit List
            let filtered_dns: Vec<_> = store
                .audit_snapshot
                .dns_queries
                .iter()
                .filter(|d| {
                    filter_q.is_empty()
                        || d.domain.to_ascii_lowercase().contains(&filter_q)
                        || d.upstream.to_ascii_lowercase().contains(&filter_q)
                        || d.resolved_ips
                            .iter()
                            .any(|ip| ip.to_ascii_lowercase().contains(&filter_q))
                })
                .take(60)
                .collect();

            let mut dns_container = list_container(cx);
            if store.audit_snapshot.dns_queries.is_empty() {
                dns_container = dns_container.child(empty_state_row(
                    "暂无 DNS 解析审计记录。当代理内核输出 DNS 解析日志时将在此实时归档",
                    cx,
                ));
            } else if filtered_dns.is_empty() {
                dns_container =
                    dns_container.child(empty_state_row("没有匹配当前过滤关键字的 DNS 记录", cx));
            } else {
                dns_container =
                    dns_container.children(filtered_dns.into_iter().enumerate().map(|(idx, d)| {
                        let ips_str = if d.resolved_ips.is_empty() {
                            "—".to_string()
                        } else if privacy_mask {
                            d.resolved_ips
                                .iter()
                                .map(|ip| mask_host(ip))
                                .collect::<Vec<_>>()
                                .join(", ")
                        } else {
                            d.resolved_ips.join(", ")
                        };
                        let lat_str = d
                            .latency_ms
                            .map(|ms| format!("{ms} ms"))
                            .unwrap_or_else(|| "—".to_string());
                        let ts_str = d
                            .timestamp
                            .with_timezone(&Local)
                            .format("%H:%M:%S")
                            .to_string();

                        list_row(idx, cx)
                            .py_2()
                            .child(
                                h_flex()
                                    .min_w(px(220.))
                                    .flex_1()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(ts_str),
                                    )
                                    .child(mono_tag(
                                        if d.query_type.is_empty() {
                                            "A/AAAA".to_string()
                                        } else {
                                            d.query_type.clone()
                                        },
                                        cx,
                                    ))
                                    .child(
                                        div()
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .font_medium()
                                            .text_color(theme.foreground)
                                            .child(display_host(&d.domain)),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child("→"),
                                    )
                                    .child(
                                        div()
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(ips_str),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_2()
                                    .when_some(d.fake_ip.clone(), |el, fip| {
                                        el.child(mono_tag(format!("FakeIP {fip}"), cx))
                                    })
                                    .when(!d.upstream.is_empty(), |el| {
                                        el.child(mono_tag(d.upstream.clone(), cx))
                                    })
                                    .child(
                                        div()
                                            .w(px(64.))
                                            .text_right()
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(lat_str),
                                    ),
                            )
                    }));
            }

            extra_below = Some(
                v_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2p5()
                    .child(section_bar_with_icon(
                        "sec-ico-dns-log",
                        KubaiIconName::Globe,
                        tr(lang, "DNS 解析记录", "DNS Query Log"),
                        Some(SharedString::from(
                            store.audit_snapshot.dns_queries.len().to_string(),
                        )),
                        None,
                        cx,
                    ))
                    .child(dns_container)
                    .into_any_element(),
            );
        }

        MonitorTab::Logs => {
            let filtered: Vec<_> = store
                .logs
                .iter()
                .rev()
                .filter(|l| {
                    let lvl_ok = store.log_level_filter.map(|f| f == l.level).unwrap_or(true);
                    let kw_ok = filter_q.is_empty()
                        || l.message.to_ascii_lowercase().contains(&filter_q)
                        || l.source.to_ascii_lowercase().contains(&filter_q);
                    lvl_ok && kw_ok
                })
                .take(100)
                .collect();

            if filtered.is_empty() {
                panel = panel.child(empty_state_row("当前筛选条件下暂无日志记录", cx));
            } else {
                panel = panel.child(
                    v_flex()
                        .id("monitor-log-scroll")
                        .w_full()
                        .min_w_0()
                        .max_h(px(480.))
                        .overflow_y_scroll()
                        .overflow_x_hidden()
                        .px_4()
                        .py_3()
                        .gap_1p5()
                        .bg(theme.background.opacity(0.6))
                        .font_family(MONO_FONT)
                        .children(filtered.into_iter().map(|entry| {
                            let (lvl_text, lvl_color) = match entry.level {
                                LogLevel::Error => ("ERROR", theme.danger),
                                LogLevel::Warn => ("WARN ", theme.warning),
                                LogLevel::Info => ("INFO ", theme.muted_foreground),
                                LogLevel::Debug => ("DEBUG", theme.muted_foreground),
                            };
                            h_flex()
                                .w_full()
                                .min_w_0()
                                .items_start()
                                .gap_3()
                                .text_xs()
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .text_color(theme.muted_foreground)
                                        .child(
                                            entry
                                                .timestamp
                                                .with_timezone(&Local)
                                                .format("%H:%M:%S")
                                                .to_string(),
                                        ),
                                )
                                .child(
                                    div()
                                        .w(px(42.))
                                        .flex_shrink_0()
                                        .font_medium()
                                        .text_color(lvl_color)
                                        .child(lvl_text),
                                )
                                .child(
                                    div()
                                        .w(px(108.))
                                        .flex_shrink_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_color(theme.muted_foreground)
                                        .child(entry.source.clone()),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_color(theme.foreground)
                                        .child(entry.message.clone()),
                                )
                        })),
                );
            }
        }

        MonitorTab::Mitm => {
            let ca = store.mitm_ca.clone().unwrap_or_default();
            let has_ca = !ca.cert_pem_path.is_empty();
            let trust_cmd = ca.trust_command.clone();
            let cert_path_copy = ca.cert_pem_path.clone();

            panel = panel
                .child(
                    list_row(0, cx)
                        .child(
                            h_flex()
                                .min_w(px(240.))
                                .flex_1()
                                .items_center()
                                .gap_3()
                                .child(
                                    KubaiIcon::new("ico-mitm-ca", KubaiIconName::LockKeyhole)
                                        .size(px(16.))
                                        .color(if has_ca {
                                            theme.success
                                        } else {
                                            theme.warning
                                        })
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
                                                .child("本地 MITM 根证书 (CoreFlow Local Root CA)"),
                                        )
                                        .child(
                                            div()
                                                .font_family(MONO_FONT)
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(if has_ca {
                                                    format!(
                                                        "路径: {}  ·  SHA-256: {}",
                                                        ca.cert_pem_path, ca.cert_fingerprint
                                                    )
                                                } else {
                                                    "尚未初始化本地 CA 根证书，点击右侧「生成 / 刷新根证书」即可在本机签发".to_string()
                                                }),
                                        ),
                                ),
                        )
                        .child(
                            h_flex()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .when(has_ca, |el| {
                                    el.child(
                                        Button::new("mitm-copy-cert-path")
                                            .xsmall()
                                            .ghost()
                                            .child(btn_icon_muted(
                                                "ico-mitm-copy-path",
                                                KubaiIconName::Copy,
                                                cx,
                                            ))
                                            .child("复制路径")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    cert_path_copy.clone(),
                                                ));
                                                this.store.set_notice("已复制根证书路径", false);
                                                cx.notify();
                                            }))
                                            .with_kubai_hover(),
                                    )
                                    .child(
                                        Button::new("mitm-copy-trust-cmd")
                                            .xsmall()
                                            .outline()
                                            .child(btn_icon(
                                                "ico-mitm-copy-trust",
                                                KubaiIconName::Terminal,
                                                cx,
                                            ))
                                            .child("复制系统信任命令")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    trust_cmd.clone(),
                                                ));
                                                this.store.set_notice(
                                                    "已复制 macOS Keychain 系统信任命令",
                                                    false,
                                                );
                                                cx.notify();
                                            }))
                                            .with_kubai_hover(),
                                    )
                                })
                                .child(
                                    Button::new("mitm-regen-ca-btn")
                                        .xsmall()
                                        .primary()
                                        .child(btn_icon_primary(
                                            "ico-mitm-regen-ca",
                                            KubaiIconName::Key,
                                            cx,
                                        ))
                                        .child("生成/刷新根证书")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.store.bridge.send(
                                                GuiCommand::MitmStatusOrGenerateCa {
                                                    regenerate: true,
                                                },
                                            );
                                            cx.notify();
                                        }))
                                        .with_kubai_hover(),
                                ),
                        ),
                );

            let filtered_reqs: Vec<_> = ca
                .captured_requests
                .iter()
                .filter(|r| {
                    filter_q.is_empty()
                        || r.url.to_ascii_lowercase().contains(&filter_q)
                        || r.host.to_ascii_lowercase().contains(&filter_q)
                        || r.method.to_ascii_lowercase().contains(&filter_q)
                })
                .collect();

            let mut cap_container = list_container(cx);
            if let Some(sel_id) = &store.selected_mitm_req_id
                && let Some(sel) = ca.captured_requests.iter().find(|r| &r.id == sel_id) {
                    cap_container = cap_container.child(
                        v_flex()
                            .w_full()
                            .min_w_0()
                            .px_4()
                            .py_3()
                            .gap_1p5()
                            .bg(theme.secondary.opacity(0.38))
                            .border_b_1()
                            .border_color(theme.border.opacity(0.65))
                            .child(
                                h_flex()
                                    .w_full()
                                    .justify_between()
                                    .items_center()
                                    .child(
                                        div()
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .font_semibold()
                                            .text_color(theme.foreground)
                                            .child(format!(
                                                "{} {}",
                                                sel.method,
                                                display_host(&sel.url)
                                            )),
                                    )
                                    .child(
                                        Button::new("mitm-detail-close")
                                            .xsmall()
                                            .ghost()
                                            .child(btn_icon_muted(
                                                "ico-mitm-close",
                                                KubaiIconName::CircleX,
                                                cx,
                                            ))
                                            .child("收起报文")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.store.selected_mitm_req_id = None;
                                                cx.notify();
                                            }))
                                            .with_kubai_hover(),
                                    ),
                            )
                            .when(!sel.response_body_preview.is_empty(), |el| {
                                el.child(
                                    div()
                                        .font_family(MONO_FONT)
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(sel.response_body_preview.clone()),
                                )
                            }),
                    );
                }

            if ca.captured_requests.is_empty() {
                cap_container = cap_container.child(empty_state_row(
                    "暂无已捕获的 HTTP / HTTPS 调试报文（信任根证书并开启调试抓包后将在此实时显示）",
                    cx,
                ));
            } else if filtered_reqs.is_empty() {
                cap_container =
                    cap_container.child(empty_state_row("没有匹配过滤关键字的抓包记录", cx));
            } else {
                cap_container = cap_container.children(
                    filtered_reqs
                        .into_iter()
                        .enumerate()
                        .map(|(idx, item)| {
                            let item_id = item.id.clone();
                            let code_str = item
                                .status_code
                                .map(|c| c.to_string())
                                .unwrap_or_else(|| "—".to_string());
                            let code_col = match item.status_code {
                                Some(200..=299) => theme.success,
                                Some(300..=399) => theme.primary,
                                Some(400..=599) => theme.danger,
                                _ => theme.muted_foreground,
                            };
                            let dur_str = item
                                .duration_ms
                                .map(|d| format!("{d} ms"))
                                .unwrap_or_else(|| "—".to_string());

                            list_row(idx, cx)
                                .id(SharedString::from(format!("mitm-cap-row-{idx}")))
                                .py_2p5()
                                .cursor_pointer()
                                .hover(|s| s.bg(theme.secondary.opacity(0.35)))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if this.store.selected_mitm_req_id.as_deref()
                                        == Some(item_id.as_str())
                                    {
                                        this.store.selected_mitm_req_id = None;
                                    } else {
                                        this.store.selected_mitm_req_id = Some(item_id.clone());
                                    }
                                    cx.notify();
                                }))
                                .child(
                                    h_flex()
                                        .min_w(px(240.))
                                        .flex_1()
                                        .items_center()
                                        .gap_2()
                                        .child(mono_tag(item.method.clone(), cx))
                                        .child(status_pill(code_str, code_col))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .font_family(MONO_FONT)
                                                .text_xs()
                                                .text_color(theme.foreground)
                                                .child(display_host(&item.url)),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .items_center()
                                        .gap_2()
                                        .when_some(item.content_type.clone(), |el, ct| {
                                            el.child(mono_tag(ct, cx))
                                        })
                                        .child(
                                            div()
                                                .w(px(64.))
                                                .text_right()
                                                .font_family(MONO_FONT)
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(dur_str),
                                        ),
                                )
                        }),
                );
            }

            extra_below = Some(
                v_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2p5()
                    .child(section_bar_with_icon(
                        "sec-ico-mitm-reqs",
                        KubaiIconName::Radar,
                        tr(lang, "捕获的 HTTP / HTTPS 请求", "Captured HTTP Requests"),
                        Some(SharedString::from(ca.captured_requests.len().to_string())),
                        None,
                        cx,
                    ))
                    .child(cap_container)
                    .into_any_element(),
            );
        }
    }

    v_flex()
        .gap_6()
        .w_full()
        .min_w_0()
        .child(header)
        .child(panel)
        .when_some(extra_below, |el, block| el.child(block))
}
