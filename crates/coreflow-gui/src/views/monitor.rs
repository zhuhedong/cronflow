use std::ops::Range;
use std::rc::Rc;

use chrono::Local;
use coreflow_ir::{LogLevel, mask_host};
use gpui_kit::base::Scrollbar;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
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
    MONO_FONT, btn_icon, btn_icon_muted, btn_icon_primary, contains_ascii_case_insensitive,
    empty_state_row, list_container, list_row, mono_tag, page_header_with_icon,
    section_bar_with_icon, status_pill,
};

const CONN_ROW_HEIGHT: f32 = 44.0;
const HIST_ROW_HEIGHT: f32 = 44.0;
const LOG_ROW_HEIGHT: f32 = 26.0;

fn os_trust_copied_notice(lang: crate::i18n::UiLang) -> &'static str {
    #[cfg(target_os = "macos")]
    {
        tr(
            lang,
            "已复制 macOS Keychain 系统信任命令",
            "Copied macOS Keychain trust command",
        )
    }
    #[cfg(target_os = "windows")]
    {
        tr(
            lang,
            "已复制 Windows 根证书存储信任命令（请以管理员终端执行）",
            "Copied Windows Root CA trust command (run in Administrator terminal)",
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        tr(
            lang,
            "已复制 Linux 系统根证书信任命令",
            "Copied Linux system CA trust command",
        )
    }
}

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
        .to_string();

    let capture_active = store
        .mitm_ca
        .as_ref()
        .map(|m| m.capture_enabled)
        .unwrap_or(false);

    // 1. Standard Page Header
    let header_actions = h_flex()
        .flex_wrap()
        .items_center()
        .gap_2p5()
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
                Switch::new("mon-mitm-capture-switch")
                    .checked(capture_active)
                    .label(tr(lang, "开启 HTTP/HTTPS 抓包", "Enable Capture"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.store.toggle_mitm_capture();
                        cx.notify();
                    })),
            )
            .child(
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
        (None, tr(lang, "全部", "ALL")),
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
            let filtered_indices: Rc<Vec<usize>> = Rc::new(
                store
                    .connections
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| {
                        filter_q.is_empty()
                            || contains_ascii_case_insensitive(&c.app_name, &filter_q)
                            || contains_ascii_case_insensitive(&c.target_host, &filter_q)
                            || contains_ascii_case_insensitive(&c.outbound_label, &filter_q)
                    })
                    .map(|(i, _)| i)
                    .collect(),
            );

            if store.connections.is_empty() {
                panel = panel.child(empty_state_row(
                    tr(
                        lang,
                        "暂无活跃连接，启动代理后将自动刷新",
                        "No active connections. Start the proxy to inspect live sockets.",
                    ),
                    cx,
                ));
            } else if filtered_indices.is_empty() {
                panel = panel.child(empty_state_row(
                    tr(
                        lang,
                        "没有匹配当前过滤关键字的活跃连接",
                        "No active connections match the current filter",
                    ),
                    cx,
                ));
            } else {
                let count = filtered_indices.len();
                let list_h = px((CONN_ROW_HEIGHT * count as f32).min(528.0));
                let conns_scroll = app.monitor_conns_scroll_handle.clone();
                let indices_for_list = filtered_indices.clone();

                panel = panel.child(
                    div()
                        .relative()
                        .w_full()
                        .h(list_h)
                        .child(
                            uniform_list(
                                "monitor-conns-virtual-list",
                                count,
                                cx.processor(move |this, range: Range<usize>, _, cx| {
                                    let theme = cx.theme().clone();
                                    let lang = this.store.ui_lang;
                                    let pmask = this.store.bundle.runtime.privacy_mask_hosts;
                                    let mut rows = Vec::with_capacity(range.end - range.start);

                                    for row_ix in range {
                                        let Some(&conn_idx) = indices_for_list.get(row_ix) else {
                                            continue;
                                        };
                                        let Some(conn) = this.store.connections.get(conn_idx)
                                        else {
                                            continue;
                                        };
                                        let cid = conn.id.clone();
                                        let host_str = if pmask {
                                            mask_host(&conn.target_host)
                                        } else {
                                            conn.target_host.clone()
                                        };
                                        let endpoint = format!("{host_str}:{}", conn.target_port);
                                        let net_tag = conn.network.to_uppercase();
                                        let app_name = conn.app_name.clone();
                                        let outbound_lbl = conn.outbound_label.clone();
                                        let traffic_str = format!(
                                            "↓{} ↑{}",
                                            format_bytes(conn.down_bytes),
                                            format_bytes(conn.up_bytes)
                                        );

                                        rows.push(
                                            h_flex()
                                                .w_full()
                                                .h(px(CONN_ROW_HEIGHT))
                                                .min_w_0()
                                                .justify_between()
                                                .items_center()
                                                .gap_3()
                                                .px_4()
                                                .when(row_ix > 0, |el| {
                                                    el.border_t_1()
                                                        .border_color(theme.border.opacity(0.65))
                                                })
                                                .child(
                                                    h_flex()
                                                        .min_w_0()
                                                        .flex_1()
                                                        .items_center()
                                                        .gap_2p5()
                                                        .overflow_hidden()
                                                        .child(mono_tag(net_tag, cx))
                                                        .when(!app_name.is_empty(), |el| {
                                                            el.child(
                                                                div()
                                                                    .max_w(px(150.))
                                                                    .truncate()
                                                                    .text_xs()
                                                                    .font_medium()
                                                                    .text_color(theme.foreground)
                                                                    .child(app_name),
                                                            )
                                                        })
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_w_0()
                                                                .truncate()
                                                                .font_family(MONO_FONT)
                                                                .text_xs()
                                                                .text_color(theme.muted_foreground)
                                                                .child(endpoint),
                                                        ),
                                                )
                                                .child(
                                                    h_flex()
                                                        .flex_shrink_0()
                                                        .items_center()
                                                        .gap_2p5()
                                                        .child(mono_tag(outbound_lbl, cx))
                                                        .child(
                                                            div()
                                                                .w(px(120.))
                                                                .text_right()
                                                                .font_family(MONO_FONT)
                                                                .text_xs()
                                                                .text_color(theme.muted_foreground)
                                                                .child(traffic_str),
                                                        )
                                                        .child(
                                                            Button::new(SharedString::from(
                                                                format!("conn-kill-{cid}"),
                                                            ))
                                                            .xsmall()
                                                            .ghost()
                                                            .child(btn_icon_muted(
                                                                SharedString::from(format!(
                                                                    "ico-conn-kill-{cid}"
                                                                )),
                                                                KubaiIconName::CircleX,
                                                                cx,
                                                            ))
                                                            .child(tr(lang, "断开", "Close"))
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    this.store.bridge.send(
                                                                        GuiCommand::CloseConnection(
                                                                            cid.clone(),
                                                                        ),
                                                                    );
                                                                    cx.notify();
                                                                },
                                                            ))
                                                            .with_kubai_hover(),
                                                        ),
                                                ),
                                        );
                                    }
                                    rows
                                }),
                            )
                            .size_full()
                            .track_scroll(&conns_scroll),
                        )
                        .child(Scrollbar::vertical(&conns_scroll)),
                );
            }
        }

        MonitorTab::HistoryDns => {
            let filtered_hist_indices: Rc<Vec<usize>> = Rc::new(
                store
                    .audit_snapshot
                    .history
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| {
                        filter_q.is_empty()
                            || contains_ascii_case_insensitive(&r.app_name, &filter_q)
                            || contains_ascii_case_insensitive(&r.target_host, &filter_q)
                            || contains_ascii_case_insensitive(&r.matched_rule, &filter_q)
                            || contains_ascii_case_insensitive(&r.outbound_label, &filter_q)
                            || contains_ascii_case_insensitive(&r.status, &filter_q)
                    })
                    .map(|(i, _)| i)
                    .collect(),
            );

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
                    .unwrap_or_else(|| tr(lang, "进行中", "Active").to_string());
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
                                            "{} · {}:{} ({})",
                                            tr(lang, "请求详情", "Request Detail"),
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
                                        .child(tr(lang, "收起详情", "Collapse"))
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
                                    "ID: {}  |  {}: {}  |  {}: {}  |  {}: {}  |  {}: {}  |  {}: {}  |  {} → {}  |  ↓{} ↑{}",
                                    sel.id,
                                    tr(lang, "进程", "Process"),
                                    if sel.app_name.is_empty() {
                                        "unknown"
                                    } else {
                                        &sel.app_name
                                    },
                                    tr(lang, "规则", "Rule"),
                                    if sel.matched_rule.is_empty() {
                                        "FINAL"
                                    } else {
                                        &sel.matched_rule
                                    },
                                    tr(lang, "出口", "Outbound"),
                                    sel.outbound_label,
                                    tr(lang, "状态", "Status"),
                                    sel.status,
                                    tr(lang, "耗时", "Duration"),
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
                    tr(
                        lang,
                        "暂无历史连接审计记录。启动代理产生流量后，此处将自动记录连接生命周期与命中规则（点击任意行可展开完整元数据）",
                        "No request audit history yet. Start the proxy to record connection lifecycles and matched rules.",
                    ),
                    cx,
                ));
            } else if filtered_hist_indices.is_empty() {
                panel = panel.child(empty_state_row(
                    tr(
                        lang,
                        "没有匹配当前过滤关键字的历史请求",
                        "No request history entries match the current filter",
                    ),
                    cx,
                ));
            } else {
                let hist_count = filtered_hist_indices.len();
                let list_h = px((HIST_ROW_HEIGHT * hist_count as f32).min(418.0));
                let hist_scroll = app.monitor_history_scroll_handle.clone();
                let indices_for_hist = filtered_hist_indices.clone();

                panel = panel.child(
                    div()
                        .relative()
                        .w_full()
                        .h(list_h)
                        .child(
                            uniform_list(
                                "monitor-history-virtual-list",
                                hist_count,
                                cx.processor(move |this, range: Range<usize>, _, cx| {
                                    let theme = cx.theme().clone();
                                    let pmask = this.store.bundle.runtime.privacy_mask_hosts;
                                    let cur_sel_id = this.store.selected_audit_req_id.clone();
                                    let mut rows = Vec::with_capacity(range.end - range.start);

                                    for row_ix in range {
                                        let Some(&hist_idx) = indices_for_hist.get(row_ix) else {
                                            continue;
                                        };
                                        let Some(req) =
                                            this.store.audit_snapshot.history.get(hist_idx)
                                        else {
                                            continue;
                                        };
                                        let req_id = req.id.clone();
                                        let is_selected =
                                            cur_sel_id.as_deref() == Some(req.id.as_str());
                                        let st_lower = req.status.to_ascii_lowercase();
                                        let (st_label, st_color) = if st_lower.contains("active") {
                                            ("Active", theme.success)
                                        } else if st_lower.contains("fail")
                                            || st_lower.contains("err")
                                        {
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
                                        let host_str = if pmask {
                                            mask_host(&req.target_host)
                                        } else {
                                            req.target_host.clone()
                                        };
                                        let endpoint = format!("{host_str}:{}", req.target_port);
                                        let net_tag = req.network.to_uppercase();
                                        let app_name = req.app_name.clone();
                                        let outbound_lbl = req.outbound_label.clone();
                                        let bytes_str = format!(
                                            "↓{} ↑{}",
                                            format_bytes(req.down_bytes),
                                            format_bytes(req.up_bytes)
                                        );

                                        rows.push(
                                            h_flex()
                                                .id(SharedString::from(format!(
                                                    "audit-hist-row-{row_ix}"
                                                )))
                                                .w_full()
                                                .h(px(HIST_ROW_HEIGHT))
                                                .min_w_0()
                                                .justify_between()
                                                .items_center()
                                                .gap_3()
                                                .px_4()
                                                .cursor_pointer()
                                                .when(row_ix > 0, |el| {
                                                    el.border_t_1()
                                                        .border_color(theme.border.opacity(0.65))
                                                })
                                                .when(is_selected, |el| {
                                                    el.bg(theme.secondary.opacity(0.45))
                                                })
                                                .hover(|s| s.bg(theme.secondary.opacity(0.35)))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if this.store.selected_audit_req_id.as_deref()
                                                        == Some(req_id.as_str())
                                                    {
                                                        this.store.selected_audit_req_id = None;
                                                    } else {
                                                        this.store.selected_audit_req_id =
                                                            Some(req_id.clone());
                                                    }
                                                    cx.notify();
                                                }))
                                                .child(
                                                    h_flex()
                                                        .min_w_0()
                                                        .flex_1()
                                                        .items_center()
                                                        .gap_2()
                                                        .overflow_hidden()
                                                        .child(status_pill(st_label, st_color))
                                                        .child(mono_tag(net_tag, cx))
                                                        .when(!app_name.is_empty(), |el| {
                                                            el.child(
                                                                div()
                                                                    .max_w(px(140.))
                                                                    .truncate()
                                                                    .text_xs()
                                                                    .font_medium()
                                                                    .text_color(theme.foreground)
                                                                    .child(app_name),
                                                            )
                                                        })
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_w_0()
                                                                .truncate()
                                                                .font_family(MONO_FONT)
                                                                .text_xs()
                                                                .text_color(theme.foreground)
                                                                .child(endpoint),
                                                        ),
                                                )
                                                .child(
                                                    h_flex()
                                                        .flex_shrink_0()
                                                        .items_center()
                                                        .gap_2()
                                                        .child(mono_tag(rule_hit, cx))
                                                        .child(mono_tag(outbound_lbl, cx))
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
                                                                .child(bytes_str),
                                                        ),
                                                ),
                                        );
                                    }
                                    rows
                                }),
                            )
                            .size_full()
                            .track_scroll(&hist_scroll),
                        )
                        .child(Scrollbar::vertical(&hist_scroll)),
                );
            }

            // Lower DNS Query Audit List
            let filtered_dns: Vec<_> = store
                .audit_snapshot
                .dns_queries
                .iter()
                .filter(|d| {
                    filter_q.is_empty()
                        || contains_ascii_case_insensitive(&d.domain, &filter_q)
                        || contains_ascii_case_insensitive(&d.upstream, &filter_q)
                        || d.resolved_ips
                            .iter()
                            .any(|ip| contains_ascii_case_insensitive(ip, &filter_q))
                })
                .take(60)
                .collect();

            let mut dns_container = list_container(cx);
            if store.audit_snapshot.dns_queries.is_empty() {
                dns_container = dns_container.child(empty_state_row(
                    tr(
                        lang,
                        "暂无 DNS 解析审计记录。当代理内核输出 DNS 解析日志时将在此实时归档",
                        "No DNS query records yet. Resolved DNS queries will appear here while the proxy runs.",
                    ),
                    cx,
                ));
            } else if filtered_dns.is_empty() {
                dns_container = dns_container.child(empty_state_row(
                    tr(
                        lang,
                        "没有匹配当前过滤关键字的 DNS 记录",
                        "No DNS query records match the current filter",
                    ),
                    cx,
                ));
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
            let filtered_log_indices: Rc<Vec<usize>> = Rc::new(
                store
                    .logs
                    .iter()
                    .enumerate()
                    .rev()
                    .filter(|(_, l)| {
                        let lvl_ok = store.log_level_filter.map(|f| f == l.level).unwrap_or(true);
                        let kw_ok = filter_q.is_empty()
                            || contains_ascii_case_insensitive(&l.message, &filter_q)
                            || contains_ascii_case_insensitive(&l.source, &filter_q);
                        lvl_ok && kw_ok
                    })
                    .map(|(i, _)| i)
                    .collect(),
            );

            if filtered_log_indices.is_empty() {
                panel = panel.child(empty_state_row(
                    tr(
                        lang,
                        "当前筛选条件下暂无日志记录",
                        "No log entries match the current filter",
                    ),
                    cx,
                ));
            } else {
                let log_count = filtered_log_indices.len();
                let list_h = px((LOG_ROW_HEIGHT * log_count as f32).min(468.0) + 16.0);
                let logs_scroll = app.monitor_logs_scroll_handle.clone();
                let indices_for_logs = filtered_log_indices.clone();

                panel = panel.child(
                    div()
                        .relative()
                        .w_full()
                        .h(list_h)
                        .bg(theme.background.opacity(0.6))
                        .font_family(MONO_FONT)
                        .child(
                            uniform_list(
                                "monitor-logs-virtual-list",
                                log_count,
                                cx.processor(move |this, range: Range<usize>, _, cx| {
                                    let theme = cx.theme().clone();
                                    let mut rows = Vec::with_capacity(range.end - range.start);

                                    for row_ix in range {
                                        let Some(&log_idx) = indices_for_logs.get(row_ix) else {
                                            continue;
                                        };
                                        let Some(entry) = this.store.logs.get(log_idx) else {
                                            continue;
                                        };
                                        let (lvl_text, lvl_color) = match entry.level {
                                            LogLevel::Error => ("ERROR", theme.danger),
                                            LogLevel::Warn => ("WARN ", theme.warning),
                                            LogLevel::Info => ("INFO ", theme.muted_foreground),
                                            LogLevel::Debug => ("DEBUG", theme.muted_foreground),
                                        };
                                        let ts_str = entry
                                            .timestamp
                                            .with_timezone(&Local)
                                            .format("%H:%M:%S")
                                            .to_string();
                                        let src_str = entry.source.clone();
                                        let msg_str = entry.message.clone();
                                        let copy_line =
                                            format!("[{ts_str}] [{lvl_text}] [{src_str}] {msg_str}");

                                        rows.push(
                                            h_flex()
                                                .id(SharedString::from(format!(
                                                    "mon-log-row-{row_ix}"
                                                )))
                                                .w_full()
                                                .h(px(LOG_ROW_HEIGHT))
                                                .min_w_0()
                                                .px_4()
                                                .items_center()
                                                .gap_3()
                                                .text_xs()
                                                .cursor_pointer()
                                                .hover(|s| s.bg(theme.secondary.opacity(0.32)))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    cx.write_to_clipboard(
                                                        ClipboardItem::new_string(copy_line.clone()),
                                                    );
                                                    this.store.set_notice(
                                                        tr(
                                                            this.store.ui_lang,
                                                            "已复制该条日志到剪贴板",
                                                            "Copied log entry to clipboard",
                                                        ),
                                                        false,
                                                    );
                                                    cx.notify();
                                                }))
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_color(theme.muted_foreground)
                                                        .child(ts_str),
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
                                                        .truncate()
                                                        .text_color(theme.muted_foreground)
                                                        .child(src_str),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .truncate()
                                                        .text_color(theme.foreground)
                                                        .child(msg_str),
                                                ),
                                        );
                                    }
                                    rows
                                }),
                            )
                            .size_full()
                            .py_2()
                            .track_scroll(&logs_scroll),
                        )
                        .child(Scrollbar::vertical(&logs_scroll)),
                );
            }
        }

        MonitorTab::Mitm => {
            let ca = store.mitm_ca.clone().unwrap_or_default();
            let has_ca = !ca.cert_pem_path.is_empty();
            let is_trusted = has_ca && ca.system_trusted;
            let trust_cmd = ca.trust_command.clone();
            let untrust_cmd = ca.untrust_command.clone();
            let cert_path_copy = ca.cert_pem_path.clone();

            let (trust_badge_lbl, trust_badge_col) = if is_trusted {
                (tr(lang, "系统已信任", "OS Trusted"), theme.success)
            } else if has_ca {
                (
                    tr(lang, "证书未受系统信任", "CA Not Trusted by OS"),
                    theme.warning,
                )
            } else {
                (
                    tr(lang, "未签发", "Not Initialized"),
                    theme.muted_foreground,
                )
            };

            panel = panel.child(
                list_row(0, cx)
                    .child(
                        h_flex()
                            .min_w(px(240.))
                            .flex_1()
                            .items_center()
                            .gap_3()
                            .child(
                                KubaiIcon::new(
                                    "ico-mitm-ca",
                                    if is_trusted {
                                        KubaiIconName::LockKeyhole
                                    } else {
                                        KubaiIconName::ShieldAlert
                                    },
                                )
                                .size(px(16.))
                                .color(if is_trusted {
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
                                        h_flex()
                                            .flex_wrap()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_medium()
                                                    .text_color(theme.foreground)
                                                    .child(tr(
                                                        lang,
                                                        "本地 MITM 根证书 (CoreFlow Local Root CA)",
                                                        "CoreFlow Local Root CA",
                                                    )),
                                            )
                                            .child(status_pill(trust_badge_lbl, trust_badge_col))
                                            .when(ca.capture_enabled, |el| {
                                                el.child(status_pill(
                                                    tr(lang, "抓包监听中", "Capturing"),
                                                    theme.primary,
                                                ))
                                            }),
                                    )
                                    .child(
                                        div()
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(if has_ca {
                                                format!(
                                                    "{}: {}  ·  SHA-256: {}",
                                                    tr(lang, "路径", "Path"),
                                                    ca.cert_pem_path,
                                                    ca.cert_fingerprint
                                                )
                                            } else {
                                                tr(
                                                    lang,
                                                    "尚未初始化本地 CA 根证书，点击右侧「生成/刷新根证书」即可在本机签发",
                                                    "Local Root CA not generated yet. Click 'Generate / Rotate CA' to issue one locally.",
                                                )
                                                .to_string()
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
                                        .child(tr(lang, "复制路径", "Copy Path"))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                cert_path_copy.clone(),
                                            ));
                                            this.store.set_notice(
                                                tr(
                                                    this.store.ui_lang,
                                                    "已复制根证书路径",
                                                    "Copied Root CA path",
                                                ),
                                                false,
                                            );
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
                                        .child(tr(lang, "复制安装信任命令", "Copy Trust Cmd"))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                trust_cmd.clone(),
                                            ));
                                            let msg = os_trust_copied_notice(this.store.ui_lang);
                                            this.store.set_notice(msg, false);
                                            cx.notify();
                                        }))
                                        .with_kubai_hover(),
                                )
                                .when(!untrust_cmd.is_empty(), |row| {
                                    row.child(
                                        Button::new("mitm-copy-untrust-cmd")
                                            .xsmall()
                                            .ghost()
                                            .child(btn_icon_muted(
                                                "ico-mitm-copy-untrust",
                                                KubaiIconName::Trash,
                                                cx,
                                            ))
                                            .child(tr(lang, "复制移除命令", "Copy Untrust Cmd"))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    untrust_cmd.clone(),
                                                ));
                                                this.store.set_notice(
                                                    tr(
                                                        this.store.ui_lang,
                                                        "已复制系统根证书移除命令",
                                                        "Copied Root CA removal command",
                                                    ),
                                                    false,
                                                );
                                                cx.notify();
                                            }))
                                            .with_kubai_hover(),
                                    )
                                })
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
                                    .child(tr(lang, "生成/刷新根证书", "Generate / Rotate CA"))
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
                        || contains_ascii_case_insensitive(&r.url, &filter_q)
                        || contains_ascii_case_insensitive(&r.host, &filter_q)
                        || contains_ascii_case_insensitive(&r.method, &filter_q)
                })
                .collect();

            let mut cap_container = list_container(cx);
            if let Some(sel_id) = &store.selected_mitm_req_id
                && let Some(sel) = ca.captured_requests.iter().find(|r| &r.id == sel_id)
            {
                let req_hdr_text = sel
                    .request_headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                let resp_hdr_text = sel
                    .response_headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                let ts_str = sel
                    .timestamp
                    .with_timezone(&Local)
                    .format("%H:%M:%S")
                    .to_string();
                let status_str = sel
                    .status_code
                    .map(|c| format!("HTTP {c}"))
                    .unwrap_or_else(|| "Pending".to_string());

                cap_container = cap_container.child(
                    v_flex()
                        .w_full()
                        .min_w_0()
                        .px_4()
                        .py_3()
                        .gap_2()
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
                                    h_flex()
                                        .min_w_0()
                                        .flex_1()
                                        .items_center()
                                        .gap_2()
                                        .child(mono_tag(sel.method.clone(), cx))
                                        .child(mono_tag(status_str, cx))
                                        .child(mono_tag(ts_str, cx))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .truncate()
                                                .font_family(MONO_FONT)
                                                .text_xs()
                                                .font_semibold()
                                                .text_color(theme.foreground)
                                                .child(display_host(&sel.url)),
                                        ),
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
                                        .child(tr(lang, "收起报文", "Collapse"))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.store.selected_mitm_req_id = None;
                                            cx.notify();
                                        }))
                                        .with_kubai_hover(),
                                ),
                        )
                        .when(!req_hdr_text.is_empty(), |el| {
                            el.child(
                                v_flex()
                                    .w_full()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .text_color(theme.foreground)
                                            .child(tr(lang, "请求头 (Request Headers)", "Request Headers")),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .p_2()
                                            .rounded(px(6.))
                                            .bg(theme.background.opacity(0.55))
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(req_hdr_text),
                                    ),
                            )
                        })
                        .when(!sel.request_body_preview.is_empty(), |el| {
                            el.child(
                                v_flex()
                                    .w_full()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .text_color(theme.foreground)
                                            .child(tr(lang, "请求体预览 (Request Body)", "Request Body")),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .p_2()
                                            .rounded(px(6.))
                                            .bg(theme.background.opacity(0.55))
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(sel.request_body_preview.clone()),
                                    ),
                            )
                        })
                        .when(!resp_hdr_text.is_empty(), |el| {
                            el.child(
                                v_flex()
                                    .w_full()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .text_color(theme.foreground)
                                            .child(tr(
                                                lang,
                                                "响应头 (Response Headers)",
                                                "Response Headers",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .p_2()
                                            .rounded(px(6.))
                                            .bg(theme.background.opacity(0.55))
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(resp_hdr_text),
                                    ),
                            )
                        })
                        .when(!sel.response_body_preview.is_empty(), |el| {
                            el.child(
                                v_flex()
                                    .w_full()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .text_color(theme.foreground)
                                            .child(tr(
                                                lang,
                                                "响应体预览 (Response Body)",
                                                "Response Body",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .p_2()
                                            .rounded(px(6.))
                                            .bg(theme.background.opacity(0.55))
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(sel.response_body_preview.clone()),
                                    ),
                            )
                        }),
                );
            }

            if ca.captured_requests.is_empty() {
                cap_container = cap_container.child(empty_state_row(
                    tr(
                        lang,
                        "暂无已捕获的 HTTP / HTTPS 调试报文（信任根证书并开启右上角「开启 HTTP/HTTPS 抓包」后将在此实时显示）",
                        "No captured HTTP/HTTPS requests yet. Trust the Root CA and enable 'Enable Capture' above to inspect traffic.",
                    ),
                    cx,
                ));
            } else if filtered_reqs.is_empty() {
                cap_container = cap_container.child(empty_state_row(
                    tr(
                        lang,
                        "没有匹配过滤关键字的抓包记录",
                        "No captured requests match the current filter",
                    ),
                    cx,
                ));
            } else {
                cap_container =
                    cap_container.children(filtered_reqs.into_iter().enumerate().map(
                        |(idx, item)| {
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
                                                .truncate()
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
                        },
                    ));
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
