use coreflow_ir::{AppMatcher, EngineMode, OutboundTarget};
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
use crate::kubai::{KubaiHoverExt as _, KubaiIconName};
use crate::store::{AppPickerTab, RulesTab};
use crate::views::domain_rules::{
    build_target_dropdown_button, render_domain_geo_subview, render_on_demand_subview,
    render_rule_providers_subview,
};
use crate::views::{
    MONO_FONT, alert_banner, btn_icon, btn_icon_muted, btn_icon_primary, empty_state_row,
    list_container, list_row, page_header_with_icon, section_bar_with_icon,
};

pub fn render_rules(app: &CoreFlowApp, cx: &mut Context<CoreFlowApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;
    let dict = strings(lang);
    let search_q = app
        .app_search_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();
    let app_entity = cx.entity().clone();
    let picker_tab = store.app_picker_tab;

    let tabs = [
        RulesTab::Apps,
        RulesTab::DomainGeo,
        RulesTab::RuleProviders,
        RulesTab::OnDemand,
    ];
    let selected_tab_idx = tabs.iter().position(|t| *t == store.rules_tab).unwrap_or(0);

    // 1. Standard Page Header
    let header = page_header_with_icon(
        "hdr-ico-rules",
        KubaiIconName::Sliders,
        dict.rules_title,
        dict.rules_subtitle,
        h_flex()
            .flex_wrap()
            .items_center()
            .gap_3()
            .when(store.rules_tab == RulesTab::Apps, |el| {
                el.child(
                    Switch::new("rules-whitelist-only")
                        .checked(store.bundle.runtime.app_whitelist_only)
                        .label(tr(lang, "仅规则内应用走代理", "App Whitelist Mode"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.toggle_whitelist_only();
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("rules-rescan-apps")
                        .small()
                        .outline()
                        .child(btn_icon("ico-rules-rescan", KubaiIconName::Search, cx))
                        .child(if picker_tab == AppPickerTab::RunningProcesses {
                            tr(lang, "刷新运行进程", "Refresh Processes")
                        } else {
                            tr(lang, "刷新应用列表", "Rescan Apps")
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            let lang = this.store.ui_lang;
                            if this.store.app_picker_tab == AppPickerTab::RunningProcesses {
                                this.store.bridge.send(GuiCommand::ScanRunningProcesses);
                                this.store.set_notice(
                                    tr(
                                        lang,
                                        "正在后台扫描本机运行中进程列表...",
                                        "Scanning running processes in background...",
                                    ),
                                    false,
                                );
                            } else {
                                this.store.bridge.send(GuiCommand::ScanInstalledApps);
                                this.store.set_notice(
                                    tr(
                                        lang,
                                        "正在后台扫描本机已安装应用列表...",
                                        "Scanning installed applications in background...",
                                    ),
                                    false,
                                );
                            }
                            cx.notify();
                        }))
                        .with_kubai_hover(),
                )
            }),
        cx,
    );

    let top_tabs = h_flex().w_full().min_w_0().items_center().child(
        TabBar::new("rules-top-subview-tabs")
            .segmented()
            .small()
            .selected_index(selected_tab_idx)
            .on_click(cx.listener(move |this, idx: &usize, _, cx| {
                if let Some(&tab) = tabs.get(*idx) {
                    this.store.rules_tab = tab;
                    cx.notify();
                }
            }))
            .child(Tab::new().label(format!(
                "{} ({})",
                tr(lang, "应用进程", "App & Process"),
                store.bundle.app_rules.len()
            )))
            .child(Tab::new().label(format!(
                "{} ({})",
                tr(lang, "域名 / IP / Geo", "Domain / IP / Geo"),
                store.bundle.traffic_rules.len()
            )))
            .child(Tab::new().label(format!(
                "{} ({})",
                tr(lang, "规则集", "Rule-Set"),
                store.bundle.rule_providers.len()
            )))
            .child(Tab::new().label(format!(
                "{} ({})",
                tr(lang, "按需连接", "On-Demand"),
                store.bundle.on_demand_rules.len()
            ))),
    );

    let mut root = v_flex()
        .gap_5()
        .w_full()
        .min_w_0()
        .child(header)
        .child(top_tabs);

    match store.rules_tab {
        RulesTab::DomainGeo => {
            return root.child(render_domain_geo_subview(app, cx));
        }
        RulesTab::RuleProviders => {
            return root.child(render_rule_providers_subview(app, cx));
        }
        RulesTab::OnDemand => {
            return root.child(render_on_demand_subview(app, cx));
        }
        RulesTab::Apps => {}
    }

    // 2. Left Column: Active App/CLI Rules + Inline CLI Process Rule Input
    let cli_bar = h_flex()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .gap_2p5()
        .items_center()
        .px_4()
        .py_3()
        .bg(theme.background.opacity(0.45))
        .border_b_1()
        .border_color(theme.border.opacity(0.65))
        .child(
            div()
                .flex_1()
                .min_w(px(180.))
                .child(Input::new(&app.process_rule_input)),
        )
        .child(
            Switch::new("rules-draft-include-children")
                .checked(store.draft_app_include_children)
                .label(tr(lang, "包含子进程", "Include Children"))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.store.draft_app_include_children = !this.store.draft_app_include_children;
                    cx.notify();
                })),
        )
        .child(
            Button::new("rules-add-cli")
                .small()
                .primary()
                .child(btn_icon_primary(
                    "ico-rules-add-cli",
                    KubaiIconName::CirclePlus,
                    cx,
                ))
                .child(tr(lang, "添加进程", "Add Process"))
                .on_click(cx.listener(|this, _, window, cx| {
                    let val = this.process_rule_input.read(cx).value().trim().to_string();
                    if !val.is_empty() {
                        let matcher = if val.starts_with('/') || val.contains('\\') {
                            AppMatcher::ExecutablePath(val.clone())
                        } else {
                            AppMatcher::ProcessName(val.clone())
                        };
                        if this
                            .store
                            .add_app_rule(val, matcher, OutboundTarget::DefaultOutbound)
                        {
                            this.process_rule_input.update(cx, |s, cx| {
                                s.set_value("", window, cx);
                            });
                        }
                        cx.notify();
                    }
                }))
                .with_kubai_hover(),
        );

    let total_app_rules = store.bundle.app_rules.len();
    let mut rules_container = list_container(cx).child(cli_bar);
    if total_app_rules == 0 {
        rules_container = rules_container.child(empty_state_row(
            tr(
                lang,
                "尚未配置应用分流规则。可从右侧「本机应用 / 运行中进程」列表点击「+ 添加」，或在上方输入进程名",
                "No app split-tunneling rules yet. Add an installed app or running process on the right, or enter a process name above.",
            ),
            cx,
        ));
    } else {
        rules_container = rules_container.children(store.bundle.app_rules.iter().enumerate().map(
            |(idx, rule)| {
                let rid = rule.id;
                let cur_target = rule.target.clone();
                let target_label = store.describe_target(&cur_target);
                let can_up = idx > 0;
                let can_down = idx + 1 < total_app_rules;

                let target_dropdown = build_target_dropdown_button(
                    format!("rule-target-menu-{rid}"),
                    target_label,
                    cur_target,
                    app_entity.clone(),
                    move |this, next| {
                        this.store.set_app_rule_target(rid, next);
                    },
                );

                list_row(idx, cx)
                    .child(
                        h_flex()
                            .min_w(px(190.))
                            .flex_1()
                            .items_center()
                            .gap_3()
                            .child(
                                Switch::new(SharedString::from(format!("rule-en-{rid}")))
                                    .checked(rule.enabled)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.toggle_app_rule_enabled(rid);
                                        cx.notify();
                                    })),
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
                                            .text_color(if rule.enabled {
                                                theme.foreground
                                            } else {
                                                theme.muted_foreground
                                            })
                                            .child(rule.display_name.clone()),
                                    )
                                    .child(
                                        div()
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(rule.matcher.summary()),
                                    ),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_wrap()
                            .items_center()
                            .gap_1p5()
                            .when(can_up, |el| {
                                el.child(
                                    Button::new(SharedString::from(format!("rule-up-{rid}")))
                                        .xsmall()
                                        .ghost()
                                        .label("↑")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.store.move_app_rule(rid, true);
                                            cx.notify();
                                        })),
                                )
                            })
                            .when(can_down, |el| {
                                el.child(
                                    Button::new(SharedString::from(format!("rule-down-{rid}")))
                                        .xsmall()
                                        .ghost()
                                        .label("↓")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.store.move_app_rule(rid, false);
                                            cx.notify();
                                        })),
                                )
                            })
                            .child(target_dropdown)
                            .child(
                                Button::new(SharedString::from(format!("rule-child-{rid}")))
                                    .xsmall()
                                    .outline()
                                    .label(if rule.include_child_processes {
                                        tr(lang, "含子进程", "Children ✓")
                                    } else {
                                        tr(lang, "单进程", "Self Only")
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.toggle_app_rule_children(rid);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new(SharedString::from(format!("rule-dns-{rid}")))
                                    .xsmall()
                                    .ghost()
                                    .child(btn_icon_muted(
                                        SharedString::from(format!("ico-rule-dns-{rid}")),
                                        KubaiIconName::Globe,
                                        cx,
                                    ))
                                    .child(if rule.force_dns_hijack {
                                        tr(lang, "DNS 劫持", "DNS Hijack")
                                    } else {
                                        tr(lang, "DNS 默认", "DNS Default")
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.toggle_app_rule_dns(rid);
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            )
                            .child(
                                Button::new(SharedString::from(format!("rule-del-{rid}")))
                                    .xsmall()
                                    .ghost()
                                    .child(btn_icon_muted(
                                        SharedString::from(format!("ico-rule-del-{rid}")),
                                        KubaiIconName::Trash,
                                        cx,
                                    ))
                                    .child(tr(lang, "移除", "Remove"))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.delete_app_rule(rid);
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            ),
                    )
            },
        ));
    }

    let left_col = v_flex()
        .flex_1()
        .min_w(px(360.))
        .gap_2p5()
        .child(section_bar_with_icon(
            "sec-ico-app-rules",
            KubaiIconName::Filter,
            dict.section_app_rules,
            Some(SharedString::from(store.bundle.app_rules.len().to_string())),
            None,
            cx,
        ))
        .child(rules_container);

    // 3. Right Column: Installed Apps + Live Running Processes Picker (336px rail)
    let picker_tab_idx = match picker_tab {
        AppPickerTab::InstalledApps => 0,
        AppPickerTab::RunningProcesses => 1,
    };

    let picker_body = match picker_tab {
        AppPickerTab::InstalledApps => {
            let filtered_apps: Vec<_> = store
                .installed_apps
                .iter()
                .filter(|a| {
                    search_q.is_empty()
                        || a.display_name.to_ascii_lowercase().contains(&search_q)
                        || a.bundle_id
                            .as_deref()
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains(&search_q)
                        || a.executable_path.to_ascii_lowercase().contains(&search_q)
                })
                .take(50)
                .collect();

            if filtered_apps.is_empty() {
                empty_state_row(
                    tr(
                        lang,
                        "未扫描到匹配应用（可切换至「运行中进程」标签直接选取活跃进程）",
                        "No matching apps found. Switch to 'Processes' to pick from live processes.",
                    ),
                    cx,
                )
                .into_any_element()
            } else {
                v_flex()
                    .id("installed-apps-scroll")
                    .w_full()
                    .min_w_0()
                    .max_h(px(440.))
                    .overflow_y_scroll()
                    .overflow_x_hidden()
                    .children(filtered_apps.into_iter().enumerate().map(|(idx, info)| {
                        let display = info.display_name.clone();
                        let bundle = info.bundle_id.clone();
                        let exe = info.executable_path.clone();
                        let sub = bundle.clone().unwrap_or_else(|| exe.clone());
                        let candidate_matcher = match &bundle {
                            Some(b) => AppMatcher::BundleId(b.clone()),
                            None => AppMatcher::ExecutablePath(exe.clone()),
                        };
                        let already_added = store
                            .bundle
                            .app_rules
                            .iter()
                            .any(|r| r.matcher == candidate_matcher);

                        h_flex()
                            .w_full()
                            .min_w_0()
                            .justify_between()
                            .items_center()
                            .gap_2()
                            .px_3p5()
                            .py_2p5()
                            .when(idx > 0, |el| {
                                el.border_t_1().border_color(theme.border.opacity(0.55))
                            })
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .gap(px(1.))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .whitespace_nowrap()
                                            .overflow_hidden()
                                            .text_color(theme.foreground)
                                            .child(display.clone()),
                                    )
                                    .child(
                                        div()
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .whitespace_nowrap()
                                            .overflow_hidden()
                                            .text_color(theme.muted_foreground)
                                            .child(sub),
                                    ),
                            )
                            .child(if already_added {
                                div()
                                    .px_2()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(tr(lang, "已添加", "Added"))
                                    .into_any_element()
                            } else {
                                Button::new(SharedString::from(format!("pick-app-{idx}")))
                                    .xsmall()
                                    .ghost()
                                    .label(tr(lang, "+ 添加", "+ Add"))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.add_app_rule(
                                            display.clone(),
                                            candidate_matcher.clone(),
                                            OutboundTarget::DefaultOutbound,
                                        );
                                        cx.notify();
                                    }))
                                    .into_any_element()
                            })
                    }))
                    .into_any_element()
            }
        }
        AppPickerTab::RunningProcesses => {
            let filtered_procs: Vec<_> = store
                .running_processes
                .iter()
                .filter(|p| {
                    search_q.is_empty()
                        || p.name.to_ascii_lowercase().contains(&search_q)
                        || p.executable_path.to_ascii_lowercase().contains(&search_q)
                        || p.pid.to_string().contains(&search_q)
                })
                .take(60)
                .collect();

            if filtered_procs.is_empty() {
                empty_state_row(
                    tr(
                        lang,
                        "暂无匹配进程。点击右上角「刷新运行进程」扫描当前活跃进程",
                        "No processes loaded yet. Click 'Refresh Processes' above to scan.",
                    ),
                    cx,
                )
                .into_any_element()
            } else {
                v_flex()
                    .id("running-procs-scroll")
                    .w_full()
                    .min_w_0()
                    .max_h(px(440.))
                    .overflow_y_scroll()
                    .overflow_x_hidden()
                    .children(
                        filtered_procs
                            .into_iter()
                            .enumerate()
                            .map(|(idx, proc_info)| {
                                let proc_name = proc_info.name.clone();
                                let exe = proc_info.executable_path.clone();
                                let pid = proc_info.pid;
                                let display = if proc_name.is_empty() {
                                    exe.clone()
                                } else {
                                    proc_name.clone()
                                };
                                let candidate_matcher = if !proc_name.is_empty() {
                                    AppMatcher::ProcessName(proc_name)
                                } else {
                                    AppMatcher::ExecutablePath(exe.clone())
                                };
                                let sub = if exe.is_empty() {
                                    format!("PID {pid}")
                                } else {
                                    format!("PID {pid} · {exe}")
                                };
                                let already_added = store
                                    .bundle
                                    .app_rules
                                    .iter()
                                    .any(|r| r.matcher == candidate_matcher);

                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .justify_between()
                                    .items_center()
                                    .gap_2()
                                    .px_3p5()
                                    .py_2p5()
                                    .when(idx > 0, |el| {
                                        el.border_t_1().border_color(theme.border.opacity(0.55))
                                    })
                                    .child(
                                        v_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .gap(px(1.))
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_medium()
                                                    .whitespace_nowrap()
                                                    .overflow_hidden()
                                                    .text_color(theme.foreground)
                                                    .child(display.clone()),
                                            )
                                            .child(
                                                div()
                                                    .font_family(MONO_FONT)
                                                    .text_xs()
                                                    .whitespace_nowrap()
                                                    .overflow_hidden()
                                                    .text_color(theme.muted_foreground)
                                                    .child(sub),
                                            ),
                                    )
                                    .child(if already_added {
                                        div()
                                            .px_2()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(tr(lang, "已添加", "Added"))
                                            .into_any_element()
                                    } else {
                                        Button::new(SharedString::from(format!(
                                            "pick-proc-{pid}-{idx}"
                                        )))
                                        .xsmall()
                                        .ghost()
                                        .label(tr(lang, "+ 添加", "+ Add"))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.store.add_app_rule(
                                                display.clone(),
                                                candidate_matcher.clone(),
                                                OutboundTarget::DefaultOutbound,
                                            );
                                            cx.notify();
                                        }))
                                        .into_any_element()
                                    })
                            }),
                    )
                    .into_any_element()
            }
        }
    };

    let app_picker = list_container(cx)
        .child(
            v_flex()
                .w_full()
                .gap_2()
                .px_3()
                .py_2p5()
                .bg(theme.background.opacity(0.45))
                .border_b_1()
                .border_color(theme.border.opacity(0.65))
                .child(
                    TabBar::new("app-picker-mode-tabs")
                        .segmented()
                        .xsmall()
                        .selected_index(picker_tab_idx)
                        .on_click(cx.listener(|this, idx: &usize, _, cx| {
                            if *idx == 1 {
                                this.store.app_picker_tab = AppPickerTab::RunningProcesses;
                                if this.store.running_processes.is_empty() {
                                    this.store.bridge.send(GuiCommand::ScanRunningProcesses);
                                }
                            } else {
                                this.store.app_picker_tab = AppPickerTab::InstalledApps;
                            }
                            cx.notify();
                        }))
                        .child(Tab::new().label(format!(
                            "{} ({})",
                            tr(lang, "已装应用", "Apps"),
                            store.installed_apps.len()
                        )))
                        .child(Tab::new().label(format!(
                            "{} ({})",
                            tr(lang, "活跃进程", "Processes"),
                            store.running_processes.len()
                        ))),
                )
                .child(Input::new(&app.app_search_input)),
        )
        .child(picker_body);

    let right_count = match picker_tab {
        AppPickerTab::InstalledApps => store.installed_apps.len(),
        AppPickerTab::RunningProcesses => store.running_processes.len(),
    };
    let right_col = v_flex()
        .w(px(336.))
        .flex_shrink_0()
        .gap_2p5()
        .child(section_bar_with_icon(
            "sec-ico-installed-apps",
            KubaiIconName::Dock,
            if picker_tab == AppPickerTab::RunningProcesses {
                tr(lang, "运行中进程", "Running Processes")
            } else {
                tr(lang, "本机应用", "Installed Apps")
            },
            Some(SharedString::from(right_count.to_string())),
            None,
            cx,
        ))
        .child(app_picker);

    let workspace = h_flex()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .items_start()
        .gap_5()
        .child(left_col)
        .child(right_col);

    root = root
        .when(
            store.bundle.runtime.engine_mode == EngineMode::SystemProxy,
            |el| {
                el.child(alert_banner(
                    tr(
                        lang,
                        "当前为「系统代理」模式，部分命令行程序可能忽略系统代理环境变量；如需透明接管全部进程流量可在总览切换至「TUN 虚拟网卡分流」",
                        "Currently running in System Proxy mode; CLI tools that ignore proxy env vars require TUN Split Tunnel mode for transparent per-process routing.",
                    ),
                    theme.warning,
                    cx,
                ))
            },
        )
        .child(workspace);

    root
}
