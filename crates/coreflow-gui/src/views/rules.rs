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
use crate::store::RulesTab;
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

    let tabs = [
        RulesTab::Apps,
        RulesTab::DomainGeo,
        RulesTab::RuleProviders,
        RulesTab::OnDemand,
    ];
    let selected_tab_idx = tabs
        .iter()
        .position(|t| *t == store.rules_tab)
        .unwrap_or(0);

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
                        .child(tr(lang, "刷新应用列表", "Rescan Apps"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.bridge.send(GuiCommand::ScanInstalledApps);
                            this.store
                                .set_notice("正在后台扫描本机已安装应用列表...", false);
                            cx.notify();
                        }))
                        .with_kubai_hover(),
                )
            }),
        cx,
    );

    let top_tabs = h_flex()
        .w_full()
        .min_w_0()
        .items_center()
        .child(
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
        .gap_2()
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
                        let matcher = if val.starts_with('/') {
                            AppMatcher::ExecutablePath(val.clone())
                        } else {
                            AppMatcher::ProcessName(val.clone())
                        };
                        if this.store.add_app_rule(
                            val,
                            matcher,
                            OutboundTarget::DefaultOutbound,
                        ) {
                            this.process_rule_input.update(cx, |s, cx| {
                                s.set_value("", window, cx);
                            });
                        }
                        cx.notify();
                    }
                }))
                .with_kubai_hover(),
        );

    let mut rules_container = list_container(cx).child(cli_bar);
    if store.bundle.app_rules.is_empty() {
        rules_container = rules_container.child(empty_state_row(
            tr(
                lang,
                "尚未配置应用分流规则。可从右侧本机应用列表点击「+ 添加」，或在上方输入进程名",
                "No app split-tunneling rules yet. Add an installed macOS app on the right or enter a CLI process name above.",
            ),
            cx,
        ));
    } else {
        rules_container = rules_container.children(store.bundle.app_rules.iter().enumerate().map(
            |(idx, rule)| {
                let rid = rule.id;
                let cur_target = rule.target.clone();
                let target_label = store.describe_target(&cur_target);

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
                            .child(target_dropdown)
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
                                        "DNS 劫持"
                                    } else {
                                        "DNS 默认"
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

    // 3. Right Column: Installed macOS Applications Picker (336px rail matching Dashboard)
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
        })
        .take(40)
        .collect();

    let app_picker = list_container(cx)
        .child(
            div()
                .w_full()
                .px_3()
                .py_2p5()
                .bg(theme.background.opacity(0.45))
                .border_b_1()
                .border_color(theme.border.opacity(0.65))
                .child(Input::new(&app.app_search_input)),
        )
        .child(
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
                })),
        );

    let right_col = v_flex()
        .w(px(336.))
        .flex_shrink_0()
        .gap_2p5()
        .child(section_bar_with_icon(
            "sec-ico-installed-apps",
            KubaiIconName::Dock,
            tr(lang, "本机应用", "Installed Apps"),
            Some(SharedString::from(store.installed_apps.len().to_string())),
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
                    "当前为「系统代理」模式，部分命令行程序可能忽略系统代理设置；如需接管全部进程流量可在总览切换至「utun 全局分流」",
                    theme.warning,
                    cx,
                ))
            },
        )
        .child(workspace);

    root
}
