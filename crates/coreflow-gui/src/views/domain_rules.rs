use std::ops::Range;
use std::rc::Rc;

use chrono::Local;
use coreflow_ir::{OnDemandAction, OutboundTarget, RoutingMode, TrafficRuleKind};
use gpui_kit::base::Scrollbar;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::CoreFlowApp;
use crate::bridge::GuiCommand;
use crate::i18n::{UiLang, proxy_group_kind_label, tr, traffic_rule_kind_label};
use crate::kubai::{KubaiHoverExt as _, KubaiIcon, KubaiIconName};
use crate::store::OnDemandNetDraft;
use crate::views::{
    MONO_FONT, btn_icon, btn_icon_muted, btn_icon_primary, contains_ascii_case_insensitive,
    empty_state_row, list_container, list_row, mono_tag,
};

const TRAFFIC_RULE_ROW_HEIGHT: f32 = 48.0;

/// Builds a compact outbound target dropdown whose menu items are populated lazily ONLY when
/// the user opens the popover, avoiding O(rules × nodes) allocations during list rendering.
pub fn build_target_dropdown_button<F>(
    btn_id: impl Into<SharedString>,
    label_text: String,
    cur_target: OutboundTarget,
    app_entity: Entity<CoreFlowApp>,
    on_pick: F,
) -> impl IntoElement
where
    F: Fn(&mut CoreFlowApp, OutboundTarget) + Clone + 'static,
{
    Button::new(btn_id.into())
        .xsmall()
        .outline()
        .label(format!("{label_text} ▾"))
        .dropdown_menu(move |mut menu, _, cx| {
            menu = menu.scrollable(true);
            let lang = app_entity.read(cx).store.ui_lang;
            for (tgt, label) in [
                (
                    OutboundTarget::DefaultOutbound,
                    tr(lang, "跟随全局默认出口", "Follow Default Outbound"),
                ),
                (
                    OutboundTarget::Direct,
                    tr(lang, "物理网卡直连 (DIRECT)", "Direct (DIRECT)"),
                ),
                (OutboundTarget::Block, tr(lang, "阻断联网 (Block)", "Block")),
            ] {
                let selected = cur_target == tgt;
                let ent = app_entity.clone();
                let cb = on_pick.clone();
                menu = menu.item(PopupMenuItem::new(label).checked(selected).on_click(
                    move |_, _, cx| {
                        let next = tgt.clone();
                        let cb2 = cb.clone();
                        ent.update(cx, move |this, cx| {
                            cb2(this, next);
                            cx.notify();
                        });
                    },
                ));
            }

            let (groups, nodes, chains) = {
                let store = &app_entity.read(cx).store;
                let dis_suffix = tr(lang, " [订阅已禁用]", " [Sub Disabled]");
                let groups: Vec<_> = store
                    .bundle
                    .proxy_groups
                    .iter()
                    .filter(|g| {
                        !store.is_group_in_disabled_sub(g.id)
                            || cur_target == OutboundTarget::Group(g.id)
                    })
                    .map(|g| {
                        let resolved_cnt = store.group_active_matching_nodes(g).len()
                            + g.sub_groups.len()
                            + g.chains.len();
                        let mut name = g.name.clone();
                        if store.is_group_in_disabled_sub(g.id) {
                            name.push_str(dis_suffix);
                        }
                        (
                            g.id,
                            name,
                            proxy_group_kind_label(lang, g.kind),
                            resolved_cnt,
                        )
                    })
                    .collect();
                let mut nodes: Vec<_> = store
                    .bundle
                    .nodes
                    .iter()
                    .filter(|n| !store.is_node_in_disabled_sub(n.id))
                    .take(200)
                    .map(|n| (n.id, n.name.clone(), n.protocol_kind().short_badge()))
                    .collect();
                if let OutboundTarget::Node(cur_nid) = cur_target
                    && !nodes.iter().any(|(id, _, _)| *id == cur_nid)
                    && let Some(n) = store.bundle.nodes.iter().find(|n| n.id == cur_nid)
                {
                    let mut name = n.name.clone();
                    if store.is_node_in_disabled_sub(n.id) {
                        name.push_str(dis_suffix);
                    }
                    nodes.push((n.id, name, n.protocol_kind().short_badge()));
                }
                let chains: Vec<_> = store
                    .bundle
                    .chains
                    .iter()
                    .filter(|c| {
                        !store.is_chain_disabled(c.id) || cur_target == OutboundTarget::Chain(c.id)
                    })
                    .map(|c| {
                        let mut name = c.name.clone();
                        if store.is_chain_disabled(c.id) {
                            name.push_str(dis_suffix);
                        }
                        (c.id, name, c.hop_len())
                    })
                    .collect();
                (groups, nodes, chains)
            };

            if !groups.is_empty() {
                menu = menu
                    .item(PopupMenuItem::separator())
                    .item(PopupMenuItem::label(tr(
                        lang,
                        "绑定策略组",
                        "Policy Groups",
                    )));
                for (gid, name, kind_label, count) in groups {
                    let selected = cur_target == OutboundTarget::Group(gid);
                    let ent = app_entity.clone();
                    let cb = on_pick.clone();
                    menu = menu.item(
                        PopupMenuItem::new(format!("{name}  [{kind_label} / {count}]"))
                            .checked(selected)
                            .on_click(move |_, _, cx| {
                                let cb2 = cb.clone();
                                ent.update(cx, move |this, cx| {
                                    cb2(this, OutboundTarget::Group(gid));
                                    cx.notify();
                                });
                            }),
                    );
                }
            }

            if !nodes.is_empty() {
                menu = menu
                    .item(PopupMenuItem::separator())
                    .item(PopupMenuItem::label(tr(lang, "绑定节点", "Nodes")));
                for (nid, name, badge) in nodes {
                    let selected = cur_target == OutboundTarget::Node(nid);
                    let ent = app_entity.clone();
                    let cb = on_pick.clone();
                    menu = menu.item(
                        PopupMenuItem::new(format!("{name}  [{badge}]"))
                            .checked(selected)
                            .on_click(move |_, _, cx| {
                                let cb2 = cb.clone();
                                ent.update(cx, move |this, cx| {
                                    cb2(this, OutboundTarget::Node(nid));
                                    cx.notify();
                                });
                            }),
                    );
                }
            }

            if !chains.is_empty() {
                menu = menu
                    .item(PopupMenuItem::separator())
                    .item(PopupMenuItem::label(tr(
                        lang,
                        "绑定链式代理",
                        "Multi-Hop Chains",
                    )));
                for (cid, name, hops) in chains {
                    let selected = cur_target == OutboundTarget::Chain(cid);
                    let ent = app_entity.clone();
                    let cb = on_pick.clone();
                    let hop_lbl = match lang {
                        UiLang::ZhCn => format!("{name}  [{hops} 跳]"),
                        UiLang::EnUs => format!("{name}  [{hops} hops]"),
                    };
                    menu = menu.item(PopupMenuItem::new(hop_lbl).checked(selected).on_click(
                        move |_, _, cx| {
                            let cb2 = cb.clone();
                            ent.update(cx, move |this, cx| {
                                cb2(this, OutboundTarget::Chain(cid));
                                cx.notify();
                            });
                        },
                    ));
                }
            }

            menu
        })
}

pub fn render_domain_geo_subview(
    app: &CoreFlowApp,
    cx: &mut Context<CoreFlowApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;
    let app_entity = cx.entity().clone();

    let draft_kind = store.draft_traffic_rule_kind;
    let draft_target = store.draft_traffic_rule_target.clone();
    let draft_target_label = store.describe_target(&draft_target);

    let ordered_kinds = TrafficRuleKind::all();
    let ent_kind = app_entity.clone();
    let kind_dropdown = Button::new("traffic-rule-kind-picker")
        .small()
        .outline()
        .label(format!("{} ▾", draft_kind.clash_type_name()))
        .dropdown_menu(move |mut menu, _, _| {
            menu = menu.scrollable(true);
            for k in ordered_kinds {
                let ent = ent_kind.clone();
                menu = menu.item(
                    PopupMenuItem::new(traffic_rule_kind_label(lang, k))
                        .checked(draft_kind == k)
                        .on_click(move |_, _, cx| {
                            ent.update(cx, |this, cx| {
                                this.store.draft_traffic_rule_kind = k;
                                cx.notify();
                            });
                        }),
                );
            }
            menu
        });

    let draft_target_dropdown = build_target_dropdown_button(
        "traffic-rule-draft-target",
        draft_target_label,
        draft_target,
        app_entity.clone(),
        |this, next| {
            this.store.draft_traffic_rule_target = next;
        },
    );

    let creator_bar = h_flex()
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
        .child(kind_dropdown)
        .child(
            div()
                .flex_1()
                .min_w(px(210.))
                .child(Input::new(&app.traffic_rule_payload_input)),
        )
        .child(draft_target_dropdown)
        .child(
            Button::new("traffic-rule-add-btn")
                .small()
                .primary()
                .child(btn_icon_primary(
                    "ico-tr-add",
                    KubaiIconName::CirclePlus,
                    cx,
                ))
                .child(tr(lang, "添加规则", "Add Rule"))
                .on_click(cx.listener(|this, _, window, cx| {
                    let payload = this.traffic_rule_payload_input.read(cx).value().to_string();
                    let kind = this.store.draft_traffic_rule_kind;
                    let target = this.store.draft_traffic_rule_target.clone();
                    if this.store.add_traffic_rule(kind, &payload, target) {
                        this.traffic_rule_payload_input
                            .update(cx, |s, cx| s.set_value("", window, cx));
                    }
                    cx.notify();
                }))
                .with_kubai_hover(),
        );

    let mut container = list_container(cx).child(creator_bar);

    let filter_q = app
        .traffic_rule_search_input
        .read(cx)
        .value()
        .trim()
        .to_string();

    if !store.bundle.traffic_rules.is_empty() {
        let total_rules = store.bundle.traffic_rules.len();
        let filtered_indices: Rc<Vec<usize>> = Rc::new(
            store
                .bundle
                .traffic_rules
                .iter()
                .enumerate()
                .filter(|(_, r)| {
                    filter_q.is_empty()
                        || contains_ascii_case_insensitive(&r.payload, &filter_q)
                        || contains_ascii_case_insensitive(r.kind.clash_type_name(), &filter_q)
                })
                .map(|(i, _)| i)
                .collect(),
        );
        let match_count = filtered_indices.len();

        let search_strip = h_flex()
            .w_full()
            .min_w_0()
            .justify_between()
            .items_center()
            .gap_3()
            .px_4()
            .py_2()
            .bg(theme.background.opacity(0.25))
            .border_b_1()
            .border_color(theme.border.opacity(0.55))
            .child(
                div()
                    .font_family(MONO_FONT)
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(if filter_q.is_empty() {
                        match lang {
                            UiLang::ZhCn => {
                                format!("共 {total_rules} 条规则（按顺序自上而下匹配）")
                            }
                            UiLang::EnUs => {
                                format!("{total_rules} rules (evaluated top-to-bottom)")
                            }
                        }
                    } else {
                        match lang {
                            UiLang::ZhCn => format!("匹配 {match_count} / {total_rules} 条规则"),
                            UiLang::EnUs => format!("Matched {match_count} / {total_rules} rules"),
                        }
                    }),
            )
            .child(
                div()
                    .w(px(260.))
                    .child(Input::new(&app.traffic_rule_search_input)),
            );
        container = container.child(search_strip);

        if match_count == 0 {
            container = container.child(empty_state_row(
                tr(
                    lang,
                    "没有匹配当前关键字的流量规则",
                    "No matching traffic rules",
                ),
                cx,
            ));
        } else {
            let list_h = px((TRAFFIC_RULE_ROW_HEIGHT * match_count as f32).min(528.0));
            let scroll_handle = app.traffic_rules_scroll_handle.clone();
            let indices_for_list = filtered_indices.clone();

            container = container.child(
                div()
                    .relative()
                    .w_full()
                    .h(list_h)
                    .child(
                        uniform_list(
                            "traffic-rules-virtual-list",
                            match_count,
                            cx.processor(move |this, range: Range<usize>, _, cx| {
                                let theme = cx.theme().clone();
                                let lang = this.store.ui_lang;
                                let app_ent = cx.entity().clone();
                                let total_len = this.store.bundle.traffic_rules.len();
                                let mut rows = Vec::with_capacity(range.end - range.start);

                                for row_ix in range {
                                    let Some(&rule_idx) = indices_for_list.get(row_ix) else {
                                        continue;
                                    };
                                    let Some(rule) = this.store.bundle.traffic_rules.get(rule_idx)
                                    else {
                                        continue;
                                    };
                                    let rid = rule.id;
                                    let enabled = rule.enabled;
                                    let kind_name = rule.kind.clash_type_name();
                                    let payload = rule.payload.clone();
                                    let no_resolve = rule.no_resolve;
                                    let cur_target = rule.target.clone();
                                    let target_label = this.store.describe_target(&cur_target);
                                    let can_up = rule_idx > 0;
                                    let can_down = rule_idx + 1 < total_len;

                                    let row_target_dropdown = build_target_dropdown_button(
                                        format!("traffic-rule-target-{rid}"),
                                        target_label,
                                        cur_target,
                                        app_ent.clone(),
                                        move |this, next| {
                                            this.store.set_traffic_rule_target(rid, next);
                                        },
                                    );

                                    rows.push(
                                        h_flex()
                                            .w_full()
                                            .h(px(TRAFFIC_RULE_ROW_HEIGHT))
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
                                                    .gap_3()
                                                    .overflow_hidden()
                                                    .child(
                                                        Switch::new(SharedString::from(format!(
                                                            "tr-en-{rid}"
                                                        )))
                                                        .checked(enabled)
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                this.store.toggle_traffic_rule(rid);
                                                                cx.notify();
                                                            },
                                                        )),
                                                    )
                                                    .child(mono_tag(kind_name, cx))
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .truncate()
                                                            .font_family(MONO_FONT)
                                                            .text_xs()
                                                            .text_color(if enabled {
                                                                theme.foreground
                                                            } else {
                                                                theme.muted_foreground
                                                            })
                                                            .child(payload),
                                                    )
                                                    .when(no_resolve, |el| {
                                                        el.child(mono_tag("no-resolve", cx))
                                                    }),
                                            )
                                            .child(
                                                h_flex()
                                                    .flex_shrink_0()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .when(can_up, |el| {
                                                        el.child(
                                                            Button::new(SharedString::from(
                                                                format!("tr-up-{rid}"),
                                                            ))
                                                            .xsmall()
                                                            .ghost()
                                                            .label("↑")
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    this.store.move_traffic_rule(
                                                                        rid, true,
                                                                    );
                                                                    cx.notify();
                                                                },
                                                            )),
                                                        )
                                                    })
                                                    .when(can_down, |el| {
                                                        el.child(
                                                            Button::new(SharedString::from(
                                                                format!("tr-down-{rid}"),
                                                            ))
                                                            .xsmall()
                                                            .ghost()
                                                            .label("↓")
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    this.store.move_traffic_rule(
                                                                        rid, false,
                                                                    );
                                                                    cx.notify();
                                                                },
                                                            )),
                                                        )
                                                    })
                                                    .child(row_target_dropdown)
                                                    .child(
                                                        Button::new(SharedString::from(format!(
                                                            "tr-del-{rid}"
                                                        )))
                                                        .xsmall()
                                                        .ghost()
                                                        .child(btn_icon_muted(
                                                            SharedString::from(format!(
                                                                "ico-tr-del-{rid}"
                                                            )),
                                                            KubaiIconName::Trash,
                                                            cx,
                                                        ))
                                                        .child(tr(lang, "删除", "Delete"))
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                this.store.delete_traffic_rule(rid);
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
                        .track_scroll(&scroll_handle),
                    )
                    .child(Scrollbar::vertical(&scroll_handle)),
            );
        }
    } else {
        container = container.child(empty_state_row(
            tr(
                lang,
                "尚未配置域名 / IP / Geo 流量规则。在上方选择匹配类型（如 DOMAIN-SUFFIX / DOMAIN-WILDCARD / IP-CIDR / PROCESS-NAME）并输入匹配负载后点击「添加规则」",
                "No domain/IP/Geo traffic rules yet. Choose a matcher above and enter a payload to add one.",
            ),
            cx,
        ));
    }

    container
}

pub fn render_rule_providers_subview(
    app: &CoreFlowApp,
    cx: &mut Context<CoreFlowApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;

    let presets: [(&'static str, &'static str); 4] = [
        ("apple", tr(lang, "+ Apple 直连", "+ Apple Direct")),
        (
            "geosite-cn",
            tr(lang, "+ 国内域名 geosite-cn", "+ CN Domains geosite-cn"),
        ),
        (
            "geoip-cn",
            tr(lang, "+ 国内 IP geoip-cn", "+ CN IP geoip-cn"),
        ),
        (
            "ads",
            tr(
                lang,
                "+ 广告拦截 category-ads-all",
                "+ AdBlock category-ads-all",
            ),
        ),
    ];

    let preset_bar = h_flex()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .justify_between()
        .items_center()
        .gap_2()
        .px_4()
        .py_2p5()
        .bg(theme.background.opacity(0.45))
        .border_b_1()
        .border_color(theme.border.opacity(0.65))
        .child(
            h_flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .children(presets.into_iter().map(|(key, label)| {
                    Button::new(SharedString::from(format!("preset-rs-{key}")))
                        .xsmall()
                        .outline()
                        .label(label)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.store.add_preset_rule_provider(key);
                            cx.notify();
                        }))
                })),
        )
        .child(
            Button::new("rs-refresh-all-btn")
                .xsmall()
                .outline()
                .child(btn_icon("ico-rs-sync-all", KubaiIconName::Sync, cx))
                .child(tr(lang, "同步更新全部", "Sync All"))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.store.refresh_all_rule_providers();
                    cx.notify();
                }))
                .with_kubai_hover(),
        );

    let custom_bar = h_flex()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .gap_2()
        .items_center()
        .px_4()
        .py_3()
        .bg(theme.background.opacity(0.25))
        .border_b_1()
        .border_color(theme.border.opacity(0.55))
        .child(
            div()
                .w(px(180.))
                .child(Input::new(&app.provider_name_input)),
        )
        .child(
            div()
                .flex_1()
                .min_w(px(240.))
                .child(Input::new(&app.provider_url_input)),
        )
        .child(
            Button::new("rs-add-custom-btn")
                .small()
                .primary()
                .child(btn_icon_primary(
                    "ico-rs-add-custom",
                    KubaiIconName::CirclePlus,
                    cx,
                ))
                .child(tr(lang, "添加规则集", "Add Rule-Set"))
                .on_click(cx.listener(|this, _, window, cx| {
                    let name = this.provider_name_input.read(cx).value().to_string();
                    let url = this.provider_url_input.read(cx).value().to_string();
                    if this.store.add_custom_rule_provider(&name, &url) {
                        this.provider_name_input
                            .update(cx, |s, cx| s.set_value("", window, cx));
                        this.provider_url_input
                            .update(cx, |s, cx| s.set_value("", window, cx));
                    }
                    cx.notify();
                }))
                .with_kubai_hover(),
        );

    let mut container = list_container(cx).child(preset_bar).child(custom_bar);

    if store.bundle.rule_providers.is_empty() {
        container = container.child(empty_state_row(
            tr(
                lang,
                "暂无远程规则集。可点击上方预设按钮一键启用 Apple 直连、国内分流或广告拦截（兼容 sing-box 1.14 .srs 与 Mihomo rule-providers）",
                "No rule-set providers configured yet. Click any preset above or add a custom .srs / .yaml URL.",
            ),
            cx,
        ));
    } else {
        container = container.children(store.bundle.rule_providers.iter().enumerate().map(
            |(idx, provider)| {
                let p_name = provider.name.clone();
                let p_name_del = provider.name.clone();
                let updated_str = provider
                    .updated_at
                    .map(|dt| match lang {
                        UiLang::ZhCn => {
                            format!("同步于 {}", dt.with_timezone(&Local).format("%m-%d %H:%M"))
                        }
                        UiLang::EnUs => {
                            format!("Synced {}", dt.with_timezone(&Local).format("%m-%d %H:%M"))
                        }
                    })
                    .unwrap_or_else(|| tr(lang, "按需在线拉取", "On-Demand Fetch").to_string());

                list_row(idx, cx)
                    .child(
                        h_flex()
                            .min_w(px(240.))
                            .flex_1()
                            .items_center()
                            .gap_3()
                            .child(
                                Switch::new(SharedString::from(format!("rp-en-{idx}")))
                                    .checked(provider.enabled)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.toggle_rule_provider(&p_name);
                                        cx.notify();
                                    })),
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
                                                    .text_color(if provider.enabled {
                                                        theme.foreground
                                                    } else {
                                                        theme.muted_foreground
                                                    })
                                                    .child(provider.name.clone()),
                                            )
                                            .child(mono_tag(provider.format.to_uppercase(), cx))
                                            .child(mono_tag(provider.behavior.clone(), cx))
                                            .child(
                                                div()
                                                    .font_family(MONO_FONT)
                                                    .text_xs()
                                                    .text_color(theme.muted_foreground)
                                                    .child(updated_str),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .font_family(MONO_FONT)
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(provider.url.clone()),
                                    ),
                            ),
                    )
                    .child(
                        Button::new(SharedString::from(format!("rp-del-{idx}")))
                            .xsmall()
                            .ghost()
                            .child(btn_icon_muted(
                                SharedString::from(format!("ico-rp-del-{idx}")),
                                KubaiIconName::Trash,
                                cx,
                            ))
                            .child(tr(lang, "删除", "Delete"))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.store.delete_rule_provider(&p_name_del);
                                cx.notify();
                            }))
                            .with_kubai_hover(),
                    )
            },
        ));
    }

    container
}

fn on_demand_action_label(lang: UiLang, act: &OnDemandAction) -> String {
    match act {
        OnDemandAction::Connect => tr(lang, "自动启动代理", "Auto-Start Proxy").to_string(),
        OnDemandAction::Disconnect => tr(lang, "自动停止代理", "Auto-Stop Proxy").to_string(),
        OnDemandAction::SwitchMode(RoutingMode::Direct) => {
            tr(lang, "切换直连模式", "Switch to Direct Mode").to_string()
        }
        OnDemandAction::SwitchMode(RoutingMode::Rule) => {
            tr(lang, "切换规则模式", "Switch to Rule Mode").to_string()
        }
        OnDemandAction::SwitchMode(RoutingMode::Global) => {
            tr(lang, "切换全局模式", "Switch to Global Mode").to_string()
        }
    }
}

pub fn render_on_demand_subview(
    app: &CoreFlowApp,
    cx: &mut Context<CoreFlowApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;
    let app_entity = cx.entity().clone();

    let cur_ssid = store.audit_snapshot.current_ssid.clone();
    let ssid_display = cur_ssid
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!("Wi-Fi SSID: {s}"))
        .unwrap_or_else(|| {
            if store.audit_snapshot.is_wifi {
                tr(
                    lang,
                    "已连接 Wi-Fi（SSID 需系统定位权限或已隐藏）",
                    "Wi-Fi Connected (SSID hidden or requires OS Location permission)",
                )
                .to_string()
            } else if store.audit_snapshot.is_ethernet {
                tr(lang, "有线以太网连接", "Wired Ethernet").to_string()
            } else {
                tr(
                    lang,
                    "未检测到 Wi-Fi（有线以太网或离线）",
                    "Wi-Fi Not Connected (Ethernet or Offline)",
                )
                .to_string()
            }
        });
    let lan_display = if store.audit_snapshot.intranet_ips.is_empty() {
        "LAN —".to_string()
    } else {
        store.audit_snapshot.intranet_ips.join(", ")
    };

    let env_strip = h_flex()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .justify_between()
        .items_center()
        .gap_2()
        .px_4()
        .py_2p5()
        .bg(theme.background.opacity(0.45))
        .border_b_1()
        .border_color(theme.border.opacity(0.65))
        .child(
            h_flex()
                .flex_wrap()
                .items_center()
                .gap_2p5()
                .child(
                    KubaiIcon::new("ico-ondemand-wifi", KubaiIconName::Wifi)
                        .size(px(15.))
                        .color(if cur_ssid.is_some() {
                            theme.success
                        } else {
                            theme.primary
                        })
                        .surface(theme.background),
                )
                .child(
                    div()
                        .font_family(MONO_FONT)
                        .text_xs()
                        .font_medium()
                        .text_color(theme.foreground)
                        .child(ssid_display),
                )
                .child(mono_tag(lan_display, cx))
                .with_kubai_hover(),
        )
        .child(
            h_flex()
                .items_center()
                .gap_1p5()
                .child(
                    Button::new("ondemand-fill-current-ssid")
                        .xsmall()
                        .ghost()
                        .child(btn_icon_muted(
                            "ico-ondemand-fill-ssid",
                            KubaiIconName::Wifi,
                            cx,
                        ))
                        .child(tr(lang, "填入当前 SSID", "Use Current SSID"))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.store.draft_ondemand_net = OnDemandNetDraft::WifiSsid;
                            if let Some(live_ssid) =
                                this.store.audit_snapshot.current_ssid.clone()
                                && !live_ssid.trim().is_empty()
                            {
                                this.on_demand_ssid_input.update(cx, |s, cx| {
                                    s.set_value(live_ssid, window, cx);
                                });
                            } else {
                                this.store.bridge.send(GuiCommand::RequestAuditSnapshot);
                                this.store.set_notice(
                                    tr(
                                        this.store.ui_lang,
                                        "正在读取当前 Wi-Fi SSID（macOS 14+ 若未返回需授予系统定位权限）",
                                        "Reading current Wi-Fi SSID (grant Location permission on macOS 14+ if hidden)",
                                    ),
                                    false,
                                );
                            }
                            cx.notify();
                        }))
                        .with_kubai_hover(),
                )
                .child(
                    Button::new("ondemand-refresh-env")
                        .xsmall()
                        .ghost()
                        .child(btn_icon_muted(
                            "ico-ondemand-refresh",
                            KubaiIconName::RotateCw,
                            cx,
                        ))
                        .child(tr(lang, "刷新网络环境", "Refresh Network"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.bridge.send(GuiCommand::RequestAuditSnapshot);
                            cx.notify();
                        }))
                        .with_kubai_hover(),
                ),
        );

    let draft_net = store.draft_ondemand_net;
    let draft_action = store.draft_ondemand_action.clone();

    let ent_net = app_entity.clone();
    let net_dropdown = Button::new("ondemand-net-kind-picker")
        .small()
        .outline()
        .label(format!("{} ▾", draft_net.label_i18n(lang)))
        .dropdown_menu(move |mut menu, _, _| {
            for item in [
                OnDemandNetDraft::WifiSsid,
                OnDemandNetDraft::AnyWifi,
                OnDemandNetDraft::Ethernet,
            ] {
                let ent = ent_net.clone();
                menu = menu.item(
                    PopupMenuItem::new(item.label_i18n(lang))
                        .checked(draft_net == item)
                        .on_click(move |_, _, cx| {
                            ent.update(cx, |this, cx| {
                                this.store.draft_ondemand_net = item;
                                cx.notify();
                            });
                        }),
                );
            }
            menu
        });

    let action_choices: [OnDemandAction; 5] = [
        OnDemandAction::Connect,
        OnDemandAction::Disconnect,
        OnDemandAction::SwitchMode(RoutingMode::Direct),
        OnDemandAction::SwitchMode(RoutingMode::Rule),
        OnDemandAction::SwitchMode(RoutingMode::Global),
    ];
    let ent_act = app_entity.clone();
    let cur_act_for_menu = draft_action.clone();
    let action_dropdown = Button::new("ondemand-action-picker")
        .small()
        .outline()
        .label(format!("{} ▾", on_demand_action_label(lang, &draft_action)))
        .dropdown_menu(move |mut menu, _, _| {
            for act in action_choices.clone() {
                let ent = ent_act.clone();
                let selected = cur_act_for_menu == act;
                let lbl = on_demand_action_label(lang, &act);
                menu = menu.item(PopupMenuItem::new(lbl).checked(selected).on_click(
                    move |_, _, cx| {
                        let next_act = act.clone();
                        ent.update(cx, |this, cx| {
                            this.store.draft_ondemand_action = next_act;
                            cx.notify();
                        });
                    },
                ));
            }
            menu
        });

    let creator_bar = h_flex()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .gap_2()
        .items_center()
        .px_4()
        .py_3()
        .bg(theme.background.opacity(0.25))
        .border_b_1()
        .border_color(theme.border.opacity(0.55))
        .child(net_dropdown)
        .when(draft_net == OnDemandNetDraft::WifiSsid, |el| {
            el.child(
                div()
                    .flex_1()
                    .min_w(px(190.))
                    .child(Input::new(&app.on_demand_ssid_input)),
            )
        })
        .when(draft_net != OnDemandNetDraft::WifiSsid, |el| {
            el.child(
                div()
                    .flex_1()
                    .min_w(px(120.))
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(tr(
                        lang,
                        "当本机网络切换至该接口类型时自动触发右侧动作",
                        "Automatically triggers the selected action when network switches to this interface",
                    )),
            )
        })
        .child(action_dropdown)
        .child(
            Button::new("ondemand-add-rule-btn")
                .small()
                .primary()
                .child(btn_icon_primary(
                    "ico-ondemand-add",
                    KubaiIconName::CirclePlus,
                    cx,
                ))
                .child(tr(lang, "添加策略", "Add Trigger"))
                .on_click(cx.listener(|this, _, window, cx| {
                    let ssid_val = this.on_demand_ssid_input.read(cx).value().to_string();
                    if this.store.add_on_demand_rule(&ssid_val) {
                        this.on_demand_ssid_input
                            .update(cx, |s, cx| s.set_value("", window, cx));
                    }
                    cx.notify();
                }))
                .with_kubai_hover(),
        );

    let mut container = list_container(cx).child(env_strip).child(creator_bar);

    if store.bundle.on_demand_rules.is_empty() {
        container = container.child(empty_state_row(
            tr(
                lang,
                "暂无按需连接策略。可设置如「连接公司/家庭 Wi-Fi 自动切换直连或停用代理，连接公共 Wi-Fi 自动开启代理」",
                "No On-Demand automation rules yet.",
            ),
            cx,
        ));
    } else {
        container = container.children(store.bundle.on_demand_rules.iter().enumerate().map(
            |(idx, rule)| {
                let rid = rule.id;
                list_row(idx, cx)
                    .child(
                        h_flex()
                            .min_w(px(220.))
                            .flex_1()
                            .items_center()
                            .gap_3()
                            .child(
                                Switch::new(SharedString::from(format!("od-en-{rid}")))
                                    .checked(rule.enabled)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.toggle_on_demand_rule(rid);
                                        cx.notify();
                                    })),
                            )
                            .child(mono_tag(rule.network_type.summary(), cx))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child("→"),
                            )
                            .child(
                                div()
                                    .text_sm()
                                    .font_medium()
                                    .text_color(if rule.enabled {
                                        theme.foreground
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .child(on_demand_action_label(lang, &rule.action)),
                            ),
                    )
                    .child(
                        Button::new(SharedString::from(format!("od-del-{rid}")))
                            .xsmall()
                            .ghost()
                            .child(btn_icon_muted(
                                SharedString::from(format!("ico-od-del-{rid}")),
                                KubaiIconName::Trash,
                                cx,
                            ))
                            .child(tr(lang, "删除", "Delete"))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.store.delete_on_demand_rule(rid);
                                cx.notify();
                            }))
                            .with_kubai_hover(),
                    )
            },
        ));
    }

    container
}
