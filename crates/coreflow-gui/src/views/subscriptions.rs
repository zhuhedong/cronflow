use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;

use chrono::{Local, TimeZone};
use coreflow_ir::{GroupId, NodeId, OutboundTarget, ProxyGroup, ProxyGroupKind};
use gpui_kit::base::Scrollbar;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::CoreFlowApp;
use crate::i18n::tr;
use crate::kubai::{KubaiHoverExt as _, KubaiIconName};
use crate::store::format_bytes;
use crate::views::{
    MONO_FONT, btn_icon_muted, btn_icon_primary, contains_ascii_case_insensitive, empty_state_row,
    list_container, list_row, live_dot, mono_tag, section_bar_with_icon, status_pill,
};

const GROUP_PICKER_COLS: usize = 3;
const GROUP_PICKER_ROW_HEIGHT: f32 = 34.0;
const SAVED_GROUP_ROW_HEIGHT: f32 = 60.0;

pub fn render_subscriptions_subview(
    app: &CoreFlowApp,
    cx: &mut Context<CoreFlowApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;
    let app_entity = cx.entity().clone();

    let create_bar = h_flex()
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
        .child(div().w(px(190.)).child(Input::new(&app.sub_name_input)))
        .child(
            div()
                .flex_1()
                .min_w(px(240.))
                .child(Input::new(&app.sub_url_input)),
        )
        .child(
            Button::new("subs-fetch-create-btn")
                .small()
                .primary()
                .child(btn_icon_primary(
                    "ico-subs-fetch",
                    KubaiIconName::CloudDownload,
                    cx,
                ))
                .child(tr(lang, "拉取订阅", "Fetch Profile"))
                .on_click(cx.listener(|this, _, window, cx| {
                    let name = this.sub_name_input.read(cx).value().to_string();
                    let url = this.sub_url_input.read(cx).value().to_string();
                    if this.store.create_and_fetch_subscription(&name, &url) {
                        this.sub_name_input
                            .update(cx, |s, cx| s.set_value("", window, cx));
                        this.sub_url_input
                            .update(cx, |s, cx| s.set_value("", window, cx));
                    }
                    cx.notify();
                }))
                .with_kubai_hover(),
        );

    let mut container = list_container(cx).child(create_bar);

    if store.bundle.subscriptions.is_empty() {
        container = container.child(empty_state_row(
            tr(
                lang,
                "暂无远程机场订阅。在上方填写订阅名称与 URL（支持 Clash YAML / sing-box JSON / Base64 / 分享链接集）后点击「拉取订阅」",
                "No remote profiles yet. Enter a subscription name and URL above to fetch nodes and quota metadata.",
            ),
            cx,
        ));
    } else {
        container = container.children(store.bundle.subscriptions.iter().enumerate().map(
            |(idx, sub)| {
                let sid = sub.id;
                let sub_url = sub.url.clone();
                let used = sub.upload_bytes.saturating_add(sub.download_bytes);
                let ratio = sub
                    .total_bytes
                    .filter(|&t| t > 0)
                    .map(|tot| (used as f64 / tot as f64).clamp(0.0, 1.0));

                let expire_str = match sub.expire_unix {
                    Some(ts) if ts > 0 => Local
                        .timestamp_opt(ts, 0)
                        .single()
                        .map(|dt| format!("到期 {}", dt.format("%Y-%m-%d")))
                        .unwrap_or_else(|| "不限时".to_string()),
                    _ => tr(lang, "不限时", "No Expiry").to_string(),
                };

                let quota_text = match sub.total_bytes.filter(|&t| t > 0) {
                    Some(tot) => format!(
                        "已用 {} / 总计 {} · {}",
                        format_bytes(used),
                        format_bytes(tot),
                        expire_str
                    ),
                    None => format!("已用 {} · {}", format_bytes(used), expire_str),
                };

                let updated_label = sub
                    .updated_at
                    .map(|dt| {
                        format!(
                            "更新于 {}",
                            dt.with_timezone(&Local).format("%m-%d %H:%M")
                        )
                    })
                    .unwrap_or_else(|| tr(lang, "等待拉取", "Pending").to_string());

                let bar_color = match ratio {
                    Some(r) if r > 0.9 => theme.danger,
                    Some(r) if r > 0.75 => theme.warning,
                    _ => theme.primary,
                };

                let ent_del = app_entity.clone();
                let delete_menu = Button::new(SharedString::from(format!("sub-del-menu-{sid}")))
                    .xsmall()
                    .ghost()
                    .child(btn_icon_muted(
                        SharedString::from(format!("ico-sub-del-{sid}")),
                        KubaiIconName::Trash,
                        cx,
                    ))
                    .child(tr(lang, "删除 ▾", "Delete ▾"))
                    .dropdown_menu(move |menu, _, _| {
                        let e1 = ent_del.clone();
                        let e2 = ent_del.clone();
                        menu.item(
                            PopupMenuItem::new("删除订阅并清理所属节点").on_click(
                                move |_, _, cx| {
                                    e1.update(cx, |this, cx| {
                                        this.store.delete_subscription(sid, true);
                                        cx.notify();
                                    });
                                },
                            ),
                        )
                        .item(
                            PopupMenuItem::new("仅删除订阅记录（保留节点）").on_click(
                                move |_, _, cx| {
                                    e2.update(cx, |this, cx| {
                                        this.store.delete_subscription(sid, false);
                                        cx.notify();
                                    });
                                },
                            ),
                        )
                    });

                list_row(idx, cx)
                    .child(
                        h_flex()
                            .min_w(px(240.))
                            .flex_1()
                            .items_center()
                            .gap_3()
                            .child(live_dot(if sub.enabled {
                                theme.success
                            } else {
                                theme.border
                            }))
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap_1()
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
                                                    .child(sub.name.clone()),
                                            )
                                            .child(mono_tag(
                                                format!("{} 节点", sub.node_ids.len()),
                                                cx,
                                            ))
                                            .when(!sub.group_ids.is_empty(), |el| {
                                                el.child(mono_tag(
                                                    format!("{} 策略组", sub.group_ids.len()),
                                                    cx,
                                                ))
                                            })
                                            .when(!sub.rule_ids.is_empty(), |el| {
                                                el.child(mono_tag(
                                                    format!("{} 规则", sub.rule_ids.len()),
                                                    cx,
                                                ))
                                            })
                                            .child(
                                                div()
                                                    .font_family(MONO_FONT)
                                                    .text_xs()
                                                    .text_color(theme.muted_foreground)
                                                    .child(updated_label),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .flex_wrap()
                                            .items_center()
                                            .gap_2p5()
                                            .when_some(ratio, |el, r| {
                                                let fill_px = (r * 96.0).round().max(3.0) as f32;
                                                el.child(
                                                    div()
                                                        .w(px(96.))
                                                        .h(px(5.))
                                                        .rounded_full()
                                                        .overflow_hidden()
                                                        .bg(theme.border.opacity(0.65))
                                                        .child(
                                                            div()
                                                                .w(px(fill_px))
                                                                .h_full()
                                                                .rounded_full()
                                                                .bg(bar_color),
                                                        ),
                                                )
                                            })
                                            .child(
                                                div()
                                                    .font_family(MONO_FONT)
                                                    .text_xs()
                                                    .text_color(theme.muted_foreground)
                                                    .child(quota_text),
                                            ),
                                    ),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_wrap()
                            .items_center()
                            .gap_1p5()
                            .child(
                                Button::new(SharedString::from(format!("sub-mode-{sid}")))
                                    .xsmall()
                                    .outline()
                                    .label(sub.import_mode.display_name())
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.toggle_subscription_import_mode(sid);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new(SharedString::from(format!("sub-refresh-{sid}")))
                                    .xsmall()
                                    .ghost()
                                    .child(btn_icon_muted(
                                        SharedString::from(format!("ico-sub-refresh-{sid}")),
                                        KubaiIconName::RotateCw,
                                        cx,
                                    ))
                                    .child(tr(lang, "更新", "Update"))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.refresh_subscription(sid);
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            )
                            .child(
                                Button::new(SharedString::from(format!("sub-copy-{sid}")))
                                    .xsmall()
                                    .ghost()
                                    .child(btn_icon_muted(
                                        SharedString::from(format!("ico-sub-copy-{sid}")),
                                        KubaiIconName::Copy,
                                        cx,
                                    ))
                                    .child(tr(lang, "复制链接", "Copy URL"))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            sub_url.clone(),
                                        ));
                                        this.store.set_notice("已复制订阅地址", false);
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            )
                            .child(delete_menu.with_kubai_hover()),
                    )
            },
        ));
    }

    let substore_panel = list_container(cx)
        .child(
            list_row(0, cx)
                .child(
                    v_flex()
                        .w(px(230.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child("正则节点筛选（保留 / 剔除）"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("自动过滤套餐到期提示、高倍率与冷门地区节点"),
                        ),
                )
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(260.))
                        .flex_wrap()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(180.))
                                .child(Input::new(&app.substore_include_input)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(180.))
                                .child(Input::new(&app.substore_exclude_input)),
                        ),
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
                                .child("正则批量重命名"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("清理机场广告前后缀，支持捕获组替换（如 $1）"),
                        ),
                )
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(260.))
                        .flex_wrap()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(180.))
                                .child(Input::new(&app.substore_rename_from_input)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(180.))
                                .child(Input::new(&app.substore_rename_to_input)),
                        ),
                ),
        )
        .child(
            list_row(2, cx)
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(240.))
                        .flex_wrap()
                        .items_center()
                        .gap_5()
                        .child(
                            Switch::new("substore-auto-flag")
                                .checked(store.substore_auto_flag)
                                .label("自动识别 26 国/地区并注入旗帜 Emoji")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.substore_auto_flag = !this.store.substore_auto_flag;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Switch::new("substore-dedup")
                                .checked(store.substore_dedup)
                                .label("按服务器地址与协议自动去重")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.substore_dedup = !this.store.substore_dedup;
                                    cx.notify();
                                })),
                        ),
                )
                .child(
                    Button::new("substore-apply-btn")
                        .small()
                        .primary()
                        .child(btn_icon_primary(
                            "ico-substore-apply",
                            KubaiIconName::Sparkles,
                            cx,
                        ))
                        .child(tr(lang, "应用并清洗节点池", "Apply Sub-Store"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            let inc = this.substore_include_input.read(cx).value().to_string();
                            let exc = this.substore_exclude_input.read(cx).value().to_string();
                            let rf = this.substore_rename_from_input.read(cx).value().to_string();
                            let rt = this.substore_rename_to_input.read(cx).value().to_string();
                            this.store.apply_substore_to_pool(&inc, &exc, &rf, &rt);
                            cx.notify();
                        }))
                        .with_kubai_hover(),
                ),
        );

    v_flex()
        .w_full()
        .min_w_0()
        .gap_5()
        .child(container)
        .child(
            v_flex()
                .w_full()
                .min_w_0()
                .gap_2p5()
                .child(section_bar_with_icon(
                    "sec-ico-substore",
                    KubaiIconName::Filter,
                    tr(
                        lang,
                        "Sub-Store 节点清洗与重命名流水线（订阅拉取时自动生效）",
                        "Sub-Store Node Transform Pipeline",
                    ),
                    None,
                    None,
                    cx,
                ))
                .child(substore_panel),
        )
}

pub fn render_groups_subview(
    app: &CoreFlowApp,
    cx: &mut Context<CoreFlowApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;

    let kind_choices: [(ProxyGroupKind, &'static str); 5] = [
        (ProxyGroupKind::UrlTest, "自动测速 URL-Test"),
        (ProxyGroupKind::Smart, "智能优选 Smart"),
        (ProxyGroupKind::Fallback, "故障转移 Fallback"),
        (ProxyGroupKind::LoadBalance, "负载均衡"),
        (ProxyGroupKind::Select, "手动选择"),
    ];
    let selected_kind_idx = kind_choices
        .iter()
        .position(|(k, _)| *k == store.selected_group_kind)
        .unwrap_or(0);

    let composer = list_container(cx)
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .flex_wrap()
                .justify_between()
                .items_center()
                .gap_3()
                .px_4()
                .py_3()
                .bg(theme.background.opacity(0.45))
                .border_b_1()
                .border_color(theme.border.opacity(0.65))
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2p5()
                        .child(div().w(px(190.)).child(Input::new(&app.group_name_input)))
                        .child(
                            TabBar::new("group-kind-tabs")
                                .segmented()
                                .xsmall()
                                .selected_index(selected_kind_idx)
                                .on_click(cx.listener(move |this, idx: &usize, _, cx| {
                                    if let Some((kind, _)) = kind_choices.get(*idx) {
                                        this.store.selected_group_kind = *kind;
                                        cx.notify();
                                    }
                                }))
                                .children(
                                    kind_choices
                                        .into_iter()
                                        .map(|(_, label)| Tab::new().label(label)),
                                ),
                        ),
                )
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .when(!store.bundle.nodes.is_empty(), |el| {
                            el.child(
                                Button::new("group-select-all-nodes")
                                    .xsmall()
                                    .ghost()
                                    .child(btn_icon_muted(
                                        "ico-grp-select-all",
                                        KubaiIconName::ListChecks,
                                        cx,
                                    ))
                                    .child(tr(lang, "全选匹配", "Select Matched"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let filter_re = this
                                            .group_filter_regex_input
                                            .read(cx)
                                            .value()
                                            .to_string();
                                        this.store.select_filtered_group_members(&filter_re);
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            )
                        })
                        .when(
                            !store.selected_group_members.is_empty()
                                || !store.selected_group_subgroups.is_empty(),
                            |el| {
                                el.child(
                                    Button::new("group-clear-nodes")
                                        .xsmall()
                                        .ghost()
                                        .child(btn_icon_muted(
                                            "ico-grp-clear",
                                            KubaiIconName::CircleX,
                                            cx,
                                        ))
                                        .child(tr(lang, "清空选择", "Clear"))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.store.selected_group_members.clear();
                                            this.store.selected_group_subgroups.clear();
                                            cx.notify();
                                        }))
                                        .with_kubai_hover(),
                                )
                            },
                        )
                        .child(
                            Button::new("group-create-btn")
                                .small()
                                .primary()
                                .child(btn_icon_primary(
                                    "ico-grp-create",
                                    KubaiIconName::CirclePlus,
                                    cx,
                                ))
                                .child(tr(lang, "创建策略组", "Create Group"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let name = this.group_name_input.read(cx).value().to_string();
                                    let filter_re = this
                                        .group_filter_regex_input
                                        .read(cx)
                                        .value()
                                        .to_string();
                                    if this.store.create_proxy_group(&name, &filter_re) {
                                        this.group_name_input
                                            .update(cx, |s, cx| s.set_value("", window, cx));
                                        this.group_filter_regex_input
                                            .update(cx, |s, cx| s.set_value("", window, cx));
                                    }
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        ),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .flex_wrap()
                .justify_between()
                .items_center()
                .gap_3()
                .px_4()
                .py_2p5()
                .bg(theme.background.opacity(0.25))
                .border_b_1()
                .border_color(theme.border.opacity(0.55))
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(240.))
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .max_w(px(340.))
                                .child(Input::new(&app.group_filter_regex_input)),
                        )
                        .child(
                            Switch::new("group-include-direct-switch")
                                .checked(store.selected_group_include_direct)
                                .label("包含 DIRECT 直连")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.selected_group_include_direct =
                                        !this.store.selected_group_include_direct;
                                    cx.notify();
                                })),
                        ),
                )
                .when(!store.bundle.proxy_groups.is_empty(), |el| {
                    el.child(
                        h_flex()
                            .flex_wrap()
                            .items_center()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child("嵌套子策略组:"),
                            )
                            .children(store.bundle.proxy_groups.iter().map(|sg| {
                                let sgid = sg.id;
                                let picked = store.selected_group_subgroups.contains(&sgid);
                                let label = if picked {
                                    format!("✓ [组] {}", sg.name)
                                } else {
                                    format!("+ [组] {}", sg.name)
                                };
                                let btn = Button::new(SharedString::from(format!(
                                    "grp-subgrp-chip-{sgid}"
                                )))
                                .xsmall()
                                .label(label)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.store.toggle_group_subgroup_draft(sgid);
                                    cx.notify();
                                }));
                                if picked { btn.primary() } else { btn.outline() }
                            })),
                    )
                }),
        )
        .child(if store.bundle.nodes.is_empty() {
            div()
                .w_full()
                .px_4()
                .py_3()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child("请先在「节点列表」或「机场订阅」中导入节点后再组建策略组")
                .into_any_element()
        } else {
            let filter_raw = app
                .group_filter_regex_input
                .read(cx)
                .value()
                .trim()
                .to_string();
            let matching_indices: Rc<Vec<usize>> = Rc::new(if filter_raw.is_empty() {
                (0..store.bundle.nodes.len()).collect()
            } else {
                let mut temp = ProxyGroup::new("_draft_filter", ProxyGroupKind::Select, Vec::new());
                temp.filter_regex = Some(filter_raw.clone());
                let matched_ids: HashSet<NodeId> = temp
                    .resolve_matching_nodes(&store.bundle.nodes)
                    .into_iter()
                    .collect();
                if !matched_ids.is_empty() {
                    store
                        .bundle
                        .nodes
                        .iter()
                        .enumerate()
                        .filter(|(_, n)| matched_ids.contains(&n.id))
                        .map(|(i, _)| i)
                        .collect()
                } else {
                    store
                        .bundle
                        .nodes
                        .iter()
                        .enumerate()
                        .filter(|(_, n)| contains_ascii_case_insensitive(&n.name, &filter_raw))
                        .map(|(i, _)| i)
                        .collect()
                }
            });

            if matching_indices.is_empty() {
                div()
                    .w_full()
                    .px_4()
                    .py_3()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child("当前正则未匹配到任何节点")
                    .into_any_element()
            } else {
                let row_count = matching_indices.len().div_ceil(GROUP_PICKER_COLS);
                let list_h = px((GROUP_PICKER_ROW_HEIGHT * row_count as f32).min(180.0) + 16.0);
                let picker_scroll = app.group_picker_scroll_handle.clone();
                let indices_for_picker = matching_indices.clone();

                div()
                    .relative()
                    .w_full()
                    .h(list_h)
                    .child(
                        uniform_list(
                            "group-member-picker-list",
                            row_count,
                            cx.processor(move |this, range: Range<usize>, _, cx| {
                                let picked_set: HashSet<NodeId> =
                                    this.store.selected_group_members.iter().copied().collect();
                                let mut rows = Vec::with_capacity(range.end - range.start);
                                for row_ix in range {
                                    let start = row_ix * GROUP_PICKER_COLS;
                                    let end = (start + GROUP_PICKER_COLS)
                                        .min(indices_for_picker.len());
                                    let mut row_el = h_flex()
                                        .w_full()
                                        .h(px(GROUP_PICKER_ROW_HEIGHT))
                                        .min_w_0()
                                        .px_4()
                                        .items_center()
                                        .gap_2();
                                    for slot in start..end {
                                        let Some(&node_idx) = indices_for_picker.get(slot) else {
                                            continue;
                                        };
                                        let Some(node) = this.store.bundle.nodes.get(node_idx)
                                        else {
                                            continue;
                                        };
                                        let nid = node.id;
                                        let picked = picked_set.contains(&nid);
                                        let label = if picked {
                                            format!(
                                                "✓ {} [{}]",
                                                node.name,
                                                node.protocol_kind().short_badge()
                                            )
                                        } else {
                                            format!(
                                                "+ {} [{}]",
                                                node.name,
                                                node.protocol_kind().short_badge()
                                            )
                                        };
                                        let btn = Button::new(SharedString::from(format!(
                                            "grp-member-chip-{nid}"
                                        )))
                                        .xsmall()
                                        .w_full()
                                        .label(label)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.store.toggle_group_member_draft(nid);
                                            cx.notify();
                                        }));
                                        row_el = row_el.child(
                                            div().flex_1().min_w_0().overflow_hidden().child(
                                                if picked {
                                                    btn.primary()
                                                } else {
                                                    btn.outline()
                                                },
                                            ),
                                        );
                                    }
                                    for _ in (end - start)..GROUP_PICKER_COLS {
                                        row_el = row_el.child(div().flex_1().min_w_0());
                                    }
                                    rows.push(row_el);
                                }
                                rows
                            }),
                        )
                        .size_full()
                        .py_2()
                        .track_scroll(&picker_scroll),
                    )
                    .child(Scrollbar::vertical(&picker_scroll))
                    .into_any_element()
            }
        });

    let mut groups_list = list_container(cx);
    if store.bundle.proxy_groups.is_empty() {
        groups_list = groups_list.child(empty_state_row(
            tr(
                lang,
                "暂无已保存的策略组。选择节点并点击「创建策略组」后，即可设为全局默认出口或用于分流规则",
                "No policy groups saved yet.",
            ),
            cx,
        ));
    } else {
        let group_count = store.bundle.proxy_groups.len();
        let list_h = px((SAVED_GROUP_ROW_HEIGHT * group_count as f32).min(420.0));
        let groups_scroll = app.groups_list_scroll_handle.clone();

        groups_list = groups_list.child(
            div()
                .relative()
                .w_full()
                .h(list_h)
                .child(
                    uniform_list(
                        "saved-groups-virtual-list",
                        group_count,
                        cx.processor(move |this, range: Range<usize>, _, cx| {
                            let theme = cx.theme().clone();
                            let lang = this.store.ui_lang;
                            let app_for_sel = cx.entity().clone();
                            let node_names: HashMap<NodeId, &str> = this
                                .store
                                .bundle
                                .nodes
                                .iter()
                                .map(|n| (n.id, n.name.as_str()))
                                .collect();
                            let group_names: HashMap<GroupId, &str> = this
                                .store
                                .bundle
                                .proxy_groups
                                .iter()
                                .map(|g| (g.id, g.name.as_str()))
                                .collect();

                            let mut rows = Vec::with_capacity(range.end - range.start);
                            for idx in range {
                                let Some(group) = this.store.bundle.proxy_groups.get(idx) else {
                                    continue;
                                };
                                let gid = group.id;
                                let is_default = this.store.bundle.runtime.default_outbound
                                    == OutboundTarget::Group(gid);
                                let is_select = group.kind == ProxyGroupKind::Select;
                                let group_name = group.name.clone();
                                let kind_label = group.kind.display_name();
                                let sub_group_len = group.sub_groups.len();
                                let member_len = group.members.len();
                                let filter_re_opt = group.filter_regex.clone();

                                let sub_group_labels: Vec<String> = group
                                    .sub_groups
                                    .iter()
                                    .take(4)
                                    .map(|sgid| {
                                        group_names
                                            .get(sgid)
                                            .map(|n| format!("[组:{n}]"))
                                            .unwrap_or_else(|| "[缺失子组]".to_string())
                                    })
                                    .collect();
                                let member_labels: Vec<&str> = group
                                    .members
                                    .iter()
                                    .take(5)
                                    .map(|mid| node_names.get(mid).copied().unwrap_or("缺失节点"))
                                    .collect();
                                let mut combined_items = sub_group_labels;
                                combined_items.extend(member_labels.into_iter().map(String::from));
                                if group.include_direct {
                                    combined_items.push("DIRECT".to_string());
                                }
                                let suffix = if member_len > 5 {
                                    format!(" 等 {member_len} 个节点")
                                } else {
                                    String::new()
                                };
                                let members_desc = if combined_items.is_empty() {
                                    filter_re_opt
                                        .as_ref()
                                        .map(|re| format!("动态正则匹配: {re}"))
                                        .unwrap_or_else(|| "动态匹配全部节点".to_string())
                                } else {
                                    format!("{}{}", combined_items.join(" / "), suffix)
                                };

                                let selected_badge = group
                                    .selected
                                    .as_ref()
                                    .map(|sel| this.store.describe_target(sel));
                                let ent_sel = app_for_sel.clone();

                                rows.push(
                                    h_flex()
                                        .w_full()
                                        .h(px(SAVED_GROUP_ROW_HEIGHT))
                                        .min_w_0()
                                        .justify_between()
                                        .items_center()
                                        .gap_3()
                                        .px_4()
                                        .when(idx > 0, |el| {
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
                                                .child(live_dot(if is_default {
                                                    theme.success
                                                } else {
                                                    theme.border
                                                }))
                                                .child(
                                                    v_flex()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .gap(px(2.))
                                                        .overflow_hidden()
                                                        .child(
                                                            h_flex()
                                                                .w_full()
                                                                .min_w_0()
                                                                .items_center()
                                                                .gap_2()
                                                                .overflow_hidden()
                                                                .child(
                                                                    div()
                                                                        .max_w(px(240.))
                                                                        .truncate()
                                                                        .text_sm()
                                                                        .font_medium()
                                                                        .text_color(
                                                                            theme.foreground,
                                                                        )
                                                                        .child(group_name),
                                                                )
                                                                .child(mono_tag(kind_label, cx))
                                                                .when(sub_group_len > 0, |el| {
                                                                    el.child(mono_tag(
                                                                        format!(
                                                                            "{sub_group_len} 子组"
                                                                        ),
                                                                        cx,
                                                                    ))
                                                                })
                                                                .child(mono_tag(
                                                                    format!("{member_len} 节点"),
                                                                    cx,
                                                                ))
                                                                .when_some(
                                                                    filter_re_opt,
                                                                    |el, re| {
                                                                        el.child(mono_tag(
                                                                            format!("re:{re}"),
                                                                            cx,
                                                                        ))
                                                                    },
                                                                )
                                                                .when_some(
                                                                    selected_badge,
                                                                    |el, sel_lbl| {
                                                                        el.child(status_pill(
                                                                            format!(
                                                                                "当前: {sel_lbl}"
                                                                            ),
                                                                            theme.primary,
                                                                        ))
                                                                    },
                                                                )
                                                                .when(is_default, |el| {
                                                                    el.child(status_pill(
                                                                        "默认出口",
                                                                        theme.success,
                                                                    ))
                                                                }),
                                                        )
                                                        .child(
                                                            div()
                                                                .w_full()
                                                                .min_w_0()
                                                                .truncate()
                                                                .text_xs()
                                                                .text_color(theme.muted_foreground)
                                                                .child(members_desc),
                                                        ),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .flex_shrink_0()
                                                .items_center()
                                                .gap_1p5()
                                                .when(is_select, |el| {
                                                    el.child(
                                                        Button::new(SharedString::from(format!(
                                                            "grp-sel-{gid}"
                                                        )))
                                                        .xsmall()
                                                        .outline()
                                                        .label(tr(lang, "切换节点 ▾", "Select ▾"))
                                                        .dropdown_menu(move |mut menu, _, cx| {
                                                            menu = menu.scrollable(true);
                                                            let cands: Vec<(
                                                                OutboundTarget,
                                                                String,
                                                                bool,
                                                            )> = {
                                                                let store = &ent_sel.read(cx).store;
                                                                let Some(grp) = store
                                                                    .bundle
                                                                    .proxy_groups
                                                                    .iter()
                                                                    .find(|g| g.id == gid)
                                                                else {
                                                                    return menu;
                                                                };
                                                                let cur_sel = grp.selected.as_ref();
                                                                let node_map: HashMap<
                                                                    NodeId,
                                                                    (&str, &'static str),
                                                                > = store
                                                                    .bundle
                                                                    .nodes
                                                                    .iter()
                                                                    .map(|n| {
                                                                        (
                                                                            n.id,
                                                                            (
                                                                                n.name.as_str(),
                                                                                n.protocol_kind()
                                                                                    .short_badge(),
                                                                            ),
                                                                        )
                                                                    })
                                                                    .collect();
                                                                let mut out = Vec::new();
                                                                for sgid in &grp.sub_groups {
                                                                    if let Some(sg) = store
                                                                        .bundle
                                                                        .proxy_groups
                                                                        .iter()
                                                                        .find(|g| g.id == *sgid)
                                                                    {
                                                                        let tgt =
                                                                            OutboundTarget::Group(
                                                                                *sgid,
                                                                            );
                                                                        let checked = cur_sel
                                                                            == Some(&tgt);
                                                                        out.push((
                                                                            tgt,
                                                                            format!(
                                                                                "[策略组] {}",
                                                                                sg.name
                                                                            ),
                                                                            checked,
                                                                        ));
                                                                    }
                                                                }
                                                                for mid in grp
                                                                    .resolve_matching_nodes(
                                                                        &store.bundle.nodes,
                                                                    )
                                                                    .into_iter()
                                                                    .take(150)
                                                                {
                                                                    if let Some(&(name, badge)) =
                                                                        node_map.get(&mid)
                                                                    {
                                                                        let tgt =
                                                                            OutboundTarget::Node(
                                                                                mid,
                                                                            );
                                                                        let checked = cur_sel
                                                                            == Some(&tgt);
                                                                        out.push((
                                                                            tgt,
                                                                            format!(
                                                                                "{name} ({badge})"
                                                                            ),
                                                                            checked,
                                                                        ));
                                                                    }
                                                                }
                                                                if grp.include_direct {
                                                                    let tgt =
                                                                        OutboundTarget::Direct;
                                                                    let checked =
                                                                        cur_sel == Some(&tgt);
                                                                    out.push((
                                                                        tgt,
                                                                        "物理网卡直连 (DIRECT)"
                                                                            .to_string(),
                                                                        checked,
                                                                    ));
                                                                }
                                                                out
                                                            };

                                                            for (tgt, label, checked) in cands {
                                                                let ent = ent_sel.clone();
                                                                menu = menu.item(
                                                                    PopupMenuItem::new(label)
                                                                        .checked(checked)
                                                                        .on_click(
                                                                            move |_, _, cx| {
                                                                                let next =
                                                                                    tgt.clone();
                                                                                ent.update(
                                                                                    cx,
                                                                                    |this, cx| {
                                                                                        this.store
                                                                                            .select_group_member(
                                                                                                gid,
                                                                                                next,
                                                                                            );
                                                                                        cx.notify();
                                                                                    },
                                                                                );
                                                                            },
                                                                        ),
                                                                );
                                                            }
                                                            menu
                                                        }),
                                                    )
                                                })
                                                .when(!is_default, |el| {
                                                    el.child(
                                                        Button::new(SharedString::from(format!(
                                                            "grp-default-{gid}"
                                                        )))
                                                        .xsmall()
                                                        .ghost()
                                                        .child(btn_icon_muted(
                                                            SharedString::from(format!(
                                                                "ico-grp-def-{gid}"
                                                            )),
                                                            KubaiIconName::CircleCheck,
                                                            cx,
                                                        ))
                                                        .child(tr(lang, "设为默认", "Set Default"))
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                this.store.set_default_outbound(
                                                                    OutboundTarget::Group(gid),
                                                                );
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .with_kubai_hover(),
                                                    )
                                                })
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "grp-del-{gid}"
                                                    )))
                                                    .xsmall()
                                                    .ghost()
                                                    .child(btn_icon_muted(
                                                        SharedString::from(format!(
                                                            "ico-grp-del-{gid}"
                                                        )),
                                                        KubaiIconName::Trash,
                                                        cx,
                                                    ))
                                                    .child(tr(lang, "删除", "Delete"))
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.store.delete_proxy_group(gid);
                                                        cx.notify();
                                                    }))
                                                    .with_kubai_hover(),
                                                ),
                                        ),
                                );
                            }
                            rows
                        }),
                    )
                    .size_full()
                    .track_scroll(&groups_scroll),
                )
                .child(Scrollbar::vertical(&groups_scroll)),
        );
    }

    v_flex()
        .w_full()
        .min_w_0()
        .gap_5()
        .child(composer)
        .child(
            v_flex()
                .w_full()
                .min_w_0()
                .gap_2p5()
                .child(section_bar_with_icon(
                    "sec-ico-saved-groups",
                    KubaiIconName::Layers,
                    tr(lang, "已保存策略组", "Saved Policy Groups"),
                    Some(SharedString::from(
                        store.bundle.proxy_groups.len().to_string(),
                    )),
                    None,
                    cx,
                ))
                .child(groups_list),
        )
}
