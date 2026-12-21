use std::collections::HashMap;
use std::ops::Range;

use coreflow_ir::{CoreKind, GroupId, NodeId, OutboundTarget};
use gpui_kit::base::Scrollbar;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Sizable as _, StyledExt as _, h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::CoreFlowApp;
use crate::i18n::{UiLang, strings, tr};
use crate::kubai::{KubaiHoverExt as _, KubaiIcon, KubaiIconName};
use crate::views::{
    btn_icon, btn_icon_muted, btn_icon_primary, empty_state_row, latency_text, list_container,
    list_row, live_dot, mono_tag, page_header_with_icon, section_bar_with_icon, status_pill,
};

const CHAIN_PICKER_COLS: usize = 3;
const CHAIN_PICKER_ROW_HEIGHT: f32 = 34.0;

pub fn render_chains(app: &CoreFlowApp, cx: &mut Context<CoreFlowApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;
    let dict = strings(lang);

    let core_mechanism = match store.bundle.runtime.active_core {
        CoreKind::SingBox => tr(
            lang,
            "sing-box 使用 detour 串联多跳出站",
            "sing-box uses `detour` for multi-hop outbounds",
        ),
        CoreKind::Mihomo => tr(
            lang,
            "Mihomo 使用 dialer-proxy 串联多跳出站",
            "Mihomo uses `dialer-proxy` for multi-hop outbounds",
        ),
        CoreKind::Xray => tr(
            lang,
            "Xray-core 使用 streamSettings.sockopt.dialerProxy 串联多跳出站",
            "Xray-core uses `sockopt.dialerProxy` for multi-hop outbounds",
        ),
    };

    let has_draft = !store.selected_chain_draft.is_empty();
    let can_reverse = store.selected_chain_draft.len() >= 2;
    let is_editing = store.editing_chain_id.is_some();
    let has_saved_chains = !store.bundle.chains.is_empty();

    // 1. Standard Page Header
    let header = page_header_with_icon(
        "hdr-ico-chains",
        KubaiIconName::Waypoints,
        dict.chains_title,
        format!("{} · {core_mechanism}", dict.chains_subtitle),
        h_flex()
            .items_center()
            .gap_2()
            .when(has_saved_chains, |el| {
                el.child(
                    Button::new("chain-probe-all")
                        .small()
                        .outline()
                        .child(btn_icon("ico-chain-probe", KubaiIconName::Gauge, cx))
                        .child(tr(lang, "端到端延迟测速", "Probe Chains"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.trigger_chain_url_test_all();
                            cx.notify();
                        }))
                        .with_kubai_hover(),
                )
            })
            .when(can_reverse, |el| {
                el.child(
                    Button::new("chain-reverse-draft")
                        .small()
                        .ghost()
                        .child(btn_icon_muted(
                            "ico-chain-reverse",
                            KubaiIconName::ArrowLeftRight,
                            cx,
                        ))
                        .child(tr(lang, "反转顺序", "Reverse"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.reverse_chain_draft();
                            cx.notify();
                        }))
                        .with_kubai_hover(),
                )
            })
            .when(has_draft || is_editing, |el| {
                el.child(
                    Button::new("chain-clear-draft")
                        .small()
                        .outline()
                        .child(btn_icon("ico-chain-clear", KubaiIconName::Trash, cx))
                        .child(if is_editing {
                            tr(lang, "取消编辑", "Cancel Edit")
                        } else {
                            tr(lang, "清空草稿", "Clear")
                        })
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.store.cancel_edit_chain();
                            this.chain_name_input.update(cx, |s, cx| {
                                s.set_value("", window, cx);
                            });
                            cx.notify();
                        }))
                        .with_kubai_hover(),
                )
            }),
        cx,
    );

    // 2. Unified Multi-Hop Chain Composer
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
                        .flex_1()
                        .min_w(px(220.))
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .when(is_editing, |el| {
                            el.child(status_pill(
                                tr(lang, "编辑模式", "Editing"),
                                theme.warning,
                            ))
                        })
                        .when(!has_draft, |el| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(tr(
                                        lang,
                                        "在下方依次点击至少 2 个节点（第 1 跳为入口中转，末跳为落地出口）",
                                        "Click at least 2 nodes below in order (1st = entry relay, last = exit node)",
                                    )),
                            )
                        })
                        .children(
                            store
                                .selected_chain_draft
                                .iter()
                                .enumerate()
                                .map(|(idx, nid)| {
                                    let name = store
                                        .bundle
                                        .nodes
                                        .iter()
                                        .find(|n| n.id == *nid)
                                        .map(|n| n.name.clone())
                                        .unwrap_or_else(|| {
                                            tr(lang, "未知节点", "Missing Node").to_string()
                                        });
                                    let role = if idx == 0 {
                                        tr(lang, "入口", "Entry")
                                    } else if idx + 1 == store.selected_chain_draft.len() {
                                        tr(lang, "落地", "Exit")
                                    } else {
                                        tr(lang, "中转", "Relay")
                                    };
                                    h_flex()
                                        .items_center()
                                        .gap_2()
                                        .when(idx > 0, |el| {
                                            el.child(
                                                KubaiIcon::new(
                                                    SharedString::from(format!(
                                                        "ico-chain-arrow-{idx}"
                                                    )),
                                                    KubaiIconName::CircleArrowRight,
                                                )
                                                .size(px(14.))
                                                .color(theme.primary)
                                                .surface(theme.background),
                                            )
                                        })
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "draft-hop-rm-{idx}"
                                            )))
                                            .xsmall()
                                            .outline()
                                            .label(format!("{role} · {name} ×"))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.store.remove_chain_draft_hop(idx);
                                                cx.notify();
                                            })),
                                        )
                                }),
                        ),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .w(px(220.))
                                .child(Input::new(&app.chain_name_input)),
                        )
                        .child(
                            Button::new("chain-create-btn")
                                .small()
                                .primary()
                                .child(btn_icon_primary(
                                    "ico-chain-save",
                                    KubaiIconName::Save,
                                    cx,
                                ))
                                .child(if is_editing {
                                    tr(lang, "更新链路", "Update Chain")
                                } else {
                                    tr(lang, "保存链路", "Save Chain")
                                })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let name =
                                        this.chain_name_input.read(cx).value().to_string();
                                    if this.store.create_chain_from_draft(&name) {
                                        this.chain_name_input.update(cx, |s, cx| {
                                            s.set_value("", window, cx);
                                        });
                                    }
                                    cx.notify();
                                }))
                                .with_kubai_hover(),
                        ),
                ),
        )
        .child(if store.bundle.nodes.is_empty() {
            div()
                .w_full()
                .px_4()
                .py_3()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(tr(
                    lang,
                    "请先在「节点池」添加至少 2 个节点",
                    "Add at least 2 nodes in Nodes pool first",
                ))
                .into_any_element()
        } else {
            let row_count = store.bundle.nodes.len().div_ceil(CHAIN_PICKER_COLS);
            let list_h = px((CHAIN_PICKER_ROW_HEIGHT * row_count as f32).min(180.0) + 16.0);
            let scroll_handle = app.chain_picker_scroll_handle.clone();
            div()
                .relative()
                .w_full()
                .h(list_h)
                .child(
                    uniform_list(
                        "chain-member-picker-list",
                        row_count,
                        cx.processor(move |this, range: Range<usize>, _, cx| {
                            let mut rows = Vec::with_capacity(range.end - range.start);
                            for row_ix in range {
                                let start = row_ix * CHAIN_PICKER_COLS;
                                let end = (start + CHAIN_PICKER_COLS)
                                    .min(this.store.bundle.nodes.len());
                                let mut row_el = h_flex()
                                    .w_full()
                                    .h(px(CHAIN_PICKER_ROW_HEIGHT))
                                    .min_w_0()
                                    .px_4()
                                    .items_center()
                                    .gap_2();
                                for idx in start..end {
                                    let node = &this.store.bundle.nodes[idx];
                                    let nid = node.id;
                                    let already = this.store.selected_chain_draft.contains(&nid);
                                    let sub_dis = this.store.is_node_in_disabled_sub(nid);
                                    let label = if sub_dis {
                                        format!(
                                            "{} [{} · {}]",
                                            node.name,
                                            node.protocol_kind().short_badge(),
                                            tr(this.store.ui_lang, "已禁用", "Disabled")
                                        )
                                    } else {
                                        format!(
                                            "+ {} [{}]",
                                            node.name,
                                            node.protocol_kind().short_badge()
                                        )
                                    };
                                    row_el = row_el.child(
                                        div().flex_1().min_w_0().overflow_hidden().child(
                                            Button::new(SharedString::from(format!(
                                                "chain-pick-{nid}"
                                            )))
                                            .xsmall()
                                            .outline()
                                            .w_full()
                                            .label(label)
                                            .disabled(already || sub_dis)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if !this.store.selected_chain_draft.contains(&nid)
                                                    && !this.store.is_node_in_disabled_sub(nid)
                                                {
                                                    this.store.selected_chain_draft.push(nid);
                                                    cx.notify();
                                                }
                                            })),
                                        ),
                                    );
                                }
                                for _ in (end - start)..CHAIN_PICKER_COLS {
                                    row_el = row_el.child(div().flex_1().min_w_0());
                                }
                                rows.push(row_el);
                            }
                            rows
                        }),
                    )
                    .size_full()
                    .py_2()
                    .track_scroll(&scroll_handle),
                )
                .child(Scrollbar::vertical(&scroll_handle))
                .into_any_element()
        });

    // 3. Saved Proxy Chains List
    let node_names: HashMap<NodeId, &str> = store
        .bundle
        .nodes
        .iter()
        .map(|n| (n.id, n.name.as_str()))
        .collect();
    let group_names: HashMap<GroupId, &str> = store
        .bundle
        .proxy_groups
        .iter()
        .map(|g| (g.id, g.name.as_str()))
        .collect();
    let effective_exit = store.effective_default_outbound();
    let mut chains_list = list_container(cx);
    if store.bundle.chains.is_empty() {
        chains_list = chains_list.child(empty_state_row(
            tr(lang, "暂无已保存的链式代理", "No saved proxy chains"),
            cx,
        ));
    } else {
        chains_list =
            chains_list.children(store.bundle.chains.iter().enumerate().map(|(idx, chain)| {
                let cid = chain.id;
                let is_disabled_chain = store.is_chain_disabled(cid);
                let is_default = effective_exit == OutboundTarget::Chain(cid);
                let is_this_editing = store.editing_chain_id == Some(cid);
                let chain_ms = store.chain_latencies.get(&cid).copied().flatten();
                let missing_lbl = tr(lang, "缺失节点", "Missing Node");
                let missing_grp_lbl = tr(lang, "[缺失策略组]", "[Missing Group]");
                let hop_path = chain
                    .effective_hop_targets()
                    .into_iter()
                    .map(|hop| match hop {
                        OutboundTarget::Node(hid) => node_names
                            .get(&hid)
                            .copied()
                            .unwrap_or(missing_lbl)
                            .to_string(),
                        OutboundTarget::Group(gid) => group_names
                            .get(&gid)
                            .map(|gn| format!("[{}] {gn}", tr(lang, "策略组", "Group")))
                            .unwrap_or_else(|| missing_grp_lbl.to_string()),
                        other => store.describe_target_short(&other),
                    })
                    .collect::<Vec<_>>()
                    .join("  →  ");
                let hop_count = chain.hop_len();
                let hop_badge = match lang {
                    UiLang::ZhCn => format!("{hop_count} 跳"),
                    UiLang::EnUs => format!("{hop_count} hops"),
                };

                list_row(idx, cx)
                    .child(
                        h_flex()
                            .min_w(px(220.))
                            .flex_1()
                            .items_center()
                            .gap_3()
                            .child(live_dot(if is_disabled_chain {
                                theme.warning
                            } else if is_default {
                                theme.success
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
                                            .flex_wrap()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_medium()
                                                    .text_color(theme.foreground)
                                                    .child(chain.name.clone()),
                                            )
                                            .child(mono_tag(hop_badge, cx))
                                            .when(is_disabled_chain, |el| {
                                                el.child(status_pill(
                                                    tr(lang, "含已禁用订阅", "Sub Disabled"),
                                                    theme.warning,
                                                ))
                                            })
                                            .child(latency_text(chain_ms, cx))
                                            .when(is_this_editing, |el| {
                                                el.child(status_pill(
                                                    tr(lang, "编辑中", "Editing"),
                                                    theme.warning,
                                                ))
                                            })
                                            .when(is_default, |el| {
                                                el.child(status_pill(
                                                    tr(lang, "默认出口", "Default"),
                                                    theme.success,
                                                ))
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(hop_path),
                                    ),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_wrap()
                            .items_center()
                            .gap_1p5()
                            .child(
                                Button::new(SharedString::from(format!("chain-probe-{cid}")))
                                    .xsmall()
                                    .ghost()
                                    .child(btn_icon_muted(
                                        SharedString::from(format!("ico-chain-prb-{cid}")),
                                        KubaiIconName::Gauge,
                                        cx,
                                    ))
                                    .child(tr(lang, "测速", "Probe"))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.trigger_chain_url_test(vec![cid]);
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            )
                            .child(
                                Button::new(SharedString::from(format!("chain-edit-{cid}")))
                                    .xsmall()
                                    .ghost()
                                    .child(btn_icon_muted(
                                        SharedString::from(format!("ico-chain-ed-{cid}")),
                                        KubaiIconName::Pencil,
                                        cx,
                                    ))
                                    .child(tr(lang, "编辑", "Edit"))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        if let Some(cname) = this.store.start_edit_chain(cid) {
                                            this.chain_name_input.update(cx, |s, cx| {
                                                s.set_value(cname, window, cx);
                                            });
                                        }
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            )
                            .when(!is_default && !is_disabled_chain, |el| {
                                el.child(
                                    Button::new(SharedString::from(format!("chain-default-{cid}")))
                                        .xsmall()
                                        .ghost()
                                        .child(btn_icon_muted(
                                            SharedString::from(format!("ico-chain-def-{cid}")),
                                            KubaiIconName::CircleCheck,
                                            cx,
                                        ))
                                        .child(tr(lang, "设为默认", "Set Default"))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.store
                                                .set_default_outbound(OutboundTarget::Chain(cid));
                                            cx.notify();
                                        }))
                                        .with_kubai_hover(),
                                )
                            })
                            .child(
                                Button::new(SharedString::from(format!("chain-del-{cid}")))
                                    .xsmall()
                                    .ghost()
                                    .child(btn_icon_muted(
                                        SharedString::from(format!("ico-chain-del-{cid}")),
                                        KubaiIconName::Trash,
                                        cx,
                                    ))
                                    .child(tr(lang, "删除", "Delete"))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.delete_chain(cid);
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            ),
                    )
            }));
    }

    let saved_section = v_flex()
        .w_full()
        .min_w_0()
        .gap_2p5()
        .child(section_bar_with_icon(
            "sec-ico-saved-chains",
            KubaiIconName::Route,
            tr(lang, "已保存链路", "Saved Proxy Chains"),
            Some(SharedString::from(store.bundle.chains.len().to_string())),
            None,
            cx,
        ))
        .child(chains_list);

    v_flex()
        .gap_6()
        .w_full()
        .min_w_0()
        .child(header)
        .child(composer)
        .child(saved_section)
}
