use std::ops::Range;
use std::rc::Rc;

use coreflow_ir::{OutboundTarget, ProxyRunState, ServerExportTarget, mask_host};
use gpui_kit::base::Scrollbar;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{ActiveTheme as _, Icon, Sizable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::CoreFlowApp;
use crate::i18n::{strings, tr};
use crate::kubai::{KubaiHoverExt as _, KubaiIcon, KubaiIconName};
use crate::store::{ActivePage, NodesTab};
use crate::views::node_editor::NodeEditorState;
use crate::views::subscriptions::{render_groups_subview, render_subscriptions_subview};
use crate::views::{
    MONO_FONT, alert_banner, btn_icon, btn_icon_accent, btn_icon_muted, btn_icon_primary,
    contains_ascii_case_insensitive, empty_state_row, list_container, live_dot, mono_tag,
    page_header_with_icon, section_heading, status_pill, surface_card,
};

const NODE_ROW_HEIGHT: f32 = 58.0;

pub fn render_nodes(
    app: &CoreFlowApp,
    window: &Window,
    cx: &mut Context<CoreFlowApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;
    let dict = strings(lang);
    let mask_hosts = store.bundle.runtime.privacy_mask_hosts;
    let probe_entity = cx.entity().clone();

    let sub_tabs = [
        NodesTab::SingleNodes,
        NodesTab::Subscriptions,
        NodesTab::ProxyGroups,
    ];
    let selected_sub_tab = sub_tabs
        .iter()
        .position(|t| *t == store.nodes_tab)
        .unwrap_or(0);

    // 1. Standard Page Header with contextual actions
    let probe_menu_btn = Button::new("nodes-probe-menu")
        .small()
        .outline()
        .child(btn_icon_accent("ico-nodes-probe", KubaiIconName::Zap, cx))
        .child(format!("{} ▾", dict.action_probe_latency))
        .dropdown_menu(move |menu, _, _| {
            let ent_tcp = probe_entity.clone();
            let ent_url = probe_entity.clone();
            menu.item(
                PopupMenuItem::new("TCP 握手延迟探测（免启动代理）").on_click(move |_, _, cx| {
                    ent_tcp.update(cx, |this, cx| {
                        this.store.trigger_tcping_all();
                        cx.notify();
                    });
                }),
            )
            .item(
                PopupMenuItem::new("HTTP 204 真连接测速（经当前代理）").on_click(
                    move |_, _, cx| {
                        ent_url.update(cx, |this, cx| {
                            this.store.trigger_url_test_all();
                            cx.notify();
                        });
                    },
                ),
            )
        })
        .with_kubai_hover();

    let header = page_header_with_icon(
        "hdr-ico-nodes",
        KubaiIconName::Server,
        dict.nodes_title,
        dict.nodes_subtitle,
        h_flex()
            .flex_wrap()
            .items_center()
            .gap_2p5()
            .child(
                h_flex()
                    .items_center()
                    .gap_1p5()
                    .child(
                        KubaiIcon::new(
                            "ico-nodes-mask",
                            if mask_hosts {
                                KubaiIconName::EyeOff
                            } else {
                                KubaiIconName::Eye
                            },
                        )
                        .size(px(14.))
                        .color(if mask_hosts {
                            theme.primary
                        } else {
                            theme.muted_foreground
                        })
                        .surface(theme.background)
                        .pulse_key(if mask_hosts { 1 } else { 2 }),
                    )
                    .child(
                        Switch::new("privacy-mask-switch")
                            .checked(mask_hosts)
                            .label(tr(lang, "隐藏地址", "Mask Hosts"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.store.toggle_privacy_mask();
                                cx.notify();
                            })),
                    )
                    .with_kubai_hover(),
            )
            .when(
                store.nodes_tab == NodesTab::Subscriptions
                    && !store.bundle.subscriptions.is_empty(),
                |el| {
                    el.child(
                        Button::new("nodes-refresh-all-subs")
                            .small()
                            .outline()
                            .child(btn_icon("ico-nodes-sync-subs", KubaiIconName::Sync, cx))
                            .child(tr(lang, "全部更新", "Update All"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.store.refresh_all_subscriptions();
                                cx.notify();
                            }))
                            .with_kubai_hover(),
                    )
                },
            )
            .when(store.nodes_tab == NodesTab::SingleNodes, |el| {
                el.child(
                    Button::new("nodes-import-demo")
                        .small()
                        .ghost()
                        .child(btn_icon_muted(
                            "ico-nodes-demo",
                            KubaiIconName::Sparkles,
                            cx,
                        ))
                        .child(tr(lang, "载入示例", "Load Demo"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.store.import_demo_standalone_nodes();
                            cx.notify();
                        }))
                        .with_kubai_hover(),
                )
            })
            .child(probe_menu_btn)
            .child(
                Button::new("nodes-new-btn")
                    .small()
                    .primary()
                    .child(btn_icon_primary(
                        "ico-nodes-new",
                        KubaiIconName::CirclePlus,
                        cx,
                    ))
                    .child(dict.action_new_node)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.store.nodes_tab = NodesTab::SingleNodes;
                        this.node_editor = Some(NodeEditorState::open_new(window, cx));
                        cx.notify();
                    }))
                    .with_kubai_hover(),
            ),
        cx,
    );

    // Top 3-way sub-tab bar (`单机节点` / `远程订阅` / `策略组`)
    let top_tabs = h_flex().w_full().min_w_0().items_center().child(
        TabBar::new("nodes-top-subview-tabs")
            .segmented()
            .small()
            .selected_index(selected_sub_tab)
            .on_click(cx.listener(move |this, idx: &usize, _, cx| {
                if let Some(&tab) = sub_tabs.get(*idx) {
                    this.store.nodes_tab = tab;
                    cx.notify();
                }
            }))
            .child(Tab::new().label(format!(
                "{} ({})",
                tr(lang, "节点列表", "All Nodes"),
                store.bundle.nodes.len()
            )))
            .child(Tab::new().label(format!(
                "{} ({})",
                dict.nav_subscriptions,
                store.bundle.subscriptions.len()
            )))
            .child(Tab::new().label(format!(
                "{} ({})",
                dict.nav_groups,
                store.bundle.proxy_groups.len()
            ))),
    );

    let mut root = v_flex()
        .gap_5()
        .w_full()
        .min_w_0()
        .child(header)
        .child(top_tabs);

    if let Some(banner) = store.runtime_mismatch_banner() {
        root = root.child(alert_banner(banner, theme.danger, cx));
    }

    match store.nodes_tab {
        NodesTab::Subscriptions => {
            return root.child(render_subscriptions_subview(app, cx));
        }
        NodesTab::ProxyGroups => {
            return root.child(render_groups_subview(app, cx));
        }
        NodesTab::SingleNodes => {}
    }

    // Collect distinct node groups & counts in a single pass for quick filtering
    let mut group_counts: Vec<(String, usize)> = Vec::new();
    for n in &store.bundle.nodes {
        if !n.group.is_empty() {
            if let Some(entry) = group_counts.iter_mut().find(|(g, _)| g == &n.group) {
                entry.1 += 1;
            } else {
                group_counts.push((n.group.clone(), 1));
            }
        }
    }
    let selected_group_idx = store
        .node_group_filter
        .as_ref()
        .and_then(|g| {
            group_counts
                .iter()
                .position(|(item, _)| item == g)
                .map(|i| i + 1)
        })
        .unwrap_or(0);

    let search_q = app.node_search_input.read(cx).value().trim().to_string();

    // 2. Unified Node Table Container (Import Bar + Filter Bar + Flush Rows)
    let import_bar = h_flex()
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
                .min_w(px(220.))
                .child(Input::new(&app.link_input)),
        )
        .child(
            Button::new("nodes-import-btn")
                .small()
                .outline()
                .child(btn_icon(
                    "ico-nodes-import",
                    KubaiIconName::InboxArrowDown,
                    cx,
                ))
                .child(tr(lang, "解析导入", "Import Links"))
                .on_click(cx.listener(|this, _, window, cx| {
                    let text = this.link_input.read(cx).value().to_string();
                    if this.store.import_links(&text) {
                        this.link_input.update(cx, |s, cx| {
                            s.set_value("", window, cx);
                        });
                    }
                    cx.notify();
                }))
                .with_kubai_hover(),
        )
        .child(
            Button::new("nodes-import-as-sub-btn")
                .small()
                .ghost()
                .child(btn_icon_muted(
                    "ico-nodes-as-sub",
                    KubaiIconName::CloudDownload,
                    cx,
                ))
                .child(tr(lang, "添加为订阅", "Add as Profile"))
                .on_click(cx.listener(|this, _, window, cx| {
                    let text = this.link_input.read(cx).value().to_string();
                    if !text.trim().is_empty() {
                        this.store.nodes_tab = NodesTab::Subscriptions;
                        if this.store.create_and_fetch_subscription("", &text) {
                            this.link_input.update(cx, |s, cx| {
                                s.set_value("", window, cx);
                            });
                        }
                        cx.notify();
                    }
                }))
                .with_kubai_hover(),
        );

    let groups_for_click: Vec<String> = group_counts.iter().map(|(g, _)| g.clone()).collect();
    let filter_bar = h_flex()
        .w_full()
        .min_w_0()
        .justify_between()
        .items_center()
        .gap_2()
        .px_4()
        .py_2()
        .bg(theme.background.opacity(0.25))
        .border_b_1()
        .border_color(theme.border.opacity(0.55))
        .child(
            div()
                .id("nodes-group-tabs-scroll")
                .flex_1()
                .min_w_0()
                .overflow_x_scroll()
                .child(
                    TabBar::new("nodes-group-tabs")
                        .pill()
                        .xsmall()
                        .selected_index(selected_group_idx)
                        .on_click(cx.listener(move |this, idx: &usize, _, cx| {
                            if *idx == 0 {
                                this.store.node_group_filter = None;
                            } else if let Some(g) = groups_for_click.get(*idx - 1) {
                                this.store.node_group_filter = Some(g.clone());
                            }
                            this.nodes_scroll_handle
                                .scroll_to_item(0, ScrollStrategy::Top);
                            cx.notify();
                        }))
                        .child(Tab::new().label(format!(
                            "{} ({})",
                            tr(lang, "全部", "All"),
                            store.bundle.nodes.len()
                        )))
                        .children(
                            group_counts
                                .iter()
                                .map(|(g, cnt)| Tab::new().label(format!("{g} ({cnt})"))),
                        ),
                ),
        )
        .child(
            div()
                .flex_shrink_0()
                .w(px(230.))
                .child(Input::new(&app.node_search_input)),
        );

    let filtered_indices: Rc<Vec<usize>> = Rc::new(
        store
            .bundle
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| {
                let group_ok = store
                    .node_group_filter
                    .as_ref()
                    .map(|g| &n.group == g)
                    .unwrap_or(true);
                let search_ok = search_q.is_empty()
                    || contains_ascii_case_insensitive(&n.name, &search_q)
                    || contains_ascii_case_insensitive(&n.server, &search_q)
                    || contains_ascii_case_insensitive(n.protocol_kind().short_badge(), &search_q);
                group_ok && search_ok
            })
            .map(|(idx, _)| idx)
            .collect(),
    );

    let mut nodes_container = list_container(cx).child(import_bar);
    if !store.bundle.nodes.is_empty() {
        nodes_container = nodes_container.child(filter_bar);
    }

    let effective_exit = store.effective_default_outbound();
    match &effective_exit {
        OutboundTarget::Group(gid) => {
            let desc = store.describe_target_with_resolution(&effective_exit);
            let gid_val = *gid;
            nodes_container = nodes_container.child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py_2()
                    .bg(theme.primary.opacity(0.06))
                    .border_b_1()
                    .border_color(theme.border.opacity(0.55))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .items_center()
                            .gap_2()
                            .child(status_pill(
                                tr(lang, "策略组出口", "Group Exit"),
                                theme.primary,
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_xs()
                                    .text_color(theme.foreground)
                                    .child(match lang {
                                        crate::i18n::UiLang::ZhCn => {
                                            format!("当前全局出口由 {desc} 接管")
                                        }
                                        crate::i18n::UiLang::EnUs => {
                                            format!("Active global exit is controlled by {desc}")
                                        }
                                    }),
                            ),
                    )
                    .child(
                        Button::new(SharedString::from(format!("nodes-goto-grp-{gid_val}")))
                            .xsmall()
                            .ghost()
                            .label(tr(lang, "切换组内节点", "Group Selector"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.store.nodes_tab = NodesTab::ProxyGroups;
                                cx.notify();
                            })),
                    ),
            );
        }
        OutboundTarget::Chain(cid) => {
            let desc = store.describe_target(&effective_exit);
            let cid_val = *cid;
            nodes_container = nodes_container.child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py_2()
                    .bg(theme.primary.opacity(0.06))
                    .border_b_1()
                    .border_color(theme.border.opacity(0.55))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .items_center()
                            .gap_2()
                            .child(status_pill(
                                tr(lang, "链式出口", "Chain Exit"),
                                theme.primary,
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_xs()
                                    .text_color(theme.foreground)
                                    .child(match lang {
                                        crate::i18n::UiLang::ZhCn => {
                                            format!("当前全局出口正在使用多跳链路：{desc}")
                                        }
                                        crate::i18n::UiLang::EnUs => {
                                            format!("Active global exit is multi-hop {desc}")
                                        }
                                    }),
                            ),
                    )
                    .child(
                        Button::new(SharedString::from(format!("nodes-goto-chain-{cid_val}")))
                            .xsmall()
                            .ghost()
                            .label(tr(lang, "查看链式编排", "View Chains"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.store.active_page = ActivePage::Chains;
                                cx.notify();
                            })),
                    ),
            );
        }
        _ => {}
    }

    if store.bundle.nodes.is_empty() {
        nodes_container = nodes_container.child(empty_state_row(
            tr(
                lang,
                "暂无节点。可在上方粘贴分享链接 / 订阅链接导入，或点击右上角「+ 新建节点」（⌘N）创建",
                "No nodes yet. Paste share links or subscription URLs above, or press Cmd+N to create one.",
            ),
            cx,
        ));
    } else if filtered_indices.is_empty() {
        nodes_container = nodes_container.child(empty_state_row(
            tr(
                lang,
                "没有匹配当前筛选条件的节点",
                "No nodes match current filter",
            ),
            cx,
        ));
    } else {
        let match_count = filtered_indices.len();
        let viewport_h = window.viewport_size().height;
        let max_list_h = if store.qr_preview.is_some() || store.vps_preview.is_some() {
            px(420.)
        } else {
            (viewport_h - px(348.)).max(px(290.))
        };
        let list_h = px(NODE_ROW_HEIGHT * match_count as f32).min(max_list_h);
        let scroll_handle = app.nodes_scroll_handle.clone();
        let indices_for_list = filtered_indices.clone();

        nodes_container = nodes_container.child(
            div()
                .relative()
                .w_full()
                .h(list_h)
                .child(
                    uniform_list(
                        "nodes-virtual-list",
                        match_count,
                        cx.processor(move |this, range: Range<usize>, _, cx| {
                            let theme = cx.theme().clone();
                            let lang = this.store.ui_lang;
                            let mask_hosts = this.store.bundle.runtime.privacy_mask_hosts;
                            let running_outbound = this.store.effective_default_outbound();
                            let configured_outbound =
                                this.store.bundle.runtime.default_outbound.clone();
                            let is_running_state =
                                this.store.service_status.state == ProxyRunState::Running;
                            let out_of_sync = is_running_state
                                && !this.store.reload_in_flight
                                && running_outbound != configured_outbound;
                            let active_group_leaf_nid = match &running_outbound {
                                OutboundTarget::Group(gid) => {
                                    match this.store.resolve_group_leaf_target(*gid) {
                                        Some(OutboundTarget::Node(nid)) => Some(nid),
                                        _ => None,
                                    }
                                }
                                _ => None,
                            };
                            let app_ent = cx.entity().clone();
                            let mut rows = Vec::with_capacity(range.end - range.start);

                            for row_ix in range {
                                let Some(&node_idx) = indices_for_list.get(row_ix) else {
                                    continue;
                                };
                                let Some(node) = this.store.bundle.nodes.get(node_idx) else {
                                    continue;
                                };
                                let node_id = node.id;
                                let is_running_node =
                                    running_outbound == OutboundTarget::Node(node_id);
                                let is_configured_node =
                                    configured_outbound == OutboundTarget::Node(node_id);
                                let is_group_active = active_group_leaf_nid == Some(node_id);
                                let has_dialer = node.dial_opts.dialer.is_some();
                                let is_sub_disabled = this.store.is_node_in_disabled_sub(node_id);
                                let has_compat_err =
                                    this.store.compat_error_nodes.contains(&node_id);

                                let host_display = if mask_hosts {
                                    format!("{}:{}", mask_host(&node.server), node.port)
                                } else {
                                    format!("{}:{}", node.server, node.port)
                                };

                                let (latency_text, latency_color) =
                                    match (node.probe_cache.http204_ms, node.probe_cache.tcping_ms)
                                    {
                                        (Some(h), _) => (format!("204 / {h} ms"), theme.success),
                                        (None, Some(t)) => (
                                            format!("{t} ms"),
                                            if t < 180 {
                                                theme.success
                                            } else {
                                                theme.warning
                                            },
                                        ),
                                        (None, None) => {
                                            ("—".to_string(), theme.muted_foreground)
                                        }
                                    };

                                let dot_color = if has_compat_err {
                                    theme.danger
                                } else if is_sub_disabled {
                                    theme.warning
                                } else if is_running_node {
                                    theme.success
                                } else if is_group_active {
                                    theme.primary
                                } else if is_configured_node {
                                    theme.warning
                                } else {
                                    theme.border
                                };

                                let node_name = node.name.clone();
                                let badge = node.protocol_kind().short_badge();
                                let src_tag = if node.source_sub_id.is_some() {
                                    tr(lang, "订阅", "Sub")
                                } else {
                                    tr(lang, "独立", "Self")
                                };
                                let group_label = node.group.clone();

                                let ent_for_menu = app_ent.clone();
                                let more_menu = Button::new(SharedString::from(format!(
                                    "node-more-{node_id}"
                                )))
                                .xsmall()
                                .ghost()
                                .compact()
                                .child(btn_icon_muted(
                                    SharedString::from(format!("ico-node-more-{node_id}")),
                                    KubaiIconName::MoreHorizontal,
                                    cx,
                                ))
                                .dropdown_menu(move |menu, _, _| {
                                    let e1 = ent_for_menu.clone();
                                    let e2 = ent_for_menu.clone();
                                    let e3 = ent_for_menu.clone();
                                    let e_qr = ent_for_menu.clone();
                                    let e4 = ent_for_menu.clone();
                                    let e5 = ent_for_menu.clone();
                                    menu.item(PopupMenuItem::new("TCP 延迟测速").on_click(
                                        move |_, _, cx| {
                                            e1.update(cx, |this, cx| {
                                                this.store.trigger_tcping_single(node_id);
                                                cx.notify();
                                            });
                                        },
                                    ))
                                    .item(PopupMenuItem::new("HTTP 204 真连接测速").on_click(
                                        move |_, _, cx| {
                                            e2.update(cx, |this, cx| {
                                                this.store.trigger_url_test(vec![node_id]);
                                                cx.notify();
                                            });
                                        },
                                    ))
                                    .item(PopupMenuItem::separator())
                                    .item(PopupMenuItem::new("显示二维码").on_click(
                                        move |_, _, cx| {
                                            e_qr.update(cx, |this, cx| {
                                                this.store.open_qr_preview(node_id);
                                                cx.notify();
                                            });
                                        },
                                    ))
                                    .item(PopupMenuItem::new("复制分享链接").on_click(
                                        move |_, _, cx| {
                                            let link_opt =
                                                e3.read(cx).store.export_node_share_link(node_id);
                                            if let Some(link) = link_opt {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    link,
                                                ));
                                                e3.update(cx, |this, cx| {
                                                    this.store
                                                        .set_notice("已复制节点分享链接", false);
                                                    cx.notify();
                                                });
                                            }
                                        },
                                    ))
                                    .item(PopupMenuItem::new("导出 VPS 服务端配置").on_click(
                                        move |_, _, cx| {
                                            e4.update(cx, |this, cx| {
                                                this.store.open_vps_export(
                                                    node_id,
                                                    ServerExportTarget::SingBoxJson,
                                                );
                                                cx.notify();
                                            });
                                        },
                                    ))
                                    .item(PopupMenuItem::separator())
                                    .item(PopupMenuItem::new("删除节点").on_click(
                                        move |_, _, cx| {
                                            e5.update(cx, |this, cx| {
                                                this.store.delete_node(node_id);
                                                cx.notify();
                                            });
                                        },
                                    ))
                                });

                                rows.push(
                                    h_flex()
                                        .w_full()
                                        .h(px(NODE_ROW_HEIGHT))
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
                                                .child(live_dot(dot_color))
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
                                                                        .max_w(px(340.))
                                                                        .truncate()
                                                                        .text_sm()
                                                                        .font_medium()
                                                                        .text_color(
                                                                            theme.foreground,
                                                                        )
                                                                        .child(node_name),
                                                                )
                                                                .child(mono_tag(badge, cx))
                                                                .child(mono_tag(src_tag, cx))
                                                                .when(is_sub_disabled, |el| {
                                                                    el.child(status_pill(
                                                                        tr(
                                                                            lang,
                                                                            "订阅已禁用",
                                                                            "Sub Disabled",
                                                                        ),
                                                                        theme.warning,
                                                                    ))
                                                                })
                                                                .when(has_dialer, |el| {
                                                                    el.child(mono_tag(
                                                                        tr(lang, "前置中转", "Dialer"),
                                                                        cx,
                                                                    ))
                                                                })
                                                                .when(
                                                                    out_of_sync && is_running_node,
                                                                    |el| {
                                                                        el.child(status_pill(
                                                                            tr(
                                                                                lang,
                                                                                "实际运行中",
                                                                                "Running",
                                                                            ),
                                                                            theme.success,
                                                                        ))
                                                                    },
                                                                )
                                                                .when(
                                                                    out_of_sync
                                                                        && is_configured_node
                                                                        && !is_running_node,
                                                                    |el| {
                                                                        el.child(status_pill(
                                                                            tr(
                                                                                lang,
                                                                                "待生效",
                                                                                "Pending",
                                                                            ),
                                                                            theme.warning,
                                                                        ))
                                                                    },
                                                                )
                                                                .when(
                                                                    !out_of_sync && is_running_node,
                                                                    |el| {
                                                                        el.child(status_pill(
                                                                            tr(
                                                                                lang,
                                                                                "默认出口",
                                                                                "Default",
                                                                            ),
                                                                            theme.success,
                                                                        ))
                                                                    },
                                                                )
                                                                .when(
                                                                    is_group_active
                                                                        && !is_running_node,
                                                                    |el| {
                                                                        el.child(status_pill(
                                                                            tr(
                                                                                lang,
                                                                                "策略组当前",
                                                                                "Group Active",
                                                                            ),
                                                                            theme.primary,
                                                                        ))
                                                                    },
                                                                )
                                                                .when(has_compat_err, |el| {
                                                                    el.child(status_pill(
                                                                        tr(
                                                                            lang,
                                                                            "内核不兼容",
                                                                            "Incompatible",
                                                                        ),
                                                                        theme.danger,
                                                                    ))
                                                                }),
                                                        )
                                                        .child(
                                                            h_flex()
                                                                .w_full()
                                                                .min_w_0()
                                                                .items_center()
                                                                .gap_2()
                                                                .overflow_hidden()
                                                                .child(
                                                                    div()
                                                                        .max_w(px(280.))
                                                                        .truncate()
                                                                        .font_family(MONO_FONT)
                                                                        .text_xs()
                                                                        .text_color(
                                                                            theme.muted_foreground,
                                                                        )
                                                                        .child(host_display),
                                                                )
                                                                .when(!group_label.is_empty(), |el| {
                                                                    el.child(
                                                                        div()
                                                                            .truncate()
                                                                            .text_xs()
                                                                            .text_color(
                                                                                theme
                                                                                    .muted_foreground,
                                                                            )
                                                                            .child(format!(
                                                                                "/ {group_label}"
                                                                            )),
                                                                    )
                                                                }),
                                                        ),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .flex_shrink_0()
                                                .items_center()
                                                .gap_1p5()
                                                .child(
                                                    div()
                                                        .w(px(92.))
                                                        .font_family(MONO_FONT)
                                                        .text_xs()
                                                        .text_right()
                                                        .text_color(latency_color)
                                                        .mr_1()
                                                        .child(latency_text),
                                                )
                                                .when(!is_running_node && !is_sub_disabled, |el| {
                                                    el.child(
                                                        Button::new(SharedString::from(format!(
                                                            "node-default-{node_id}"
                                                        )))
                                                        .xsmall()
                                                        .ghost()
                                                        .child(btn_icon_muted(
                                                            SharedString::from(format!(
                                                                "ico-node-def-{node_id}"
                                                            )),
                                                            KubaiIconName::CircleCheck,
                                                            cx,
                                                        ))
                                                        .child(tr(lang, "设为默认", "Set Default"))
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                this.store.set_default_outbound(
                                                                    OutboundTarget::Node(node_id),
                                                                );
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .with_kubai_hover(),
                                                    )
                                                })
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "node-edit-{node_id}"
                                                    )))
                                                    .xsmall()
                                                    .ghost()
                                                    .child(btn_icon_muted(
                                                        SharedString::from(format!(
                                                            "ico-node-edit-{node_id}"
                                                        )),
                                                        KubaiIconName::Pencil,
                                                        cx,
                                                    ))
                                                    .child(tr(lang, "编辑", "Edit"))
                                                    .on_click(cx.listener(
                                                        move |this, _, window, cx| {
                                                            if let Some(target) = this
                                                                .store
                                                                .bundle
                                                                .nodes
                                                                .iter()
                                                                .find(|n| n.id == node_id)
                                                                .cloned()
                                                            {
                                                                this.node_editor =
                                                                    Some(NodeEditorState::open_edit(
                                                                        &target, window, cx,
                                                                    ));
                                                                cx.notify();
                                                            }
                                                        },
                                                    ))
                                                    .with_kubai_hover(),
                                                )
                                                .child(more_menu.with_kubai_hover()),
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

    // Inline QR Code Share Card when `store.qr_preview` is active
    if let Some((_qr_node_id, qr_name, qr_link, svg_bytes)) = &store.qr_preview {
        let link_for_copy = qr_link.clone();
        let qr_link_display = if store.bundle.runtime.privacy_mask_hosts {
            tr(
                lang,
                "••••••••（隐私遮罩已开启，请扫码或点击「复制分享链接」）",
                "•••••••• (Privacy mask active — scan QR or click Copy Link)",
            )
            .to_string()
        } else {
            qr_link.clone()
        };
        let qr_title = match lang {
            crate::i18n::UiLang::ZhCn => format!("节点分享二维码 · {qr_name}"),
            crate::i18n::UiLang::EnUs => format!("Share QR Code · {qr_name}"),
        };
        let qr_card = surface_card(cx).child(
            h_flex()
                .w_full()
                .min_w_0()
                .flex_wrap()
                .items_center()
                .gap_5()
                .child(
                    div()
                        .p_3()
                        .rounded_lg()
                        .bg(white())
                        .border_1()
                        .border_color(theme.border.opacity(0.6))
                        .text_color(black())
                        .child(
                            Icon::default()
                                .data(svg_bytes)
                                .size(px(184.))
                                .text_color(black()),
                        ),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(240.))
                        .gap_3()
                        .child(
                            h_flex()
                                .w_full()
                                .justify_between()
                                .items_center()
                                .gap_2()
                                .child(
                                    h_flex()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            KubaiIcon::new("ico-qr-card-hdr", KubaiIconName::QrCode)
                                                .size(px(16.))
                                                .color(theme.primary)
                                                .surface(theme.background),
                                        )
                                        .child(section_heading(
                                            qr_title,
                                            tr(
                                                lang,
                                                "使用移动端代理客户端扫描二维码即可导入该节点（离线生成，零网络请求）",
                                                "Scan with a mobile client to import this node (100% offline SVG)",
                                            ),
                                            cx,
                                        ))
                                        .with_kubai_hover(),
                                )
                                .child(
                                    h_flex()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            Button::new("qr-save-svg")
                                                .xsmall()
                                                .outline()
                                                .child(btn_icon(
                                                    "ico-qr-save-svg",
                                                    KubaiIconName::Download,
                                                    cx,
                                                ))
                                                .child(tr(lang, "导出 SVG", "Save SVG"))
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.store.export_qr_svg_to_file();
                                                    cx.notify();
                                                }))
                                                .with_kubai_hover(),
                                        )
                                        .child(
                                            Button::new("qr-copy-share-link")
                                                .xsmall()
                                                .outline()
                                                .child(btn_icon(
                                                    "ico-qr-copy",
                                                    KubaiIconName::Copy,
                                                    cx,
                                                ))
                                                .child(tr(lang, "复制分享链接", "Copy Link"))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    cx.write_to_clipboard(
                                                        ClipboardItem::new_string(
                                                            link_for_copy.clone(),
                                                        ),
                                                    );
                                                    let msg = tr(
                                                        this.store.ui_lang,
                                                        "已复制节点分享链接",
                                                        "Copied node share link",
                                                    );
                                                    this.store.set_notice(msg, false);
                                                    cx.notify();
                                                }))
                                                .with_kubai_hover(),
                                        )
                                        .child(
                                            Button::new("qr-close-preview")
                                                .xsmall()
                                                .ghost()
                                                .child(btn_icon_muted(
                                                    "ico-qr-close",
                                                    KubaiIconName::CircleX,
                                                    cx,
                                                ))
                                                .child(tr(lang, "关闭", "Close"))
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.store.qr_preview = None;
                                                    cx.notify();
                                                }))
                                                .with_kubai_hover(),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .w_full()
                                .min_w_0()
                                .p_3()
                                .rounded_md()
                                .bg(theme.background)
                                .border_1()
                                .border_color(theme.border.opacity(0.75))
                                .font_family(MONO_FONT)
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(qr_link_display),
                        ),
                ),
        );
        root = root.child(qr_card);
    }

    root = root.child(nodes_container);

    // 3. VPS Server Config Reverse Export Panel with Segmented TabBar & Default Key Masking
    if let Some((node_id, bundle)) = &store.vps_preview {
        let export_node_id = *node_id;
        let current_target = bundle.target;
        let raw_config_text = bundle.server_config.clone();
        let mask_secrets = store.vps_mask_secrets;
        let displayed_config = if mask_secrets {
            crate::store::mask_sensitive_config_preview(&raw_config_text)
        } else {
            raw_config_text.clone()
        };
        let fw_cmds = bundle.firewall_commands.join("\n");
        let docker_text = bundle.docker_compose.clone();
        let warnings = bundle.warnings.clone();
        let kp_notice = bundle
            .generated_reality_keypair
            .as_ref()
            .map(|kp| match lang {
                crate::i18n::UiLang::ZhCn => {
                    format!("已生成新 Reality 密钥对 · PublicKey: {}", kp.public_key)
                }
                crate::i18n::UiLang::EnUs => {
                    format!("Generated Reality keypair · PublicKey: {}", kp.public_key)
                }
            });

        let targets = [
            (ServerExportTarget::SingBoxJson, "sing-box"),
            (ServerExportTarget::XrayJson, "Xray"),
            (ServerExportTarget::Hysteria2Yaml, "Hysteria2"),
        ];
        let selected_target_idx = targets
            .iter()
            .position(|(t, _)| *t == current_target)
            .unwrap_or(0);

        let vps_hdr_title = match lang {
            crate::i18n::UiLang::ZhCn => format!("服务端部署配置 · {}", bundle.filename),
            crate::i18n::UiLang::EnUs => format!("VPS Server Config · {}", bundle.filename),
        };

        let preview = surface_card(cx)
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .flex_wrap()
                    .justify_between()
                    .items_center()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                KubaiIcon::new("ico-vps-hdr", KubaiIconName::FileCode)
                                    .size(px(16.))
                                    .color(theme.primary)
                                    .surface(theme.background),
                            )
                            .child(section_heading(
                                vps_hdr_title,
                                tr(
                                    lang,
                                    "默认已对私钥与口令脱敏预览；点击「导出到本地文件」或「复制配置」获取完整部署配置",
                                    "Private keys are masked in preview by default; use Save File or Copy Config for deployment",
                                ),
                                cx,
                            ))
                            .with_kubai_hover(),
                    )
                    .child(
                        h_flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(
                                TabBar::new("vps-export-tabs")
                                    .segmented()
                                    .xsmall()
                                    .selected_index(selected_target_idx)
                                    .on_click(cx.listener(move |this, idx: &usize, _, cx| {
                                        if let Some((target, _)) = targets.get(*idx) {
                                            this.store.open_vps_export(export_node_id, *target);
                                            cx.notify();
                                        }
                                    }))
                                    .children(
                                        targets
                                            .into_iter()
                                            .map(|(_, label)| Tab::new().label(label)),
                                    ),
                            )
                            .child(
                                Button::new("vps-toggle-mask")
                                    .xsmall()
                                    .ghost()
                                    .child(btn_icon_muted(
                                        "ico-vps-mask",
                                        KubaiIconName::Shield,
                                        cx,
                                    ))
                                    .child(if mask_secrets {
                                        tr(lang, "显示明文密钥", "Show Secrets")
                                    } else {
                                        tr(lang, "隐藏敏感密钥", "Mask Secrets")
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.store.toggle_vps_mask_secrets();
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            )
                            .child(
                                Button::new("vps-export-file")
                                    .xsmall()
                                    .outline()
                                    .child(btn_icon(
                                        "ico-vps-save-file",
                                        KubaiIconName::Download,
                                        cx,
                                    ))
                                    .child(tr(lang, "导出到本地文件", "Save File"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.store.export_vps_config_to_file();
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            )
                            .child(
                                Button::new("vps-copy-cfg")
                                    .xsmall()
                                    .outline()
                                    .child(btn_icon("ico-vps-copy-cfg", KubaiIconName::Copy, cx))
                                    .child(tr(lang, "复制配置", "Copy Config"))
                                    .on_click(cx.listener({
                                        let copy_text = raw_config_text.clone();
                                        move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                copy_text.clone(),
                                            ));
                                            let msg = tr(
                                                this.store.ui_lang,
                                                "已复制完整服务端配置",
                                                "Copied full server configuration",
                                            );
                                            this.store.set_notice(msg, false);
                                            cx.notify();
                                        }
                                    }))
                                    .with_kubai_hover(),
                            )
                            .child(
                                Button::new("vps-copy-docker")
                                    .xsmall()
                                    .ghost()
                                    .child(btn_icon_muted(
                                        "ico-vps-copy-docker",
                                        KubaiIconName::Terminal,
                                        cx,
                                    ))
                                    .child("Docker Compose")
                                    .on_click(cx.listener({
                                        let copy_text = docker_text.clone();
                                        move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                copy_text.clone(),
                                            ));
                                            let msg = tr(
                                                this.store.ui_lang,
                                                "已复制 Docker Compose 模板",
                                                "Copied Docker Compose template",
                                            );
                                            this.store.set_notice(msg, false);
                                            cx.notify();
                                        }
                                    }))
                                    .with_kubai_hover(),
                            )
                            .child(
                                Button::new("vps-close")
                                    .xsmall()
                                    .ghost()
                                    .child(btn_icon_muted(
                                        "ico-vps-close",
                                        KubaiIconName::CircleX,
                                        cx,
                                    ))
                                    .child(tr(lang, "关闭", "Close"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.store.vps_preview = None;
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            ),
                    ),
            )
            .when_some(kp_notice, |el, text| {
                el.child(alert_banner(text, theme.warning, cx))
            })
            .children(
                warnings
                    .into_iter()
                    .map(|w| alert_banner(w, theme.warning, cx)),
            )
            .child(
                div()
                    .id("vps-config-scroll")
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
                    .child(displayed_config),
            )
            .when(!fw_cmds.is_empty(), |el| {
                el.child(
                    v_flex()
                        .w_full()
                        .min_w_0()
                        .gap_1()
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(lang, "防火墙放行参考", "Firewall Reference")),
                        )
                        .child(
                            div()
                                .w_full()
                                .min_w_0()
                                .overflow_x_hidden()
                                .px_3()
                                .py_2()
                                .rounded_md()
                                .bg(theme.background)
                                .border_1()
                                .border_color(theme.border.opacity(0.75))
                                .font_family(MONO_FONT)
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(fw_cmds),
                        ),
                )
            });

        root = root.child(preview);
    }

    root
}
