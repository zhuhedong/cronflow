use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;

use chrono::{Local, TimeZone};
use coreflow_adapter::is_node_compatible_with_core;
use coreflow_ir::{ChainId, GroupId, NodeId, OutboundTarget, ProxyGroupKind};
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
use crate::i18n::{UiLang, import_mode_label, proxy_group_kind_label, tr};
use crate::kubai::{KubaiHoverExt as _, KubaiIconName};
use crate::store::{AppStore, format_bytes};
use crate::views::{
    MONO_FONT, btn_icon_muted, btn_icon_primary, empty_state_row, list_container, list_row,
    live_dot, mono_tag, section_bar_with_icon, status_pill,
};

const GROUP_PICKER_COLS: usize = 3;
const GROUP_PICKER_ROW_HEIGHT: f32 = 34.0;
const SAVED_GROUP_ROW_HEIGHT: f32 = 64.0;

pub fn render_subscriptions_subview(
    app: &CoreFlowApp,
    cx: &mut Context<CoreFlowApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;
    let app_entity = cx.entity().clone();

    let active_substore_sid = store
        .selected_substore_sub_id
        .filter(|sid| store.bundle.subscriptions.iter().any(|s| s.id == *sid))
        .or_else(|| store.bundle.subscriptions.first().map(|s| s.id));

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
                let is_substore_target = active_substore_sid == Some(sid);
                let used = sub.upload_bytes.saturating_add(sub.download_bytes);
                let ratio = sub
                    .total_bytes
                    .filter(|&t| t > 0)
                    .map(|tot| (used as f64 / tot as f64).clamp(0.0, 1.0));

                let expire_str = match sub.expire_unix {
                    Some(ts) if ts > 0 => Local
                        .timestamp_opt(ts, 0)
                        .single()
                        .map(|dt| match lang {
                            UiLang::ZhCn => format!("到期 {}", dt.format("%Y-%m-%d")),
                            UiLang::EnUs => format!("Exp {}", dt.format("%Y-%m-%d")),
                        })
                        .unwrap_or_else(|| tr(lang, "不限时", "No Expiry").to_string()),
                    _ => tr(lang, "不限时", "No Expiry").to_string(),
                };

                let quota_text = match sub.total_bytes.filter(|&t| t > 0) {
                    Some(tot) => match lang {
                        UiLang::ZhCn => format!(
                            "已用 {} / 总计 {} · {}",
                            format_bytes(used),
                            format_bytes(tot),
                            expire_str
                        ),
                        UiLang::EnUs => format!(
                            "Used {} / {} · {}",
                            format_bytes(used),
                            format_bytes(tot),
                            expire_str
                        ),
                    },
                    None => match lang {
                        UiLang::ZhCn => format!("已用 {} · {}", format_bytes(used), expire_str),
                        UiLang::EnUs => format!("Used {} · {}", format_bytes(used), expire_str),
                    },
                };

                let updated_label = sub
                    .updated_at
                    .map(|dt| match lang {
                        UiLang::ZhCn => {
                            format!("更新于 {}", dt.with_timezone(&Local).format("%m-%d %H:%M"))
                        }
                        UiLang::EnUs => {
                            format!("Updated {}", dt.with_timezone(&Local).format("%m-%d %H:%M"))
                        }
                    })
                    .unwrap_or_else(|| tr(lang, "等待拉取", "Pending").to_string());

                let interval_label = if sub.update_interval_mins == 0 {
                    tr(lang, "手动更新", "Manual").to_string()
                } else {
                    match lang {
                        UiLang::ZhCn => format!("每 {}h", sub.update_interval_mins / 60),
                        UiLang::EnUs => format!("Every {}h", sub.update_interval_mins / 60),
                    }
                };
                let ua_short = sub
                    .user_agent
                    .split(['/', ' '])
                    .next()
                    .unwrap_or("UA")
                    .to_string();

                let bar_color = match ratio {
                    Some(r) if r > 0.9 => theme.danger,
                    Some(r) if r > 0.75 => theme.warning,
                    _ => theme.primary,
                };

                let ent_del = app_entity.clone();
                let del_all_lbl = tr(
                    lang,
                    "删除订阅并清理所属节点",
                    "Delete Subscription & Nodes",
                );
                let del_keep_lbl = tr(
                    lang,
                    "仅删除订阅记录（保留节点）",
                    "Delete Record Only (Keep Nodes)",
                );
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
                        menu.item(PopupMenuItem::new(del_all_lbl).on_click(move |_, _, cx| {
                            e1.update(cx, |this, cx| {
                                this.store.delete_subscription(sid, true);
                                cx.notify();
                            });
                        }))
                        .item(PopupMenuItem::new(del_keep_lbl).on_click(move |_, _, cx| {
                            e2.update(cx, |this, cx| {
                                this.store.delete_subscription(sid, false);
                                cx.notify();
                            });
                        }))
                    });

                let substore_btn = Button::new(SharedString::from(format!("sub-pipe-{sid}")))
                    .xsmall()
                    .label(if is_substore_target {
                        tr(lang, "✓ 清洗目标", "✓ Pipeline")
                    } else {
                        tr(lang, "清洗配置", "Pipeline")
                    })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if let Some(pipe) = this.store.select_substore_subscription(sid) {
                            this.substore_include_input
                                .update(cx, |s, cx| s.set_value(pipe.include_regex, window, cx));
                            this.substore_exclude_input
                                .update(cx, |s, cx| s.set_value(pipe.exclude_regex, window, cx));
                            this.substore_rename_from_input
                                .update(cx, |s, cx| s.set_value(pipe.rename_pattern, window, cx));
                            this.substore_rename_to_input.update(cx, |s, cx| {
                                s.set_value(pipe.rename_replacement, window, cx)
                            });
                            this.substore_prefix_input
                                .update(cx, |s, cx| s.set_value(pipe.name_prefix, window, cx));
                            this.substore_suffix_input
                                .update(cx, |s, cx| s.set_value(pipe.name_suffix, window, cx));
                        }
                        cx.notify();
                    }));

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
                                            .when(!sub.enabled, |el| {
                                                el.child(status_pill(
                                                    tr(lang, "已禁用", "Disabled"),
                                                    theme.warning,
                                                ))
                                            })
                                            .child(mono_tag(
                                                match lang {
                                                    UiLang::ZhCn => {
                                                        format!("{} 节点", sub.node_ids.len())
                                                    }
                                                    UiLang::EnUs => {
                                                        format!("{} nodes", sub.node_ids.len())
                                                    }
                                                },
                                                cx,
                                            ))
                                            .when(!sub.group_ids.is_empty(), |el| {
                                                el.child(mono_tag(
                                                    match lang {
                                                        UiLang::ZhCn => format!(
                                                            "{} 策略组",
                                                            sub.group_ids.len()
                                                        ),
                                                        UiLang::EnUs => format!(
                                                            "{} groups",
                                                            sub.group_ids.len()
                                                        ),
                                                    },
                                                    cx,
                                                ))
                                            })
                                            .when(!sub.rule_ids.is_empty(), |el| {
                                                el.child(mono_tag(
                                                    match lang {
                                                        UiLang::ZhCn => {
                                                            format!("{} 规则", sub.rule_ids.len())
                                                        }
                                                        UiLang::EnUs => {
                                                            format!("{} rules", sub.rule_ids.len())
                                                        }
                                                    },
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
                                Switch::new(SharedString::from(format!("sub-enabled-{sid}")))
                                    .checked(sub.enabled)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.toggle_subscription_enabled(sid);
                                        cx.notify();
                                    })),
                            )
                            .child(if is_substore_target {
                                substore_btn.primary()
                            } else {
                                substore_btn.outline()
                            })
                            .child(
                                Button::new(SharedString::from(format!("sub-interval-{sid}")))
                                    .xsmall()
                                    .outline()
                                    .label(interval_label)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.cycle_subscription_interval(sid);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new(SharedString::from(format!("sub-ua-{sid}")))
                                    .xsmall()
                                    .outline()
                                    .label(format!("UA:{ua_short}"))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.store.cycle_subscription_user_agent(sid);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new(SharedString::from(format!("sub-mode-{sid}")))
                                    .xsmall()
                                    .outline()
                                    .label(import_mode_label(lang, sub.import_mode))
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
                                        this.store.set_notice(
                                            tr(
                                                this.store.ui_lang,
                                                "已复制订阅地址",
                                                "Copied subscription URL",
                                            ),
                                            false,
                                        );
                                        cx.notify();
                                    }))
                                    .with_kubai_hover(),
                            )
                            .child(delete_menu.with_kubai_hover()),
                    )
            },
        ));
    }

    let target_sub_name = active_substore_sid
        .and_then(|sid| store.bundle.subscriptions.iter().find(|s| s.id == sid))
        .map(|s| s.name.clone())
        .unwrap_or_else(|| tr(lang, "未选择远程订阅", "No Subscription Selected").to_string());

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
                                .child(tr(lang, "作用目标订阅", "Target Subscription")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "仅清洗所选订阅所属节点，绝不改动手动自建节点或其他订阅",
                                    "Applies strictly to the selected subscription's nodes; standalone nodes stay untouched",
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(260.))
                        .flex_wrap()
                        .items_center()
                        .gap_1p5()
                        .when(store.bundle.subscriptions.is_empty(), |el| {
                            el.child(status_pill(target_sub_name.clone(), theme.muted_foreground))
                        })
                        .children(store.bundle.subscriptions.iter().map(|sub| {
                            let sid = sub.id;
                            let picked = active_substore_sid == Some(sid);
                            let btn = Button::new(SharedString::from(format!(
                                "substore-target-chip-{sid}"
                            )))
                            .xsmall()
                            .label(if picked {
                                format!("✓ {}", sub.name)
                            } else {
                                sub.name.clone()
                            })
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if let Some(pipe) = this.store.select_substore_subscription(sid) {
                                    this.substore_include_input.update(cx, |s, cx| {
                                        s.set_value(pipe.include_regex, window, cx)
                                    });
                                    this.substore_exclude_input.update(cx, |s, cx| {
                                        s.set_value(pipe.exclude_regex, window, cx)
                                    });
                                    this.substore_rename_from_input.update(cx, |s, cx| {
                                        s.set_value(pipe.rename_pattern, window, cx)
                                    });
                                    this.substore_rename_to_input.update(cx, |s, cx| {
                                        s.set_value(pipe.rename_replacement, window, cx)
                                    });
                                    this.substore_prefix_input.update(cx, |s, cx| {
                                        s.set_value(pipe.name_prefix, window, cx)
                                    });
                                    this.substore_suffix_input.update(cx, |s, cx| {
                                        s.set_value(pipe.name_suffix, window, cx)
                                    });
                                }
                                cx.notify();
                            }));
                            if picked { btn.primary() } else { btn.outline() }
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
                                .child(tr(
                                    lang,
                                    "正则节点筛选（保留 / 剔除）",
                                    "Regex Filter (Include / Exclude)",
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "自动过滤套餐到期提示、高倍率与冷门地区节点",
                                    "Strip quota notices, high-multiplier hops, and unwanted regions",
                                )),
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
            list_row(2, cx)
                .child(
                    v_flex()
                        .w(px(230.))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_medium()
                                .text_color(theme.foreground)
                                .child(tr(lang, "正则批量重命名", "Regex Batch Rename")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "清理机场广告标签，支持正则捕获组替换（如 $1）",
                                    "Clean provider tags using regex capture groups (e.g. $1)",
                                )),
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
                                .child(tr(
                                    lang,
                                    "统一前缀与后缀注入",
                                    "Name Prefix & Suffix",
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(
                                    lang,
                                    "在多机场并存时快速区分线路来源与专线标识",
                                    "Tag nodes with provider prefixes or line suffixes",
                                )),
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
                                .child(Input::new(&app.substore_prefix_input)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(180.))
                                .child(Input::new(&app.substore_suffix_input)),
                        ),
                ),
        )
        .child(
            list_row(4, cx)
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
                                .label(tr(
                                    lang,
                                    "自动识别 26 国/地区并注入旗帜 Emoji",
                                    "Auto-inject 26 Region Flag Emojis",
                                ))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.substore_auto_flag = !this.store.substore_auto_flag;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Switch::new("substore-dedup")
                                .checked(store.substore_dedup)
                                .label(tr(
                                    lang,
                                    "按服务器地址与协议自动去重",
                                    "Deduplicate by Endpoint & Protocol",
                                ))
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
                        .child(tr(lang, "应用并清洗当前订阅", "Apply to Subscription"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            let inc = this.substore_include_input.read(cx).value().to_string();
                            let exc = this.substore_exclude_input.read(cx).value().to_string();
                            let rf = this.substore_rename_from_input.read(cx).value().to_string();
                            let rt = this.substore_rename_to_input.read(cx).value().to_string();
                            let pfx = this.substore_prefix_input.read(cx).value().to_string();
                            let sfx = this.substore_suffix_input.read(cx).value().to_string();
                            this.store
                                .apply_substore_to_pool(&inc, &exc, &rf, &rt, &pfx, &sfx);
                            cx.notify();
                        }))
                        .with_kubai_hover(),
                ),
        );

    v_flex().w_full().min_w_0().gap_5().child(container).child(
        v_flex()
            .w_full()
            .min_w_0()
            .gap_2p5()
            .child(section_bar_with_icon(
                "sec-ico-substore",
                KubaiIconName::Filter,
                tr(
                    lang,
                    "Sub-Store 节点清洗与重命名流水线（按订阅独立保存）",
                    "Sub-Store Node Transform Pipeline (Per-Subscription)",
                ),
                Some(SharedString::from(target_sub_name)),
                None,
                cx,
            ))
            .child(substore_panel),
    )
}

pub fn render_groups_subview(app: &CoreFlowApp, cx: &mut Context<CoreFlowApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;
    let editing_gid = store.editing_group_id;

    let kind_choices: [ProxyGroupKind; 5] = [
        ProxyGroupKind::UrlTest,
        ProxyGroupKind::Smart,
        ProxyGroupKind::Fallback,
        ProxyGroupKind::LoadBalance,
        ProxyGroupKind::Select,
    ];
    let selected_kind_idx = kind_choices
        .iter()
        .position(|k| *k == store.selected_group_kind)
        .unwrap_or(0);

    let needs_health_check = store.selected_group_kind != ProxyGroupKind::Select;
    let needs_tolerance = matches!(
        store.selected_group_kind,
        ProxyGroupKind::UrlTest | ProxyGroupKind::Smart
    );
    let is_load_balance = store.selected_group_kind == ProxyGroupKind::LoadBalance;
    let cur_lb_strategy = store
        .selected_group_lb_strategy
        .as_deref()
        .unwrap_or("consistent-hashing");
    let lb_is_rr = cur_lb_strategy == "round-robin";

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
                                    if let Some(&kind) = kind_choices.get(*idx) {
                                        this.store.selected_group_kind = kind;
                                        cx.notify();
                                    }
                                }))
                                .children(kind_choices.into_iter().map(|kind| {
                                    Tab::new().label(proxy_group_kind_label(lang, kind))
                                })),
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
                                        let exclude_re = this
                                            .group_exclude_regex_input
                                            .read(cx)
                                            .value()
                                            .to_string();
                                        this.store
                                            .select_filtered_group_members(&filter_re, &exclude_re);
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
                        .when(editing_gid.is_some(), |el| {
                            el.child(
                                Button::new("group-cancel-edit-btn")
                                    .small()
                                    .outline()
                                    .label(tr(lang, "取消编辑", "Cancel"))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.store.cancel_edit_proxy_group();
                                        this.group_name_input
                                            .update(cx, |s, cx| s.set_value("", window, cx));
                                        this.group_filter_regex_input
                                            .update(cx, |s, cx| s.set_value("", window, cx));
                                        this.group_exclude_regex_input
                                            .update(cx, |s, cx| s.set_value("", window, cx));
                                        this.group_test_url_input.update(cx, |s, cx| {
                                            s.set_value(
                                                "https://www.gstatic.com/generate_204",
                                                window,
                                                cx,
                                            )
                                        });
                                        this.group_interval_input
                                            .update(cx, |s, cx| s.set_value("300", window, cx));
                                        this.group_tolerance_input
                                            .update(cx, |s, cx| s.set_value("50", window, cx));
                                        cx.notify();
                                    })),
                            )
                        })
                        .child(
                            Button::new("group-create-btn")
                                .small()
                                .primary()
                                .child(btn_icon_primary(
                                    "ico-grp-create",
                                    if editing_gid.is_some() {
                                        KubaiIconName::Save
                                    } else {
                                        KubaiIconName::CirclePlus
                                    },
                                    cx,
                                ))
                                .child(if editing_gid.is_some() {
                                    tr(lang, "保存策略组", "Save Group")
                                } else {
                                    tr(lang, "创建策略组", "Create Group")
                                })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let name = this.group_name_input.read(cx).value().to_string();
                                    let filter_re =
                                        this.group_filter_regex_input.read(cx).value().to_string();
                                    let exclude_re =
                                        this.group_exclude_regex_input.read(cx).value().to_string();
                                    let test_url =
                                        this.group_test_url_input.read(cx).value().to_string();
                                    let interval =
                                        this.group_interval_input.read(cx).value().to_string();
                                    let tolerance =
                                        this.group_tolerance_input.read(cx).value().to_string();
                                    if this.store.save_proxy_group_full(
                                        &name,
                                        &filter_re,
                                        &exclude_re,
                                        &test_url,
                                        &interval,
                                        &tolerance,
                                    ) {
                                        this.group_name_input
                                            .update(cx, |s, cx| s.set_value("", window, cx));
                                        this.group_filter_regex_input
                                            .update(cx, |s, cx| s.set_value("", window, cx));
                                        this.group_exclude_regex_input
                                            .update(cx, |s, cx| s.set_value("", window, cx));
                                        this.group_test_url_input.update(cx, |s, cx| {
                                            s.set_value(
                                                "https://www.gstatic.com/generate_204",
                                                window,
                                                cx,
                                            )
                                        });
                                        this.group_interval_input
                                            .update(cx, |s, cx| s.set_value("300", window, cx));
                                        this.group_tolerance_input
                                            .update(cx, |s, cx| s.set_value("50", window, cx));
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
                        .flex_wrap()
                        .items_center()
                        .gap_2p5()
                        .child(
                            div()
                                .w(px(230.))
                                .child(Input::new(&app.group_filter_regex_input)),
                        )
                        .child(
                            div()
                                .w(px(230.))
                                .child(Input::new(&app.group_exclude_regex_input)),
                        )
                        .child(
                            Switch::new("group-include-all-switch")
                                .checked(store.selected_group_include_all)
                                .label(tr(lang, "动态包含全部节点", "Include All Nodes"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.selected_group_include_all =
                                        !this.store.selected_group_include_all;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Switch::new("group-include-direct-switch")
                                .checked(store.selected_group_include_direct)
                                .label(tr(lang, "包含 DIRECT", "Include DIRECT"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.selected_group_include_direct =
                                        !this.store.selected_group_include_direct;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Switch::new("group-include-reject-switch")
                                .checked(store.selected_group_include_reject)
                                .label(tr(lang, "包含 REJECT", "Include REJECT"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.selected_group_include_reject =
                                        !this.store.selected_group_include_reject;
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
                            .child(div().text_xs().text_color(theme.muted_foreground).child(tr(
                                lang,
                                "嵌套子策略组:",
                                "Sub-Groups:",
                            )))
                            .children(
                                store
                                    .bundle
                                    .proxy_groups
                                    .iter()
                                    .filter(|sg| {
                                        editing_gid != Some(sg.id)
                                            && !store.is_group_in_disabled_sub(sg.id)
                                    })
                                    .map(|sg| {
                                        let sgid = sg.id;
                                        let picked = store.selected_group_subgroups.contains(&sgid);
                                        let label = if picked {
                                            format!("✓ [{}] {}", tr(lang, "组", "Grp"), sg.name)
                                        } else {
                                            format!("+ [{}] {}", tr(lang, "组", "Grp"), sg.name)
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
                                    }),
                            ),
                    )
                }),
        )
        .when(needs_health_check, |el| {
            el.child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .flex_wrap()
                    .items_center()
                    .gap_2p5()
                    .px_4()
                    .py_2()
                    .bg(theme.background.opacity(0.15))
                    .border_b_1()
                    .border_color(theme.border.opacity(0.45))
                    .child(div().text_xs().text_color(theme.muted_foreground).child(tr(
                        lang,
                        "探测 URL:",
                        "Probe URL:",
                    )))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(220.))
                            .max_w(px(360.))
                            .child(Input::new(&app.group_test_url_input)),
                    )
                    .child(div().text_xs().text_color(theme.muted_foreground).child(tr(
                        lang,
                        "间隔(秒):",
                        "Interval(s):",
                    )))
                    .child(
                        div()
                            .w(px(86.))
                            .child(Input::new(&app.group_interval_input)),
                    )
                    .when(needs_tolerance, |row| {
                        row.child(div().text_xs().text_color(theme.muted_foreground).child(tr(
                            lang,
                            "切换容差(ms):",
                            "Tolerance(ms):",
                        )))
                        .child(
                            div()
                                .w(px(82.))
                                .child(Input::new(&app.group_tolerance_input)),
                        )
                    })
                    .when(is_load_balance, |row| {
                        let lb_btn = Button::new("group-lb-strategy-btn")
                            .xsmall()
                            .outline()
                            .label(if lb_is_rr {
                                tr(lang, "调度: 轮询 (Round-Robin)", "Strategy: Round-Robin")
                            } else {
                                tr(
                                    lang,
                                    "调度: 一致性哈希 (Consistent-Hash)",
                                    "Strategy: Consistent-Hash",
                                )
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                let next = match this.store.selected_group_lb_strategy.as_deref() {
                                    Some("round-robin") => "consistent-hashing",
                                    _ => "round-robin",
                                };
                                this.store.selected_group_lb_strategy = Some(next.to_string());
                                cx.notify();
                            }));
                        row.child(lb_btn)
                    }),
            )
        })
        .child(if store.bundle.nodes.is_empty() {
            div()
                .w_full()
                .px_4()
                .py_3()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(tr(
                    lang,
                    "请先在「节点列表」或「机场订阅」中导入节点后再组建策略组",
                    "Import nodes in Nodes or Subscriptions before creating policy groups.",
                ))
                .into_any_element()
        } else {
            let filter_raw = app
                .group_filter_regex_input
                .read(cx)
                .value()
                .trim()
                .to_string();
            let exclude_raw = app
                .group_exclude_regex_input
                .read(cx)
                .value()
                .trim()
                .to_string();
            let regex_err =
                AppStore::validate_group_regex_pair(&filter_raw, &exclude_raw, lang).err();
            if let Some(err_msg) = regex_err {
                div()
                    .w_full()
                    .px_4()
                    .py_3()
                    .text_xs()
                    .text_color(theme.danger)
                    .child(err_msg)
                    .into_any_element()
            } else {
                let matching_indices: Rc<Vec<usize>> =
                    Rc::new(if filter_raw.is_empty() && exclude_raw.is_empty() {
                        store
                            .bundle
                            .nodes
                            .iter()
                            .enumerate()
                            .filter(|(_, n)| !store.is_node_in_disabled_sub(n.id))
                            .map(|(i, _)| i)
                            .collect()
                    } else {
                        let matched_ids: HashSet<NodeId> = store
                            .preview_group_regex_matches(&filter_raw, &exclude_raw)
                            .into_iter()
                            .collect();
                        store
                            .bundle
                            .nodes
                            .iter()
                            .enumerate()
                            .filter(|(_, n)| matched_ids.contains(&n.id))
                            .map(|(i, _)| i)
                            .collect()
                    });

                if matching_indices.is_empty() {
                    div()
                        .w_full()
                        .px_4()
                        .py_3()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(tr(
                            lang,
                            "当前筛选/排除正则未匹配到任何节点",
                            "No nodes match the current filter/exclude regex",
                        ))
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
                                            let Some(&node_idx) = indices_for_picker.get(slot)
                                            else {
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
                            let cur_editing = this.store.editing_group_id;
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
                            let chain_names: HashMap<ChainId, &str> = this
                                .store
                                .bundle
                                .chains
                                .iter()
                                .map(|c| (c.id, c.name.as_str()))
                                .collect();
                            let effective_exit = this.store.effective_default_outbound();

                            let mut rows = Vec::with_capacity(range.end - range.start);
                            for idx in range {
                                let Some(group) = this.store.bundle.proxy_groups.get(idx) else {
                                    continue;
                                };
                                let gid = group.id;
                                let is_sub_disabled = this.store.is_group_in_disabled_sub(gid);
                                let is_default = effective_exit == OutboundTarget::Group(gid);
                                let is_editing = cur_editing == Some(gid);
                                let is_select = group.kind == ProxyGroupKind::Select;
                                let group_name = group.name.clone();
                                let kind_label = proxy_group_kind_label(lang, group.kind);
                                let sub_group_len = group.sub_groups.len();
                                let chain_len = group.chains.len();
                                let resolved_nodes = this.store.group_active_matching_nodes(group);
                                let resolved_node_len = resolved_nodes.len();
                                let filter_re_opt = group.filter_regex.clone();
                                let exclude_re_opt = group.exclude_regex.clone();
                                let include_all = group.include_all_nodes;
                                let lb_strat = group.load_balance_strategy.clone();

                                let ordered_preview: Vec<String> = group
                                    .effective_ordered_entries()
                                    .into_iter()
                                    .take(6)
                                    .map(|entry| match entry {
                                        OutboundTarget::Group(sgid) => group_names
                                            .get(&sgid)
                                            .map(|n| format!("[{}:{n}]", tr(lang, "组", "Grp")))
                                            .unwrap_or_else(|| {
                                                tr(lang, "[缺失子组]", "[Missing Group]")
                                                    .to_string()
                                            }),
                                        OutboundTarget::Chain(cid) => chain_names
                                            .get(&cid)
                                            .map(|n| format!("[{}:{n}]", tr(lang, "链", "Chain")))
                                            .unwrap_or_else(|| {
                                                tr(lang, "[缺失链路]", "[Missing Chain]")
                                                    .to_string()
                                            }),
                                        OutboundTarget::Node(mid) => node_names
                                            .get(&mid)
                                            .copied()
                                            .unwrap_or(tr(lang, "缺失节点", "Missing Node"))
                                            .to_string(),
                                        OutboundTarget::Direct => "DIRECT".to_string(),
                                        OutboundTarget::Block => "REJECT".to_string(),
                                        OutboundTarget::DefaultOutbound => "DEFAULT".to_string(),
                                    })
                                    .collect();

                                let suffix = if resolved_node_len > 5 {
                                    match lang {
                                        UiLang::ZhCn => {
                                            format!(" 等 {resolved_node_len} 个匹配节点")
                                        }
                                        UiLang::EnUs => {
                                            format!(" ({resolved_node_len} matched nodes)")
                                        }
                                    }
                                } else {
                                    String::new()
                                };
                                let members_desc = if ordered_preview.is_empty() {
                                    if resolved_node_len > 0 {
                                        let dyn_names: Vec<&str> = resolved_nodes
                                            .iter()
                                            .take(5)
                                            .filter_map(|mid| node_names.get(mid).copied())
                                            .collect();
                                        format!("{}{}", dyn_names.join(" / "), suffix)
                                    } else if let Some(re) = &filter_re_opt {
                                        format!("{}: {re}", tr(lang, "动态正则匹配", "Regex match"))
                                    } else if include_all {
                                        tr(lang, "动态匹配全部节点", "Dynamic match: all nodes")
                                            .to_string()
                                    } else {
                                        tr(lang, "空成员组", "Empty group").to_string()
                                    }
                                } else {
                                    format!("{}{}", ordered_preview.join(" / "), suffix)
                                };

                                let has_explicit_sel = group.selected.is_some();
                                let active_badge = if is_select {
                                    this.store.resolve_group_active_target(gid).map(|tgt| {
                                        let lbl = this.store.describe_target_short(&tgt);
                                        if has_explicit_sel {
                                            format!("{}: {lbl}", tr(lang, "当前", "Sel"))
                                        } else {
                                            format!("{}: {lbl}", tr(lang, "默认", "Default"))
                                        }
                                    })
                                } else {
                                    group
                                        .selected
                                        .as_ref()
                                        .map(|sel| format!("{}: {}", tr(lang, "当前", "Sel"), this.store.describe_target_short(sel)))
                                };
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
                                        .when(is_editing, |el| el.bg(theme.primary.opacity(0.08)))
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
                                                .child(live_dot(if is_sub_disabled {
                                                    theme.warning
                                                } else if is_default {
                                                    theme.success
                                                } else if is_editing {
                                                    theme.primary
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
                                                                        .max_w(px(220.))
                                                                        .truncate()
                                                                        .text_sm()
                                                                        .font_medium()
                                                                        .text_color(
                                                                            theme.foreground,
                                                                        )
                                                                        .child(group_name),
                                                                )
                                                                .child(mono_tag(kind_label, cx))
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
                                                                .when(sub_group_len > 0, |el| {
                                                                    el.child(mono_tag(
                                                                        match lang {
                                                                            UiLang::ZhCn => format!(
                                                                                "{sub_group_len} 子组"
                                                                            ),
                                                                            UiLang::EnUs => format!(
                                                                                "{sub_group_len} sub"
                                                                            ),
                                                                        },
                                                                        cx,
                                                                    ))
                                                                })
                                                                .when(chain_len > 0, |el| {
                                                                    el.child(mono_tag(
                                                                        match lang {
                                                                            UiLang::ZhCn => format!(
                                                                                "{chain_len} 链路"
                                                                            ),
                                                                            UiLang::EnUs => format!(
                                                                                "{chain_len} chains"
                                                                            ),
                                                                        },
                                                                        cx,
                                                                    ))
                                                                })
                                                                .child(mono_tag(
                                                                    if include_all {
                                                                        match lang {
                                                                            UiLang::ZhCn => format!(
                                                                                "ALL · {resolved_node_len} 节点"
                                                                            ),
                                                                            UiLang::EnUs => format!(
                                                                                "ALL · {resolved_node_len} nodes"
                                                                            ),
                                                                        }
                                                                    } else {
                                                                        match lang {
                                                                            UiLang::ZhCn => format!(
                                                                                "{resolved_node_len} 节点"
                                                                            ),
                                                                            UiLang::EnUs => format!(
                                                                                "{resolved_node_len} nodes"
                                                                            ),
                                                                        }
                                                                    },
                                                                    cx,
                                                                ))
                                                                .when_some(
                                                                    filter_re_opt,
                                                                    |el, re| {
                                                                        el.child(mono_tag(
                                                                            format!("+re:{re}"),
                                                                            cx,
                                                                        ))
                                                                    },
                                                                )
                                                                .when_some(
                                                                    exclude_re_opt,
                                                                    |el, re| {
                                                                        el.child(mono_tag(
                                                                            format!("-re:{re}"),
                                                                            cx,
                                                                        ))
                                                                    },
                                                                )
                                                                .when_some(
                                                                    lb_strat,
                                                                    |el, st| {
                                                                        el.child(mono_tag(st, cx))
                                                                    },
                                                                )
                                                                .when_some(
                                                                    active_badge,
                                                                    |el, sel_lbl| {
                                                                        el.child(status_pill(
                                                                            sel_lbl,
                                                                            theme.primary,
                                                                        ))
                                                                    },
                                                                )
                                                                .when(is_default, |el| {
                                                                    el.child(status_pill(
                                                                        tr(
                                                                            lang,
                                                                            "默认出口",
                                                                            "Default",
                                                                        ),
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
                                                .when(is_select && !is_sub_disabled, |el| {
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
                                                                let lang = store.ui_lang;
                                                                let active_core =
                                                                    store.effective_active_core();
                                                                let Some(grp) = store
                                                                    .bundle
                                                                    .proxy_groups
                                                                    .iter()
                                                                    .find(|g| g.id == gid)
                                                                else {
                                                                    return menu;
                                                                };
                                                                let explicit_none =
                                                                    grp.selected.is_none();
                                                                let active_tgt = store
                                                                    .resolve_group_active_target(
                                                                        gid,
                                                                    );
                                                                let node_map: HashMap<
                                                                    NodeId,
                                                                    &coreflow_ir::StandaloneNode,
                                                                > = store
                                                                    .bundle
                                                                    .nodes
                                                                    .iter()
                                                                    .map(|n| (n.id, n))
                                                                    .collect();
                                                                let group_map: HashMap<
                                                                    GroupId,
                                                                    &str,
                                                                > = store
                                                                    .bundle
                                                                    .proxy_groups
                                                                    .iter()
                                                                    .map(|g| (g.id, g.name.as_str()))
                                                                    .collect();
                                                                let chain_map: HashMap<
                                                                    ChainId,
                                                                    &coreflow_ir::ProxyChain,
                                                                > = store
                                                                    .bundle
                                                                    .chains
                                                                    .iter()
                                                                    .map(|c| (c.id, c))
                                                                    .collect();

                                                                let all_cands = store
                                                                    .group_effective_candidates(
                                                                        grp,
                                                                    );
                                                                let mut out = Vec::new();
                                                                let mut node_emitted = 0usize;
                                                                for tgt in all_cands {
                                                                    let checked = active_tgt
                                                                        .as_ref()
                                                                        == Some(&tgt);
                                                                    if matches!(
                                                                        tgt,
                                                                        OutboundTarget::Node(_)
                                                                    ) {
                                                                        if node_emitted >= 180
                                                                            && !checked
                                                                        {
                                                                            continue;
                                                                        }
                                                                        node_emitted += 1;
                                                                    }
                                                                    let mut label = match &tgt {
                                                                        OutboundTarget::Group(
                                                                            sgid,
                                                                        ) => {
                                                                            let Some(&sname) =
                                                                                group_map.get(sgid)
                                                                            else {
                                                                                continue;
                                                                            };
                                                                            format!(
                                                                                "[{}] {sname}",
                                                                                tr(
                                                                                    lang,
                                                                                    "策略组",
                                                                                    "Group"
                                                                                )
                                                                            )
                                                                        }
                                                                        OutboundTarget::Chain(
                                                                            cid,
                                                                        ) => {
                                                                            let Some(&ch) =
                                                                                chain_map.get(cid)
                                                                            else {
                                                                                continue;
                                                                            };
                                                                            let incompat = ch
                                                                                .referenced_node_ids()
                                                                                .iter()
                                                                                .any(|nid| {
                                                                                    node_map
                                                                                        .get(nid)
                                                                                        .is_some_and(|n| {
                                                                                            !is_node_compatible_with_core(
                                                                                                n,
                                                                                                active_core,
                                                                                            )
                                                                                        })
                                                                                });
                                                                            let mut s = format!(
                                                                                "[{}] {}",
                                                                                tr(
                                                                                    lang,
                                                                                    "链式",
                                                                                    "Chain"
                                                                                ),
                                                                                ch.name
                                                                            );
                                                                            if incompat {
                                                                                s.push_str(tr(
                                                                                    lang,
                                                                                    " [内核不兼容]",
                                                                                    " [Incompatible]",
                                                                                ));
                                                                            }
                                                                            s
                                                                        }
                                                                        OutboundTarget::Node(
                                                                            mid,
                                                                        ) => {
                                                                            let Some(&n) =
                                                                                node_map.get(mid)
                                                                            else {
                                                                                continue;
                                                                            };
                                                                            let mut s = format!(
                                                                                "{} ({})",
                                                                                n.name,
                                                                                n.protocol_kind()
                                                                                    .short_badge()
                                                                            );
                                                                            if !is_node_compatible_with_core(
                                                                                n,
                                                                                active_core,
                                                                            ) {
                                                                                s.push_str(tr(
                                                                                    lang,
                                                                                    " [内核不兼容]",
                                                                                    " [Incompatible]",
                                                                                ));
                                                                            }
                                                                            s
                                                                        }
                                                                        OutboundTarget::Direct => {
                                                                            tr(
                                                                                lang,
                                                                                "物理网卡直连 (DIRECT)",
                                                                                "Direct (DIRECT)",
                                                                            )
                                                                            .to_string()
                                                                        }
                                                                        OutboundTarget::Block => {
                                                                            tr(
                                                                                lang,
                                                                                "拦截阻断 (REJECT)",
                                                                                "Block (REJECT)",
                                                                            )
                                                                            .to_string()
                                                                        }
                                                                        OutboundTarget::DefaultOutbound => {
                                                                            continue;
                                                                        }
                                                                    };
                                                                    if explicit_none && checked {
                                                                        label.push_str(tr(
                                                                            lang,
                                                                            " · 默认首位",
                                                                            " · Default",
                                                                        ));
                                                                    }
                                                                    out.push((tgt, label, checked));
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
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "grp-edit-{gid}"
                                                    )))
                                                    .xsmall()
                                                    .ghost()
                                                    .child(btn_icon_muted(
                                                        SharedString::from(format!(
                                                            "ico-grp-edit-{gid}"
                                                        )),
                                                        KubaiIconName::Pencil,
                                                        cx,
                                                    ))
                                                    .child(tr(lang, "编辑", "Edit"))
                                                    .on_click(cx.listener(
                                                        move |this, _, window, cx| {
                                                            if let Some(grp) =
                                                                this.store.start_edit_proxy_group(gid)
                                                            {
                                                                this.group_name_input.update(
                                                                    cx,
                                                                    |s, cx| {
                                                                        s.set_value(
                                                                            grp.name, window, cx,
                                                                        )
                                                                    },
                                                                );
                                                                this.group_filter_regex_input
                                                                    .update(cx, |s, cx| {
                                                                        s.set_value(
                                                                            grp.filter_regex
                                                                                .unwrap_or_default(),
                                                                            window,
                                                                            cx,
                                                                        )
                                                                    });
                                                                this.group_exclude_regex_input
                                                                    .update(cx, |s, cx| {
                                                                        s.set_value(
                                                                            grp.exclude_regex
                                                                                .unwrap_or_default(),
                                                                            window,
                                                                            cx,
                                                                        )
                                                                    });
                                                                this.group_test_url_input.update(
                                                                    cx,
                                                                    |s, cx| {
                                                                        s.set_value(
                                                                            grp.test_url,
                                                                            window,
                                                                            cx,
                                                                        )
                                                                    },
                                                                );
                                                                this.group_interval_input.update(
                                                                    cx,
                                                                    |s, cx| {
                                                                        s.set_value(
                                                                            grp.interval_secs
                                                                                .to_string(),
                                                                            window,
                                                                            cx,
                                                                        )
                                                                    },
                                                                );
                                                                this.group_tolerance_input.update(
                                                                    cx,
                                                                    |s, cx| {
                                                                        s.set_value(
                                                                            grp.tolerance_ms
                                                                                .to_string(),
                                                                            window,
                                                                            cx,
                                                                        )
                                                                    },
                                                                );
                                                            }
                                                            cx.notify();
                                                        },
                                                    ))
                                                    .with_kubai_hover(),
                                                )
                                                .when(!is_default && !is_sub_disabled, |el| {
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

    v_flex().w_full().min_w_0().gap_5().child(composer).child(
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
