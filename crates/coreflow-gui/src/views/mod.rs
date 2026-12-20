pub mod chains;
pub mod dashboard;
pub mod domain_rules;
pub mod ip_panel;
pub mod monitor;
pub mod node_editor;
pub mod nodes;
pub mod rules;
pub mod settings;
pub mod subscriptions;

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash as _, Hasher as _};

use gpui_kit::component::{ActiveTheme as _, StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::kubai::{KubaiHoverExt as _, KubaiIcon, KubaiIconName};

pub const MONO_FONT: &str = "Menlo";

/// Zero-allocation case-insensitive ASCII + exact UTF-8 substring matcher.
/// Safe on arbitrary UTF-8 strings (Chinese/Emoji multi-byte sequences have high bit set
/// and never collide with ASCII `A-Z`/`a-z`).
#[inline]
pub fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if nb.len() > hb.len() {
        return false;
    }
    hb.windows(nb.len())
        .any(|win| win.eq_ignore_ascii_case(nb))
}

/// Compact animated Kubai Duotone icon styled for outline/ghost buttons.
pub fn btn_icon(id: impl Into<ElementId>, name: KubaiIconName, cx: &App) -> KubaiIcon {
    let theme = cx.theme();
    KubaiIcon::new(id, name)
        .size(px(13.5))
        .color(theme.foreground)
        .surface(theme.background)
}

/// Compact animated Kubai Duotone icon styled for subtle muted/ghost buttons.
pub fn btn_icon_muted(id: impl Into<ElementId>, name: KubaiIconName, cx: &App) -> KubaiIcon {
    let theme = cx.theme();
    KubaiIcon::new(id, name)
        .size(px(13.5))
        .color(theme.muted_foreground)
        .surface(theme.background)
}

/// Compact animated Kubai Duotone icon styled for accent/primary-tinted outline buttons.
pub fn btn_icon_accent(id: impl Into<ElementId>, name: KubaiIconName, cx: &App) -> KubaiIcon {
    let theme = cx.theme();
    KubaiIcon::new(id, name)
        .size(px(13.5))
        .color(theme.primary)
        .surface(theme.background)
}

/// Compact animated Kubai Duotone icon styled for filled `Button::primary()` buttons.
pub fn btn_icon_primary(id: impl Into<ElementId>, name: KubaiIconName, cx: &App) -> KubaiIcon {
    KubaiIcon::new(id, name).size(px(13.5)).on_primary(cx)
}

/// Compact animated Kubai Duotone icon styled for filled `Button::danger()` buttons.
#[allow(dead_code)]
pub fn btn_icon_danger(id: impl Into<ElementId>, name: KubaiIconName, cx: &App) -> KubaiIcon {
    KubaiIcon::new(id, name).size(px(13.5)).on_danger(cx)
}

/// Top-level page header shared identically across all 6 screens with an animated Kubai emblem.
pub fn page_header_with_icon(
    icon_id: impl Into<ElementId>,
    icon: KubaiIconName,
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
    actions: impl IntoElement,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    h_flex()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .justify_between()
        .items_center()
        .gap_3()
        .pb_1()
        .child(
            h_flex()
                .min_w(px(220.))
                .flex_1()
                .items_center()
                .gap_3()
                .child(
                    div()
                        .size(px(32.))
                        .flex_shrink_0()
                        .rounded(px(8.))
                        .bg(theme.primary.opacity(0.10))
                        .border_1()
                        .border_color(theme.primary.opacity(0.22))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(
                            KubaiIcon::new(icon_id, icon)
                                .size(px(18.))
                                .color(theme.primary)
                                .surface(theme.background),
                        ),
                )
                .child(
                    v_flex()
                        .min_w_0()
                        .flex_1()
                        .gap_1()
                        .child(
                            div()
                                .text_lg()
                                .font_semibold()
                                .text_color(theme.foreground)
                                .child(title.into()),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(subtitle.into()),
                        ),
                )
                .with_kubai_hover(),
        )
        .child(
            h_flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(actions),
        )
}

/// Quiet section title bar placed directly above a `list_container` or `surface_card`,
/// paired with an animated Kubai Duotone section icon.
pub fn section_bar_with_icon(
    icon_id: impl Into<ElementId>,
    icon: KubaiIconName,
    title: impl Into<SharedString>,
    meta: Option<SharedString>,
    right: Option<AnyElement>,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    h_flex()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .justify_between()
        .items_center()
        .gap_2()
        .child(
            h_flex()
                .items_center()
                .gap_2()
                .child(
                    KubaiIcon::new(icon_id, icon)
                        .size(px(15.))
                        .color(theme.primary)
                        .surface(theme.background),
                )
                .child(
                    div()
                        .text_sm()
                        .font_medium()
                        .text_color(theme.foreground)
                        .child(title.into()),
                )
                .when_some(meta, |el, m| {
                    el.child(
                        div()
                            .font_family(MONO_FONT)
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(m),
                    )
                })
                .with_kubai_hover(),
        )
        .when_some(right, |el, r| el.child(r))
}

/// Hairline-bordered flat container for flush divided rows (replaces nested box-inside-box cards).
pub fn list_container(cx: &App) -> Div {
    let theme = cx.theme();
    v_flex()
        .w_full()
        .min_w_0()
        .rounded_lg()
        .overflow_hidden()
        .bg(theme.secondary.opacity(0.22))
        .border_1()
        .border_color(theme.border.opacity(0.8))
}

/// Flush list row separated by a 1px top hairline (`index > 0`), with zero inner card borders.
pub fn list_row(index: usize, cx: &App) -> Div {
    let theme = cx.theme();
    h_flex()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .justify_between()
        .items_center()
        .gap_3()
        .px_4()
        .py_3()
        .when(index > 0, |el| {
            el.border_t_1().border_color(theme.border.opacity(0.65))
        })
}

/// Shared crisp surface card for standalone padded blocks (e.g. main chart or composer header).
pub fn surface_card(cx: &App) -> Div {
    let theme = cx.theme();
    v_flex()
        .w_full()
        .min_w_0()
        .p_4()
        .gap_3()
        .rounded_lg()
        .bg(theme.secondary.opacity(0.22))
        .border_1()
        .border_color(theme.border.opacity(0.8))
}

pub fn section_heading(
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    v_flex()
        .min_w_0()
        .flex_1()
        .gap(px(2.))
        .child(
            div()
                .text_sm()
                .font_medium()
                .text_color(theme.foreground)
                .child(title.into()),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(subtitle.into()),
        )
}

/// CoreFlow signature status indicator dot (7px solid circle).
pub fn live_dot(color: Hsla) -> Div {
    div()
        .size(px(7.))
        .flex_shrink_0()
        .rounded_full()
        .bg(color)
}

/// Quiet neutral monospace micro-tag for protocols, ports, hop counts, and metrics (no neon fill).
pub fn mono_tag(label: impl Into<SharedString>, cx: &App) -> Div {
    let theme = cx.theme();
    h_flex()
        .flex_shrink_0()
        .px(px(6.))
        .py(px(1.))
        .rounded(px(4.))
        .bg(theme.background.opacity(0.7))
        .border_1()
        .border_color(theme.border.opacity(0.85))
        .font_family(MONO_FONT)
        .text_xs()
        .text_color(theme.muted_foreground)
        .whitespace_nowrap()
        .child(label.into())
}

/// Compact monospace latency indicator (`204 / <ms> ms` or `—`).
pub fn latency_text(ms: Option<u32>, cx: &App) -> Div {
    let theme = cx.theme();
    let (label, color) = match ms {
        Some(v) if v < 180 => (format!("204 / {v} ms"), theme.success),
        Some(v) => (format!("204 / {v} ms"), theme.warning),
        None => ("—".to_string(), theme.muted_foreground),
    };
    div()
        .font_family(MONO_FONT)
        .text_xs()
        .text_color(color)
        .whitespace_nowrap()
        .child(label)
}

/// Toned-down semantic badge reserved only for active selection or warnings/errors.
pub fn status_pill(label: impl Into<SharedString>, color: Hsla) -> Div {
    h_flex()
        .flex_shrink_0()
        .px_2()
        .py(px(1.))
        .rounded(px(4.))
        .bg(color.opacity(0.10))
        .border_1()
        .border_color(color.opacity(0.28))
        .text_xs()
        .font_medium()
        .text_color(color)
        .whitespace_nowrap()
        .child(label.into())
}

/// Calm empty-state placeholder inside a `list_container`.
pub fn empty_state_row(message: impl Into<SharedString>, cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .w_full()
        .px_4()
        .py_6()
        .text_xs()
        .text_color(theme.muted_foreground)
        .child(message.into())
}

/// Full-width wrapping banner for warnings, hints, or validation errors with animated Kubai alert icon.
pub fn alert_banner(message: impl Into<SharedString>, color: Hsla, cx: &App) -> Div {
    let theme = cx.theme();
    let msg: SharedString = message.into();
    let mut hasher = DefaultHasher::new();
    msg.as_ref().hash(&mut hasher);
    let icon_id = SharedString::from(format!("alert-banner-ico-{}", hasher.finish()));
    h_flex()
        .w_full()
        .min_w_0()
        .items_center()
        .gap_2()
        .px_3()
        .py_2()
        .rounded_md()
        .bg(color.opacity(0.09))
        .border_1()
        .border_color(color.opacity(0.3))
        .child(
            KubaiIcon::new(icon_id, KubaiIconName::ShieldAlert)
                .size(px(14.5))
                .color(color)
                .surface(theme.background),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_xs()
                .text_color(theme.foreground)
                .child(msg),
        )
}
