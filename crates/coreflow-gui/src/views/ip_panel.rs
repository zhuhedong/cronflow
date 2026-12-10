use coreflow_ir::{ServiceUnlockItem, ServiceUnlockStatus, mask_host};
use gpui_kit::component::button::Button;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Sizable as _, StyledExt as _, h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::CoreFlowApp;
use crate::i18n::{strings, tr};
use crate::kubai::{KubaiHoverExt as _, KubaiIcon, KubaiIconName};
use crate::views::{
    MONO_FONT, empty_state_row, list_container, list_row, live_dot, mono_tag,
    section_bar_with_icon, status_pill,
};

const CANONICAL_SERVICES: [&str; 7] = [
    "OpenAI", "Claude", "Gemini", "Netflix", "YouTube", "Disney+", "TikTok",
];

pub fn render_ip_intel_panel(
    app: &CoreFlowApp,
    cx: &mut Context<CoreFlowApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let store = &app.store;
    let lang = store.ui_lang;
    let dict = strings(lang);
    let mask = store.bundle.runtime.privacy_mask_hosts;
    let loading = store.ip_intel_loading;

    let check_btn = Button::new("dash-ip-intel-check")
        .xsmall()
        .outline()
        .disabled(loading)
        .child(
            KubaiIcon::new("ico-dash-ip-check", KubaiIconName::Radar)
                .size(px(13.5))
                .color(theme.primary)
                .surface(theme.background)
                .ambient(loading),
        )
        .child(if loading {
            tr(lang, "检测中...", "Checking...")
        } else {
            tr(lang, "立即检测", "Check Now")
        })
        .on_click(cx.listener(|this, _, _, cx| {
            this.store.trigger_ip_intel_check();
            cx.notify();
        }))
        .with_kubai_hover()
        .into_any_element();

    let meta = store.ip_intel.as_ref().map(|rep| {
        let unlocked = rep
            .services
            .iter()
            .filter(|s| s.status == ServiceUnlockStatus::Unlocked)
            .count();
        SharedString::from(format!("{unlocked}/{} UNLOCKED", rep.services.len().max(7)))
    });

    let mut container = list_container(cx);

    match &store.ip_intel {
        None => {
            container = container
                .child(empty_state_row(
                    tr(
                        lang,
                        "尚未执行出口画像检测。点击右上角「立即检测」探测当前出口 IPv4/IPv6、归属地、ASN/ISP 风险评估及 OpenAI / Claude / Gemini / Netflix / YouTube / Disney+ / TikTok 解锁状态。",
                        "Click \"Check Now\" to probe exit IPv4/IPv6, geolocation, ASN/ISP risk profile, and unlock status across OpenAI, Claude, Gemini, Netflix, YouTube, Disney+, and TikTok.",
                    ),
                    cx,
                ))
                .child(
                    h_flex()
                        .w_full()
                        .min_w_0()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py_2p5()
                        .border_t_1()
                        .border_color(theme.border.opacity(0.6))
                        .bg(theme.background.opacity(0.3))
                        .children(CANONICAL_SERVICES.into_iter().map(|svc| mono_tag(svc, cx))),
                );
        }
        Some(rep) => {
            let v4 = rep
                .exit_ipv4
                .as_deref()
                .map(|ip| if mask { mask_host(ip) } else { ip.to_string() })
                .unwrap_or_else(|| "—".to_string());
            let v6_opt = rep
                .exit_ipv6
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|ip| if mask { mask_host(ip) } else { ip.to_string() });

            let geo_parts: Vec<&str> = [
                rep.country.as_deref(),
                rep.region.as_deref(),
                rep.city.as_deref(),
            ]
            .into_iter()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .collect();
            let geo_str = if geo_parts.is_empty() {
                tr(lang, "未知地区", "Unknown Region").to_string()
            } else {
                geo_parts.join(" · ")
            };

            let asn_parts: Vec<&str> = [rep.asn.as_deref(), rep.isp.as_deref()]
                .into_iter()
                .flatten()
                .filter(|s| !s.trim().is_empty())
                .collect();
            let asn_str = if asn_parts.is_empty() {
                tr(lang, "ASN / ISP 未知", "ASN / ISP N/A").to_string()
            } else {
                asn_parts.join(" · ")
            };

            let risk_text = if rep.risk_hint.trim().is_empty() {
                if rep.is_hosting == Some(true) {
                    tr(lang, "机房 / IDC 广播", "Hosting / Datacenter").to_string()
                } else {
                    tr(lang, "常规出口 / 正常", "Standard / Low Risk").to_string()
                }
            } else {
                rep.risk_hint.clone()
            };

            let risk_is_warn = rep.is_hosting == Some(true)
                || risk_text.contains("机房")
                || risk_text.contains("Hosting")
                || risk_text.contains("高")
                || risk_text.contains("High");
            let risk_color = if rep.exit_ipv4.is_none() && rep.exit_ipv6.is_none() {
                theme.muted_foreground
            } else if risk_is_warn {
                theme.warning
            } else {
                theme.success
            };

            let lan_summary = if !rep.intranet_ips.is_empty() {
                rep.intranet_ips.join(", ")
            } else if !store.audit_snapshot.intranet_ips.is_empty() {
                store.audit_snapshot.intranet_ips.join(", ")
            } else {
                "—".to_string()
            };

            // Top summary row inside list_container
            let summary_row = list_row(0, cx)
                .bg(theme.background.opacity(0.35))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(240.))
                        .gap_1()
                        .child(
                            h_flex()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .child(live_dot(risk_color))
                                .child(
                                    div()
                                        .font_family(MONO_FONT)
                                        .text_sm()
                                        .font_semibold()
                                        .text_color(theme.foreground)
                                        .child(v4),
                                )
                                .when_some(v6_opt, |el, v6| {
                                    el.child(mono_tag(format!("IPv6 {v6}"), cx))
                                })
                                .child(status_pill(risk_text, risk_color)),
                        )
                        .child(
                            h_flex()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.foreground)
                                        .child(geo_str),
                                )
                                .child(div().text_xs().text_color(theme.muted_foreground).child("·"))
                                .child(
                                    div()
                                        .font_family(MONO_FONT)
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(asn_str),
                                ),
                        ),
                )
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(tr(lang, "本机内网", "LAN")),
                        )
                        .child(mono_tag(lan_summary, cx)),
                );

            // Normalize service list so all 7 canonical services are shown cleanly
            let items: Vec<ServiceUnlockItem> = if rep.services.is_empty() {
                CANONICAL_SERVICES
                    .into_iter()
                    .map(|name| ServiceUnlockItem {
                        name: name.to_string(),
                        status: ServiceUnlockStatus::Failed,
                        region: None,
                        latency_ms: None,
                    })
                    .collect()
            } else {
                rep.services.clone()
            };

            container = container.child(summary_row).children(
                items.into_iter().enumerate().map(|(idx, item)| {
                    let (dot_col, pill_col, status_label) = match item.status {
                        ServiceUnlockStatus::Unlocked => (
                            theme.success,
                            theme.success,
                            tr(lang, "已解锁", "Unlocked"),
                        ),
                        ServiceUnlockStatus::Restricted => (
                            theme.warning,
                            theme.warning,
                            tr(lang, "区域受限", "Restricted"),
                        ),
                        ServiceUnlockStatus::Failed => (
                            theme.muted_foreground,
                            theme.muted_foreground,
                            tr(lang, "不可达", "Failed"),
                        ),
                    };

                    let latency_str = item
                        .latency_ms
                        .map(|ms| format!("{ms} ms"))
                        .unwrap_or_else(|| "—".to_string());

                    list_row(idx + 1, cx)
                        .py_2p5()
                        .child(
                            h_flex()
                                .min_w(px(180.))
                                .flex_1()
                                .items_center()
                                .gap_2p5()
                                .child(live_dot(dot_col))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_medium()
                                        .text_color(theme.foreground)
                                        .child(item.name),
                                )
                                .when_some(
                                    item.region.filter(|r| !r.trim().is_empty()),
                                    |el, reg| el.child(mono_tag(reg, cx)),
                                ),
                        )
                        .child(
                            h_flex()
                                .items_center()
                                .gap_3()
                                .child(status_pill(status_label, pill_col))
                                .child(
                                    div()
                                        .w(px(72.))
                                        .text_right()
                                        .font_family(MONO_FONT)
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(latency_str),
                                ),
                        )
                }),
            );
        }
    }

    v_flex()
        .w_full()
        .min_w_0()
        .gap_2p5()
        .child(section_bar_with_icon(
            "sec-ico-ip-intel",
            KubaiIconName::Globe,
            format!("{} · {}", dict.section_ip_intel, dict.section_streaming_unlock),
            meta,
            Some(check_btn),
            cx,
        ))
        .child(container)
}
