use coreflow_ir::{CoreKind, EngineMode, OutboundTarget, ProxyRunState, RoutingMode};
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{InputState, TextareaState};
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::theme::Theme;
use gpui_kit::component::{
    ActiveTheme as _, Icon, Sizable as _, StyledExt as _, TitleBar, h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::i18n::{UiLang, strings, tr};
use crate::kubai::{KubaiHoverExt as _, KubaiIcon, KubaiIconName};
use crate::store::{ActivePage, AppStore, NodesTab, RulesTab, format_rate_compact};
use crate::views::node_editor::{NodeEditorState, render_node_editor_drawer};
use crate::views::{
    MONO_FONT, chains::render_chains, dashboard::render_dashboard, live_dot,
    monitor::render_monitor, nodes::render_nodes, rules::render_rules, settings::render_settings,
    status_pill,
};

gpui_kit::actions!(
    coreflow_nav,
    [
        NavDashboard,
        NavNodes,
        NavChains,
        NavRules,
        NavMonitor,
        NavSettings,
        QuickSearch,
        NewNode,
        ProbeNodes,
        CloseOrHideWindow,
        QuitApp,
        DismissOverlay,
    ]
);

pub struct CoreFlowApp {
    pub focus_handle: FocusHandle,
    pub store: AppStore,

    // Nodes, Subscriptions & Policy Groups inputs
    pub link_input: Entity<InputState>,
    pub node_search_input: Entity<InputState>,
    pub sub_name_input: Entity<InputState>,
    pub sub_url_input: Entity<InputState>,
    pub substore_include_input: Entity<InputState>,
    pub substore_exclude_input: Entity<InputState>,
    pub substore_rename_from_input: Entity<InputState>,
    pub substore_rename_to_input: Entity<InputState>,
    pub substore_prefix_input: Entity<InputState>,
    pub substore_suffix_input: Entity<InputState>,
    pub group_name_input: Entity<InputState>,
    pub group_filter_regex_input: Entity<InputState>,
    pub group_exclude_regex_input: Entity<InputState>,
    pub group_test_url_input: Entity<InputState>,
    pub group_interval_input: Entity<InputState>,
    pub group_tolerance_input: Entity<InputState>,

    // Chains inputs
    pub chain_name_input: Entity<InputState>,

    // Rules (App, Domain/IP/Geo, Rule-Sets, On-Demand) inputs
    pub process_rule_input: Entity<InputState>,
    pub app_search_input: Entity<InputState>,
    pub traffic_rule_payload_input: Entity<InputState>,
    pub traffic_rule_search_input: Entity<InputState>,
    pub provider_name_input: Entity<InputState>,
    pub provider_url_input: Entity<InputState>,
    pub on_demand_ssid_input: Entity<InputState>,

    // Virtualized list scroll handles
    pub nodes_scroll_handle: UniformListScrollHandle,
    pub group_picker_scroll_handle: UniformListScrollHandle,
    pub groups_list_scroll_handle: UniformListScrollHandle,
    pub chain_picker_scroll_handle: UniformListScrollHandle,
    pub traffic_rules_scroll_handle: UniformListScrollHandle,
    pub monitor_conns_scroll_handle: UniformListScrollHandle,
    pub monitor_history_scroll_handle: UniformListScrollHandle,
    pub monitor_logs_scroll_handle: UniformListScrollHandle,

    // Monitor inputs
    pub monitor_filter_input: Entity<InputState>,

    // Settings, Multi-line Overrides, Mirror, Backup & WebDAV inputs
    pub mixed_port_input: Entity<InputState>,
    pub control_port_input: Entity<InputState>,
    pub domestic_dns_input: Entity<InputState>,
    pub remote_dns_input: Entity<InputState>,
    pub fake_ip_v4_input: Entity<InputState>,
    pub system_proxy_bypass_input: Entity<InputState>,
    pub ntp_server_input: Entity<InputState>,
    pub github_mirror_input: Entity<InputState>,
    pub json_override_input: Entity<TextareaState>,
    pub yaml_override_input: Entity<TextareaState>,
    pub js_override_input: Entity<TextareaState>,
    pub backup_password_input: Entity<InputState>,
    pub backup_restore_path_input: Entity<InputState>,
    pub webdav_url_input: Entity<InputState>,
    pub webdav_user_input: Entity<InputState>,
    pub webdav_pass_input: Entity<InputState>,
    pub webdav_path_input: Entity<InputState>,

    pub node_editor: Option<NodeEditorState>,
}

fn new_input_with_val(
    val: impl Into<String>,
    placeholder: impl Into<SharedString>,
    window: &mut Window,
    cx: &mut Context<CoreFlowApp>,
) -> Entity<InputState> {
    let v = val.into();
    let ph = placeholder.into();
    cx.new(|cx| {
        let mut s = InputState::new(window, cx).placeholder(ph);
        if !v.is_empty() {
            s.set_value(v, window, cx);
        }
        s
    })
}

fn new_masked_input_with_val(
    val: impl Into<String>,
    placeholder: impl Into<SharedString>,
    window: &mut Window,
    cx: &mut Context<CoreFlowApp>,
) -> Entity<InputState> {
    let v = val.into();
    let ph = placeholder.into();
    cx.new(|cx| {
        let mut s = InputState::new(window, cx).placeholder(ph).masked(true);
        if !v.is_empty() {
            s.set_value(v, window, cx);
        }
        s
    })
}

fn new_textarea_with_val(
    val: impl Into<String>,
    placeholder: impl Into<SharedString>,
    window: &mut Window,
    cx: &mut Context<CoreFlowApp>,
) -> Entity<TextareaState> {
    let v = val.into();
    let ph = placeholder.into();
    cx.new(|cx| {
        let mut s = TextareaState::new(window, cx).placeholder(ph);
        if !v.is_empty() {
            s.set_value(v, window, cx);
        }
        s
    })
}

impl CoreFlowApp {
    pub fn new_with_store(store: AppStore, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus_handle = cx.focus_handle();

        crate::theme_hub::apply_theme_selection(
            &store.bundle.runtime.config_override.theme_name,
            &store.bundle.runtime.config_override.theme_mode_pref,
            Some(window),
            cx,
        );
        let ent_appear = cx.entity().downgrade();
        window
            .observe_window_appearance(move |window, cx| {
                if let Some(ent) = ent_appear.upgrade() {
                    let (fam, pref) = {
                        let app = ent.read(cx);
                        (
                            app.store.bundle.runtime.config_override.theme_name.clone(),
                            app.store
                                .bundle
                                .runtime
                                .config_override
                                .theme_mode_pref
                                .clone(),
                        )
                    };
                    crate::theme_hub::apply_theme_selection(&fam, &pref, Some(window), cx);
                }
            })
            .detach();

        let rt = &store.bundle.runtime;
        let init_port = rt.mixed_port.to_string();
        let init_ctrl_port = rt.control_api_port.to_string();
        let init_dom_dns = rt.dns.domestic_dns.clone();
        let init_rem_dns = rt.dns.remote_dns.clone();
        let init_fake_ip_v4 = rt.dns.fake_ip_v4_range.clone();
        let init_bypass_list = rt.system_proxy_bypass.join(", ");
        let init_ntp = rt.config_override.ntp_server.clone();
        let init_mirror = rt.github_mirror.clone();
        let init_json_patch = rt.config_override.json_patch.clone();
        let init_yaml_append = rt.config_override.yaml_append.clone();
        let init_js_script = rt.config_override.js_script.clone();
        let init_pipe = store
            .selected_substore_sub_id
            .and_then(|sid| store.bundle.subscriptions.iter().find(|s| s.id == sid))
            .or_else(|| store.bundle.subscriptions.first())
            .map(|s| s.pipeline.clone())
            .unwrap_or_default();
        let init_wd_url = rt.webdav.url.clone();
        let init_wd_user = rt.webdav.username.clone();
        let init_wd_pass = rt.webdav.password.clone();
        let init_wd_path = rt.webdav.remote_path.clone();
        let init_ssid = store
            .audit_snapshot
            .current_ssid
            .clone()
            .unwrap_or_default();

        let link_input = new_input_with_val(
            "",
            "粘贴分享链接（vless/vmess/hy2/ss/ssr/snell/mieru...）、YAML 或订阅地址",
            window,
            cx,
        );
        let node_search_input = new_input_with_val("", "筛选节点名称、地址或协议", window, cx);
        let sub_name_input = new_input_with_val("", "订阅名称（可选，如：主力机场）", window, cx);
        let sub_url_input = new_input_with_val(
            "",
            "远程订阅地址 https://... 或 clash://install-config?url=...",
            window,
            cx,
        );
        let substore_include_input = new_input_with_val(
            init_pipe.include_regex,
            "保留节点正则（可选，如 (?i)香港|日本|新加坡|美国）",
            window,
            cx,
        );
        let substore_exclude_input = new_input_with_val(
            init_pipe.exclude_regex,
            "剔除节点正则（如 (?i)剩余流量|套餐到期|官网|倍率.*[3-9]）",
            window,
            cx,
        );
        let substore_rename_from_input = new_input_with_val(
            init_pipe.rename_pattern,
            "正则重命名匹配（如 \\[.*?\\]\\s*）",
            window,
            cx,
        );
        let substore_rename_to_input = new_input_with_val(
            init_pipe.rename_replacement,
            "替换为（支持 $1 分组，留空即移除匹配文本）",
            window,
            cx,
        );
        let substore_prefix_input = new_input_with_val(
            init_pipe.name_prefix,
            "节点名前缀（可选，如 [主力] ）",
            window,
            cx,
        );
        let substore_suffix_input = new_input_with_val(
            init_pipe.name_suffix,
            "节点名后缀（可选，如  · IEPL）",
            window,
            cx,
        );
        let group_name_input =
            new_input_with_val("", "策略组名称，如：自动最优 / 香港 Smart", window, cx);
        let group_filter_regex_input =
            new_input_with_val("", "节点名称包含正则（可选，如 (?i)香港|HK）", window, cx);
        let group_exclude_regex_input = new_input_with_val(
            "",
            "节点名称排除正则（可选，如 (?i)倍率|体验|0\\.2x）",
            window,
            cx,
        );
        let group_test_url_input = new_input_with_val(
            "https://www.gstatic.com/generate_204",
            "https://www.gstatic.com/generate_204",
            window,
            cx,
        );
        let group_interval_input = new_input_with_val("300", "测速间隔(秒)", window, cx);
        let group_tolerance_input = new_input_with_val("50", "容差(ms)", window, cx);

        let chain_name_input =
            new_input_with_val("", "链路名称，如：香港中转 → 日本落地", window, cx);

        let process_rule_input = new_input_with_val(
            "",
            "进程名或可执行路径，如 curl 或 /opt/homebrew/bin/*",
            window,
            cx,
        );
        let app_search_input = new_input_with_val("", "搜索应用或 Bundle ID", window, cx);
        let traffic_rule_payload_input = new_input_with_val(
            "",
            "匹配值，如 openai.com / 1.1.1.0/24 / 13335 / ((NETWORK,udp),(DST-PORT,443))",
            window,
            cx,
        );
        let traffic_rule_search_input = new_input_with_val(
            "",
            "搜索规则负载或类型（如 openai / google / GEOIP）",
            window,
            cx,
        );
        let provider_name_input = new_input_with_val("", "规则集标识名，如 my-direct", window, cx);
        let provider_url_input =
            new_input_with_val("", "远程规则集 URL（.srs 或 .yaml）", window, cx);
        let on_demand_ssid_input =
            new_input_with_val(init_ssid, "目标 Wi-Fi SSID（留空取当前网络）", window, cx);

        let monitor_filter_input =
            new_input_with_val("", "过滤应用、域名、状态码或日志关键字", window, cx);

        let mixed_port_input = new_input_with_val(init_port, "7897", window, cx);
        let control_port_input = new_input_with_val(init_ctrl_port, "19090", window, cx);
        let domestic_dns_input =
            new_input_with_val(init_dom_dns, "https://223.5.5.5/dns-query", window, cx);
        let remote_dns_input =
            new_input_with_val(init_rem_dns, "https://1.1.1.1/dns-query", window, cx);
        let fake_ip_v4_input = new_input_with_val(init_fake_ip_v4, "198.18.0.0/15", window, cx);
        let system_proxy_bypass_input = new_input_with_val(
            init_bypass_list,
            "127.0.0.1, localhost, *.local, 10.0.0.0/8, 192.168.0.0/16",
            window,
            cx,
        );
        let ntp_server_input = new_input_with_val(init_ntp, "time.apple.com", window, cx);
        let github_mirror_input = new_input_with_val(
            init_mirror,
            "自定义 GitHub 加速前缀（仅限 https://，留空则官方直连）",
            window,
            cx,
        );
        let json_override_input = new_textarea_with_val(
            init_json_patch,
            "RFC 7396 JSON 深度合并补丁（适用于 sing-box / Xray），如：\n{\n  \"experimental\": { \"cache_file\": { \"enabled\": true } }\n}",
            window,
            cx,
        );
        let yaml_override_input = new_textarea_with_val(
            init_yaml_append,
            "结构化 YAML 深度合并覆写（支持 prepend-rules / append-rules / PROXY 自动映射），如：\nprepend-rules:\n  - GEOSITE,openai,PROXY",
            window,
            cx,
        );
        let js_override_input = new_textarea_with_val(
            init_js_script,
            "Clash Party 兼容 JS 脚本覆写：\nfunction main(config, profileName) {\n  return config;\n}",
            window,
            cx,
        );
        let backup_password_input =
            new_masked_input_with_val("", "备份与云同步加密密码（至少 8 位）", window, cx);
        let backup_restore_path_input = new_input_with_val(
            "",
            "本地 .cfbak 路径（留空自动读取数据目录下最新备份）",
            window,
            cx,
        );
        let webdav_url_input = new_input_with_val(
            init_wd_url,
            "WebDAV 地址，如 https://dav.jianguoyun.com/dav/",
            window,
            cx,
        );
        let webdav_user_input = new_input_with_val(init_wd_user, "WebDAV 用户名", window, cx);
        let webdav_pass_input =
            new_masked_input_with_val(init_wd_pass, "WebDAV 应用密码", window, cx);
        let webdav_path_input =
            new_input_with_val(init_wd_path, "/coreflow-backup.cfbak", window, cx);

        Self {
            focus_handle,
            store,
            link_input,
            node_search_input,
            sub_name_input,
            sub_url_input,
            substore_include_input,
            substore_exclude_input,
            substore_rename_from_input,
            substore_rename_to_input,
            substore_prefix_input,
            substore_suffix_input,
            group_name_input,
            group_filter_regex_input,
            group_exclude_regex_input,
            group_test_url_input,
            group_interval_input,
            group_tolerance_input,
            chain_name_input,
            process_rule_input,
            app_search_input,
            traffic_rule_payload_input,
            traffic_rule_search_input,
            provider_name_input,
            provider_url_input,
            on_demand_ssid_input,
            nodes_scroll_handle: UniformListScrollHandle::new(),
            group_picker_scroll_handle: UniformListScrollHandle::new(),
            groups_list_scroll_handle: UniformListScrollHandle::new(),
            chain_picker_scroll_handle: UniformListScrollHandle::new(),
            traffic_rules_scroll_handle: UniformListScrollHandle::new(),
            monitor_conns_scroll_handle: UniformListScrollHandle::new(),
            monitor_history_scroll_handle: UniformListScrollHandle::new(),
            monitor_logs_scroll_handle: UniformListScrollHandle::new(),
            monitor_filter_input,
            mixed_port_input,
            control_port_input,
            domestic_dns_input,
            remote_dns_input,
            fake_ip_v4_input,
            system_proxy_bypass_input,
            ntp_server_input,
            github_mirror_input,
            json_override_input,
            yaml_override_input,
            js_override_input,
            backup_password_input,
            backup_restore_path_input,
            webdav_url_input,
            webdav_user_input,
            webdav_pass_input,
            webdav_path_input,
            node_editor: None,
        }
    }

    pub fn sync_settings_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rt = &self.store.bundle.runtime;
        let port = rt.mixed_port.to_string();
        let ctrl_port = rt.control_api_port.to_string();
        let dom = rt.dns.domestic_dns.clone();
        let rem = rt.dns.remote_dns.clone();
        let fake_v4 = rt.dns.fake_ip_v4_range.clone();
        let bypass_list = rt.system_proxy_bypass.join(", ");
        let ntp = rt.config_override.ntp_server.clone();
        let mirror = rt.github_mirror.clone();
        let jp = rt.config_override.json_patch.clone();
        let ya = rt.config_override.yaml_append.clone();
        let js = rt.config_override.js_script.clone();
        let wd_url = rt.webdav.url.clone();
        let wd_user = rt.webdav.username.clone();
        let wd_pass = rt.webdav.password.clone();
        let wd_path = rt.webdav.remote_path.clone();

        let sel_pipe = self
            .store
            .selected_substore_sub_id
            .and_then(|sid| self.store.bundle.subscriptions.iter().find(|s| s.id == sid))
            .or_else(|| self.store.bundle.subscriptions.first())
            .map(|s| s.pipeline.clone());

        self.mixed_port_input
            .update(cx, |s, cx| s.set_value(port, window, cx));
        self.control_port_input
            .update(cx, |s, cx| s.set_value(ctrl_port, window, cx));
        self.domestic_dns_input
            .update(cx, |s, cx| s.set_value(dom, window, cx));
        self.remote_dns_input
            .update(cx, |s, cx| s.set_value(rem, window, cx));
        self.fake_ip_v4_input
            .update(cx, |s, cx| s.set_value(fake_v4, window, cx));
        self.system_proxy_bypass_input
            .update(cx, |s, cx| s.set_value(bypass_list, window, cx));
        self.ntp_server_input
            .update(cx, |s, cx| s.set_value(ntp, window, cx));
        self.github_mirror_input
            .update(cx, |s, cx| s.set_value(mirror, window, cx));
        self.json_override_input
            .update(cx, |s, cx| s.set_value(jp, window, cx));
        self.yaml_override_input
            .update(cx, |s, cx| s.set_value(ya, window, cx));
        self.js_override_input
            .update(cx, |s, cx| s.set_value(js, window, cx));
        self.webdav_url_input
            .update(cx, |s, cx| s.set_value(wd_url, window, cx));
        self.webdav_user_input
            .update(cx, |s, cx| s.set_value(wd_user, window, cx));
        self.webdav_pass_input
            .update(cx, |s, cx| s.set_value(wd_pass, window, cx));
        self.webdav_path_input
            .update(cx, |s, cx| s.set_value(wd_path, window, cx));

        if let Some(pipe) = sel_pipe {
            self.substore_include_input
                .update(cx, |s, cx| s.set_value(pipe.include_regex, window, cx));
            self.substore_exclude_input
                .update(cx, |s, cx| s.set_value(pipe.exclude_regex, window, cx));
            self.substore_rename_from_input
                .update(cx, |s, cx| s.set_value(pipe.rename_pattern, window, cx));
            self.substore_rename_to_input
                .update(cx, |s, cx| s.set_value(pipe.rename_replacement, window, cx));
            self.substore_prefix_input
                .update(cx, |s, cx| s.set_value(pipe.name_prefix, window, cx));
            self.substore_suffix_input
                .update(cx, |s, cx| s.set_value(pipe.name_suffix, window, cx));
        }
    }

    fn render_sidebar(&self, compact: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let lang = self.store.ui_lang;
        let dict = strings(lang);
        let active_page = self.store.active_page;
        let sidebar_w = if compact { px(164.) } else { px(208.) };

        let enabled_rules = self
            .store
            .bundle
            .app_rules
            .iter()
            .filter(|r| r.enabled)
            .count()
            + self
                .store
                .bundle
                .traffic_rules
                .iter()
                .filter(|r| r.enabled)
                .count();
        let active_conns = self.store.connections.len();

        let primary_nav: [(ActivePage, KubaiIconName, &'static str, Option<usize>); 4] = [
            (
                ActivePage::Dashboard,
                KubaiIconName::Gauge,
                dict.nav_dashboard,
                None,
            ),
            (
                ActivePage::Nodes,
                KubaiIconName::Server,
                dict.nav_nodes,
                Some(self.store.bundle.nodes.len()),
            ),
            (
                ActivePage::Chains,
                KubaiIconName::Waypoints,
                dict.nav_chains,
                Some(self.store.bundle.chains.len()),
            ),
            (
                ActivePage::Rules,
                KubaiIconName::Sliders,
                dict.nav_rules,
                Some(enabled_rules),
            ),
        ];

        let system_nav: [(ActivePage, KubaiIconName, &'static str, Option<usize>); 2] = [
            (
                ActivePage::Monitor,
                KubaiIconName::Activity,
                dict.nav_monitor,
                if active_conns > 0 {
                    Some(active_conns)
                } else {
                    None
                },
            ),
            (
                ActivePage::Settings,
                KubaiIconName::Settings,
                dict.nav_settings,
                None,
            ),
        ];

        let render_nav_row = |(page, icon, title, count): (
            ActivePage,
            KubaiIconName,
            &'static str,
            Option<usize>,
        ),
                              cx: &mut Context<Self>| {
            let selected = active_page == page;
            h_flex()
                .id(SharedString::from(format!("nav-{page:?}")))
                .w_full()
                .h(px(34.))
                .min_w_0()
                .px_2p5()
                .rounded(px(6.))
                .justify_between()
                .items_center()
                .gap_2()
                .cursor_pointer()
                .bg(if selected {
                    theme.sidebar_accent
                } else {
                    transparent_black()
                })
                .hover(|s| {
                    if selected {
                        s.bg(theme.sidebar_accent)
                    } else {
                        s.bg(theme.sidebar_accent.opacity(0.45))
                    }
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.store.active_page = page;
                    cx.notify();
                }))
                .child(
                    h_flex()
                        .min_w_0()
                        .items_center()
                        .gap_2p5()
                        .child(
                            KubaiIcon::new(SharedString::from(format!("nav-ico-{page:?}")), icon)
                                .size(px(16.5))
                                .on_sidebar(selected, cx),
                        )
                        .child(
                            div()
                                .text_sm()
                                .font_weight(if selected {
                                    FontWeight::MEDIUM
                                } else {
                                    FontWeight::NORMAL
                                })
                                .text_color(if selected {
                                    theme.foreground
                                } else {
                                    theme.muted_foreground
                                })
                                .whitespace_nowrap()
                                .child(title),
                        ),
                )
                .when(!compact, |el| {
                    el.when_some(count, |el, n| {
                        el.child(
                            div()
                                .font_family(MONO_FONT)
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(n.to_string()),
                        )
                    })
                })
                .with_kubai_hover()
        };

        let iface = self
            .store
            .network_guard
            .as_ref()
            .and_then(|g| g.primary_interface.clone())
            .or_else(|| self.store.service_status.active_interface.clone())
            .unwrap_or_else(|| "auto".to_string());

        let primary_rows: Vec<_> = primary_nav
            .into_iter()
            .map(|item| render_nav_row(item, cx))
            .collect();
        let system_rows: Vec<_> = system_nav
            .into_iter()
            .map(|item| render_nav_row(item, cx))
            .collect();

        v_flex()
            .w(sidebar_w)
            .h_full()
            .min_h_0()
            .flex_shrink_0()
            .px_3()
            .py_3()
            .bg(theme.sidebar)
            .border_r_1()
            .border_color(theme.sidebar_border)
            .justify_between()
            .child(
                v_flex()
                    .id("sidebar-nav-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .gap_4()
                    .child(
                        v_flex()
                            .gap_1()
                            .child(
                                div()
                                    .px_2p5()
                                    .pb_1()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(dict.nav_group_proxy),
                            )
                            .children(primary_rows),
                    )
                    .child(
                        v_flex()
                            .gap_1()
                            .child(
                                div()
                                    .px_2p5()
                                    .pb_1()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(dict.nav_group_system),
                            )
                            .children(system_rows),
                    ),
            )
            .child(
                h_flex()
                    .flex_shrink_0()
                    .pt_3()
                    .px_2()
                    .border_t_1()
                    .border_color(theme.sidebar_border)
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .child(
                        h_flex()
                            .min_w_0()
                            .items_center()
                            .gap_2()
                            .child(live_dot(if self.store.service_connected {
                                theme.success
                            } else {
                                theme.warning
                            }))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .whitespace_nowrap()
                                    .child(if self.store.service_connected {
                                        tr(lang, "守护服务在线", "Service Online")
                                    } else {
                                        tr(lang, "离线编辑模式", "Offline Mode")
                                    }),
                            ),
                    )
                    .when(!compact, |el| {
                        el.child(
                            div()
                                .font_family(MONO_FONT)
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(iface),
                        )
                    }),
            )
    }

    /// Persistent global runtime control bar pinned at the top of every page,
    /// with 3-State Routing Mode Segmented Bar (`规则`/`全局`/`直连`), Outbound Picker (with `策略组`),
    /// and Core/Engine quick switcher.
    fn render_runtime_strip(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let store = &self.store;
        let lang = store.ui_lang;
        let dict = strings(lang);
        let proxy_state = store.service_status.state;
        let is_running = proxy_state == ProxyRunState::Running;
        let app_entity = cx.entity().clone();
        let app_entity_mode = cx.entity().clone();

        let (dot_color, state_label) = match proxy_state {
            ProxyRunState::Running => (theme.success, dict.status_running),
            ProxyRunState::Starting => (theme.warning, dict.status_starting),
            ProxyRunState::Stopping => (theme.warning, tr(lang, "停止中", "Stopping")),
            ProxyRunState::Reconciling => (theme.warning, tr(lang, "切网恢复中", "Reconciling")),
            ProxyRunState::Degraded => (theme.danger, dict.status_degraded),
            ProxyRunState::Stopped => (theme.muted_foreground, dict.status_stopped),
        };

        let routing_modes = RoutingMode::all();
        let active_routing_mode = store.effective_routing_mode();
        let selected_routing_idx = routing_modes
            .iter()
            .position(|m| *m == active_routing_mode)
            .unwrap_or(0);

        let routing_tabs = TabBar::new("global-routing-mode-tabs")
            .segmented()
            .xsmall()
            .selected_index(selected_routing_idx)
            .on_click(cx.listener(move |this, idx: &usize, _, cx| {
                if let Some(&mode) = routing_modes.get(*idx) {
                    this.store.set_routing_mode(mode);
                    cx.notify();
                }
            }))
            .child(Tab::new().label(tr(lang, "规则", "Rule")))
            .child(Tab::new().label(tr(lang, "全局", "Global")))
            .child(Tab::new().label(tr(lang, "直连", "Direct")));

        let active_core = store.effective_active_core();
        let active_mode = store.effective_engine_mode();
        let mode_short = match active_mode {
            EngineMode::UtunSplit => {
                if cfg!(target_os = "macos") {
                    tr(lang, "utun 分流", "utun TUN")
                } else {
                    tr(lang, "TUN 分流", "TUN")
                }
            }
            EngineMode::SystemProxy => dict.engine_system_proxy,
            EngineMode::NeAppProxy => dict.engine_ne,
            EngineMode::WinDivert => tr(lang, "Wintun 进程分流", "Wintun Split"),
        };
        let current_outbound = store.effective_default_outbound();
        let outbound_label = store.describe_target_with_resolution(&current_outbound);
        let mismatch_banner = store.runtime_mismatch_banner();
        let whitelist_only = store.bundle.runtime.app_whitelist_only;

        let latest_tick = store.traffic_history.back();
        let down_rate = latest_tick.map(|t| t.down_bytes_per_sec).unwrap_or(0);
        let up_rate = latest_tick.map(|t| t.up_bytes_per_sec).unwrap_or(0);

        let outbound_icon = match current_outbound {
            OutboundTarget::Direct => KubaiIconName::Globe,
            OutboundTarget::Chain(_) => KubaiIconName::Route,
            OutboundTarget::Group(_) => KubaiIconName::Layers,
            OutboundTarget::Node(_) | OutboundTarget::DefaultOutbound => KubaiIconName::Router,
            OutboundTarget::Block => KubaiIconName::OctagonX,
        };
        let outbound_dropdown = Button::new("global-outbound-picker")
            .xsmall()
            .ghost()
            .child(
                KubaiIcon::new("ico-global-outbound", outbound_icon)
                    .size(px(13.5))
                    .color(theme.primary)
                    .surface(theme.background),
            )
            // Long node / group names are cut with an ellipsis (full name in the tooltip) so the
            // strip keeps a stable width.
            .child(
                div()
                    .max_w(px(OUTBOUND_LABEL_MAX_W))
                    .truncate()
                    .child(format!("{}: {outbound_label}", tr(lang, "出口", "Exit"))),
            )
            .child("▾")
            .tooltip(outbound_label.clone())
            .dropdown_menu(move |mut menu, _, cx| {
                let is_direct = matches!(current_outbound, OutboundTarget::Direct);
                let ent = app_entity.clone();
                menu = menu
                    .scrollable(true)
                    .item(PopupMenuItem::label(tr(
                        lang,
                        "全局默认出口",
                        "Global Default Outbound",
                    )))
                    .item(
                        PopupMenuItem::new(tr(lang, "物理网卡直连", "Direct Interface"))
                            .checked(is_direct)
                            .on_click(move |_, _, cx| {
                                ent.update(cx, |this, cx| {
                                    this.store.set_default_outbound(OutboundTarget::Direct);
                                    cx.notify();
                                });
                            }),
                    );

                let (groups_menu, nodes_menu, chains_menu) = {
                    let store = &app_entity.read(cx).store;
                    let dis_suffix = tr(lang, " [订阅已禁用]", " [Sub Disabled]");
                    let groups_menu: Vec<_> = store
                        .bundle
                        .proxy_groups
                        .iter()
                        .filter(|g| {
                            !store.is_group_in_disabled_sub(g.id)
                                || current_outbound == OutboundTarget::Group(g.id)
                        })
                        .map(|g| {
                            let resolved_cnt = store.group_active_matching_nodes(g).len()
                                + g.sub_groups.len()
                                + g.chains.len();
                            let mut name = g.name.clone();
                            if store.is_group_in_disabled_sub(g.id) {
                                name.push_str(dis_suffix);
                            }
                            (g.id, name, g.kind.display_name(), resolved_cnt)
                        })
                        .collect();
                    let mut nodes_menu: Vec<_> = store
                        .bundle
                        .nodes
                        .iter()
                        .filter(|n| !store.is_node_in_disabled_sub(n.id))
                        .take(200)
                        .map(|n| (n.id, n.name.clone(), n.protocol_kind().short_badge()))
                        .collect();
                    if let OutboundTarget::Node(cur_nid) = current_outbound
                        && !nodes_menu.iter().any(|(id, _, _)| *id == cur_nid)
                        && let Some(n) = store.bundle.nodes.iter().find(|n| n.id == cur_nid)
                    {
                        let mut name = n.name.clone();
                        if store.is_node_in_disabled_sub(n.id) {
                            name.push_str(dis_suffix);
                        }
                        nodes_menu.push((n.id, name, n.protocol_kind().short_badge()));
                    }
                    let chains_menu: Vec<_> = store
                        .bundle
                        .chains
                        .iter()
                        .filter(|c| {
                            !store.is_chain_disabled(c.id)
                                || current_outbound == OutboundTarget::Chain(c.id)
                        })
                        .map(|c| {
                            let mut name = c.name.clone();
                            if store.is_chain_disabled(c.id) {
                                name.push_str(dis_suffix);
                            }
                            (c.id, name, c.hop_len())
                        })
                        .collect();
                    (groups_menu, nodes_menu, chains_menu)
                };

                if !groups_menu.is_empty() {
                    menu = menu
                        .item(PopupMenuItem::separator())
                        .item(PopupMenuItem::label(tr(lang, "策略组", "Policy Groups")));
                    for (gid, name, kind_label, count) in groups_menu {
                        let selected = current_outbound == OutboundTarget::Group(gid);
                        let ent = app_entity.clone();
                        menu = menu.item(
                            PopupMenuItem::new(format!("{name}  [{kind_label} / {count}]"))
                                .checked(selected)
                                .on_click(move |_, _, cx| {
                                    ent.update(cx, |this, cx| {
                                        this.store.set_default_outbound(OutboundTarget::Group(gid));
                                        cx.notify();
                                    });
                                }),
                        );
                    }
                }

                if !nodes_menu.is_empty() {
                    menu = menu
                        .item(PopupMenuItem::separator())
                        .item(PopupMenuItem::label(tr(lang, "节点列表", "Nodes")));
                    for (nid, name, badge) in nodes_menu {
                        let selected = current_outbound == OutboundTarget::Node(nid);
                        let ent = app_entity.clone();
                        menu = menu.item(
                            PopupMenuItem::new(format!("{name}  [{badge}]"))
                                .checked(selected)
                                .on_click(move |_, _, cx| {
                                    ent.update(cx, |this, cx| {
                                        this.store.set_default_outbound(OutboundTarget::Node(nid));
                                        cx.notify();
                                    });
                                }),
                        );
                    }
                }

                if !chains_menu.is_empty() {
                    menu = menu
                        .item(PopupMenuItem::separator())
                        .item(PopupMenuItem::label(tr(lang, "链式代理", "Proxy Chains")));
                    for (cid, name, hops) in chains_menu {
                        let selected = current_outbound == OutboundTarget::Chain(cid);
                        let ent = app_entity.clone();
                        let hop_lbl = match lang {
                            UiLang::ZhCn => format!("{name}  [{hops} 跳]"),
                            UiLang::EnUs => format!("{name}  [{hops} hops]"),
                        };
                        menu = menu.item(PopupMenuItem::new(hop_lbl).checked(selected).on_click(
                            move |_, _, cx| {
                                ent.update(cx, |this, cx| {
                                    this.store.set_default_outbound(OutboundTarget::Chain(cid));
                                    cx.notify();
                                });
                            },
                        ));
                    }
                }
                menu
            });

        let ne_available = self.store.engine_mode_available(EngineMode::NeAppProxy);
        let windivert_available = self.store.engine_mode_available(EngineMode::WinDivert);
        let mode_available = move |mode: EngineMode| match mode {
            EngineMode::NeAppProxy => ne_available,
            EngineMode::WinDivert => windivert_available,
            _ => true,
        };
        let core_mode_icon = if matches!(active_mode, EngineMode::UtunSplit | EngineMode::WinDivert)
        {
            KubaiIconName::Shield
        } else {
            KubaiIconName::Cpu
        };
        let core_mode_dropdown = Button::new("global-core-mode-picker")
            .xsmall()
            .ghost()
            .child(
                KubaiIcon::new("ico-global-core-mode", core_mode_icon)
                    .size(px(13.5))
                    .color(theme.foreground)
                    .surface(theme.background),
            )
            .child(format!("{} · {} ▾", active_core.display_name(), mode_short))
            .dropdown_menu(move |mut menu, _, _| {
                menu = menu.scrollable(true).item(PopupMenuItem::label(tr(
                    lang,
                    "代理内核",
                    "Proxy Core",
                )));
                for kind in CoreKind::all() {
                    let ent = app_entity_mode.clone();
                    menu = menu.item(
                        PopupMenuItem::new(kind.display_name())
                            .checked(active_core == kind)
                            .on_click(move |_, _, cx| {
                                ent.update(cx, |this, cx| {
                                    this.store.set_active_core(kind);
                                    cx.notify();
                                });
                            }),
                    );
                }
                menu = menu
                    .item(PopupMenuItem::separator())
                    .item(PopupMenuItem::label(tr(
                        lang,
                        "分流引擎模式",
                        "Interception Engine",
                    )));
                for (mode, label) in [
                    (
                        EngineMode::SystemProxy,
                        tr(
                            lang,
                            "系统代理（免提权即用）",
                            "System Proxy (Unprivileged)",
                        ),
                    ),
                    (
                        EngineMode::UtunSplit,
                        if cfg!(target_os = "macos") {
                            tr(
                                lang,
                                "utun 全局分流（需 root 守护）",
                                "utun Global TUN (Privileged)",
                            )
                        } else {
                            tr(
                                lang,
                                "TUN 全局分流（需系统守护）",
                                "Global TUN (Privileged)",
                            )
                        },
                    ),
                    (
                        EngineMode::WinDivert,
                        tr(
                            lang,
                            "Wintun 进程分流（需系统守护）",
                            "Wintun Per-Process Split (Privileged)",
                        ),
                    ),
                    (
                        EngineMode::NeAppProxy,
                        tr(lang, "Network Extension（签名扩展）", "Network Extension"),
                    ),
                ] {
                    if mode != active_mode && !mode_available(mode) {
                        continue;
                    }
                    let ent = app_entity_mode.clone();
                    menu = menu.item(
                        PopupMenuItem::new(label)
                            .checked(active_mode == mode)
                            .on_click(move |_, _, cx| {
                                ent.update(cx, |this, cx| {
                                    this.store.set_engine_mode(mode);
                                    cx.notify();
                                });
                            }),
                    );
                }
                menu
            });

        // The right cluster has a constant width (fixed-width rate cells), so the row wraps only
        // when the window is narrow, never because the traffic rates changed.
        h_flex()
            .w_full()
            .min_w_0()
            .flex_shrink_0()
            .flex_wrap()
            .justify_between()
            .items_center()
            .gap_3()
            .px_7()
            .py_2()
            .bg(theme.background)
            .border_b_1()
            .border_color(theme.border.opacity(0.8))
            .child(
                h_flex()
                    .min_w_0()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .pr_1()
                            .child(live_dot(dot_color))
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(theme.foreground)
                                    .child(state_label),
                            ),
                    )
                    .child(routing_tabs)
                    .child(div().text_xs().text_color(theme.border).child("/"))
                    .child(outbound_dropdown.with_kubai_hover())
                    .child(div().text_xs().text_color(theme.border).child("/"))
                    .child(core_mode_dropdown.with_kubai_hover())
                    .when(whitelist_only, |el| {
                        el.child(
                            div()
                                .id("strip-app-whitelist-pill")
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.active_page = ActivePage::Rules;
                                    this.store.rules_tab = RulesTab::Apps;
                                    cx.notify();
                                }))
                                .child(status_pill(
                                    tr(lang, "仅应用白名单", "App Whitelist"),
                                    theme.warning,
                                )),
                        )
                    })
                    .when_some(mismatch_banner, |el, banner| {
                        el.child(
                            Button::new("strip-runtime-mismatch")
                                .xsmall()
                                .ghost()
                                .tooltip(banner)
                                .child(status_pill(
                                    tr(lang, "配置未同步", "Out of Sync"),
                                    theme.danger,
                                ))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store.active_page = ActivePage::Dashboard;
                                    cx.notify();
                                })),
                        )
                    }),
            )
            .child(
                h_flex()
                    .flex_shrink_0()
                    .items_center()
                    .gap_3()
                    .child(
                        // Fixed-width cells: changing rates never resize the row.
                        h_flex()
                            .flex_shrink_0()
                            .items_center()
                            .gap_2()
                            .font_family(MONO_FONT)
                            .text_xs()
                            .whitespace_nowrap()
                            .text_color(if is_running {
                                theme.foreground
                            } else {
                                theme.muted_foreground
                            })
                            .child(rate_cell("↓", down_rate))
                            .child(rate_cell("↑", up_rate)),
                    )
                    .child(
                        Button::new("global-copy-shell-env")
                            .xsmall()
                            .ghost()
                            .child(
                                KubaiIcon::new("ico-global-shell-env", KubaiIconName::Terminal)
                                    .size(px(13.5))
                                    .color(theme.muted_foreground)
                                    .surface(theme.background),
                            )
                            .child(tr(lang, "终端代理", "Shell Env"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                let cmd = this.store.shell_proxy_export_cmd();
                                cx.write_to_clipboard(ClipboardItem::new_string(cmd));
                                this.store.set_notice("已复制终端代理环境变量命令", false);
                                cx.notify();
                            }))
                            .with_kubai_hover(),
                    )
                    .child({
                        let is_stopped = proxy_state == ProxyRunState::Stopped;
                        let (btn_label, icon_color) = match proxy_state {
                            ProxyRunState::Stopped => (dict.action_start_proxy, theme.primary),
                            ProxyRunState::Starting => {
                                (tr(lang, "取消启动", "Cancel Start"), theme.warning)
                            }
                            ProxyRunState::Stopping => {
                                (tr(lang, "停止中...", "Stopping..."), theme.muted_foreground)
                            }
                            ProxyRunState::Running
                            | ProxyRunState::Reconciling
                            | ProxyRunState::Degraded => (dict.action_stop_proxy, theme.danger),
                        };
                        let icon = if !is_stopped {
                            KubaiIcon::new("ico-global-proxy-toggle", KubaiIconName::Stop)
                                .size(px(13.5))
                                .color(icon_color)
                                .surface(theme.background)
                                .pulse_key(2)
                        } else {
                            KubaiIcon::new("ico-global-proxy-toggle", KubaiIconName::Power)
                                .size(px(13.5))
                                .on_primary(cx)
                                .pulse_key(1)
                        };
                        let btn = Button::new("global-toggle-proxy")
                            .small()
                            .child(icon)
                            .child(btn_label)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.store.toggle_proxy();
                                cx.notify();
                            }));
                        if !is_stopped {
                            btn.outline().with_kubai_hover()
                        } else {
                            btn.primary().with_kubai_hover()
                        }
                    }),
            )
    }
}

/// Widest label the outbound picker shows before truncating.
const OUTBOUND_LABEL_MAX_W: f32 = 260.;
/// Fits an arrow plus the longest `format_rate_compact` output ("↓ 99.9 KB/s", eleven characters
/// of the monospace `text_xs` font).
const RATE_CELL_W: f32 = 82.;

fn rate_cell(arrow: &'static str, bytes_per_sec: u64) -> Div {
    div()
        .w(px(RATE_CELL_W))
        .flex_shrink_0()
        .overflow_hidden()
        .child(format!("{arrow} {}", format_rate_compact(bytes_per_sec)))
}

impl Render for CoreFlowApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.store.sync_telemetry_subscription(true);
        if let Some(files) = self.store.pending_custom_themes.take() {
            let count = crate::theme_hub::apply_custom_theme_files(files, cx);
            let fam = self.store.bundle.runtime.config_override.theme_name.clone();
            let pref = self
                .store
                .bundle
                .runtime
                .config_override
                .theme_mode_pref
                .clone();
            crate::theme_hub::apply_theme_selection(&fam, &pref, Some(window), cx);
            let msg = match self.store.ui_lang {
                UiLang::ZhCn => format!("已扫描并加载 {count} 个自定义 JSON 主题"),
                UiLang::EnUs => format!("Loaded {count} custom JSON themes"),
            };
            self.store.set_notice(msg, false);
        }
        if self.store.sync_inputs_pending {
            self.store.sync_inputs_pending = false;
            self.sync_settings_inputs(window, cx);
        }
        if self.store.pending_focus_search {
            self.store.pending_focus_search = false;
            let fh = self.node_search_input.focus_handle(cx);
            fh.focus(window, cx);
        }

        let theme = cx.theme().clone();
        let is_dark = theme.mode.is_dark();
        let lang = self.store.ui_lang;
        let notice = self.store.notice.clone();
        let viewport_w = window.viewport_size().width;
        let compact_sidebar = viewport_w < px(900.);

        let page_content: AnyElement = match self.store.active_page {
            ActivePage::Dashboard => render_dashboard(self, cx).into_any_element(),
            ActivePage::Nodes => render_nodes(self, window, cx).into_any_element(),
            ActivePage::Chains => render_chains(self, cx).into_any_element(),
            ActivePage::Rules => render_rules(self, cx).into_any_element(),
            ActivePage::Monitor => render_monitor(self, cx).into_any_element(),
            ActivePage::Settings => render_settings(self, cx).into_any_element(),
        };

        let editor_drawer = render_node_editor_drawer(self, window, cx);

        v_flex()
            .id("coreflow-root")
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|this, _: &NavDashboard, _, cx| {
                this.store.active_page = ActivePage::Dashboard;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &NavNodes, _, cx| {
                this.store.active_page = ActivePage::Nodes;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &NavChains, _, cx| {
                this.store.active_page = ActivePage::Chains;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &NavRules, _, cx| {
                this.store.active_page = ActivePage::Rules;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &NavMonitor, _, cx| {
                this.store.active_page = ActivePage::Monitor;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &NavSettings, _, cx| {
                this.store.active_page = ActivePage::Settings;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &QuickSearch, window, cx| {
                this.store.active_page = ActivePage::Nodes;
                this.store.nodes_tab = NodesTab::SingleNodes;
                let fh = this.node_search_input.focus_handle(cx);
                fh.focus(window, cx);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &NewNode, window, cx| {
                this.store.active_page = ActivePage::Nodes;
                this.store.nodes_tab = NodesTab::SingleNodes;
                this.node_editor = Some(NodeEditorState::open_new(window, cx));
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ProbeNodes, _, cx| {
                this.store.trigger_tcping_all();
                cx.notify();
            }))
            .on_action(cx.listener(|_, _: &CloseOrHideWindow, window, _| {
                window.remove_window();
            }))
            .on_action(cx.listener(|_, _: &QuitApp, _, cx| {
                cx.quit();
            }))
            .on_action(cx.listener(|this, _: &DismissOverlay, _, cx| {
                if this.node_editor.is_some() {
                    this.node_editor = None;
                    cx.notify();
                } else if this.store.qr_preview.is_some() {
                    this.store.qr_preview = None;
                    cx.notify();
                } else if this.store.vps_preview.is_some() {
                    this.store.vps_preview = None;
                    cx.notify();
                } else if this.store.compiled_preview.is_some() {
                    this.store.compiled_preview = None;
                    cx.notify();
                } else if this.store.notice.is_some() {
                    this.store.notice = None;
                    cx.notify();
                }
            }))
            .relative()
            .size_full()
            .overflow_hidden()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(
                TitleBar::new().child(
                    h_flex()
                        .w_full()
                        .min_w_0()
                        .justify_between()
                        .items_center()
                        .gap_3()
                        .pr_3()
                        .overflow_hidden()
                        .child(
                            h_flex()
                                .min_w_0()
                                .items_center()
                                .gap_1p5()
                                .overflow_hidden()
                                .child(
                                    Icon::default()
                                        .data(include_bytes!(
                                            "../../../platforms/macos/brand-mark.svg"
                                        ))
                                        .size(px(15.))
                                        .text_color(theme.primary),
                                )
                                .child(
                                    div()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_xs()
                                        .font_medium()
                                        .text_color(theme.foreground)
                                        .child("CoreFlow"),
                                ),
                        )
                        .child(
                            h_flex()
                                .flex_shrink_0()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .whitespace_nowrap()
                                        .font_family(MONO_FONT)
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(format!(
                                            "127.0.0.1:{}",
                                            self.store.effective_mixed_port()
                                        )),
                                )
                                .child(
                                    Button::new("titlebar-lang-toggle")
                                        .xsmall()
                                        .ghost()
                                        .child(
                                            KubaiIcon::new(
                                                "ico-titlebar-lang",
                                                KubaiIconName::Globe,
                                            )
                                            .size(px(13.))
                                            .color(theme.muted_foreground)
                                            .surface(theme.title_bar)
                                            .pulse_key(if lang == UiLang::ZhCn { 1 } else { 2 }),
                                        )
                                        .child(lang.short_badge())
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.store.toggle_ui_language();
                                            cx.notify();
                                        }))
                                        .with_kubai_hover(),
                                )
                                .child(
                                    Button::new("titlebar-theme-toggle")
                                        .xsmall()
                                        .ghost()
                                        .compact()
                                        .child(
                                            KubaiIcon::new(
                                                "ico-titlebar-theme",
                                                if is_dark {
                                                    KubaiIconName::Sun
                                                } else {
                                                    KubaiIconName::Moon
                                                },
                                            )
                                            .size(px(14.5))
                                            .color(if is_dark {
                                                theme.warning
                                            } else {
                                                theme.primary
                                            })
                                            .surface(theme.title_bar)
                                            .pulse_key(if is_dark { 1 } else { 2 }),
                                        )
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            let next_pref = if Theme::global(cx).mode.is_dark() {
                                                "light"
                                            } else {
                                                "dark"
                                            };
                                            let fam = this
                                                .store
                                                .bundle
                                                .runtime
                                                .config_override
                                                .theme_name
                                                .clone();
                                            this.store.set_theme_preferences(&fam, next_pref);
                                            crate::theme_hub::apply_theme_selection(
                                                &fam,
                                                next_pref,
                                                Some(window),
                                                cx,
                                            );
                                        }))
                                        .with_kubai_hover(),
                                ),
                        ),
                ),
            )
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .w_full()
                    .overflow_hidden()
                    .child(self.render_sidebar(compact_sidebar, cx))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .h_full()
                            .overflow_hidden()
                            .child(self.render_runtime_strip(cx))
                            .when_some(self.store.pending_deep_link.clone(), |el, pending_url| {
                                let display_url = if self.store.bundle.runtime.privacy_mask_hosts {
                                    coreflow_ir::mask_host(&pending_url)
                                } else {
                                    pending_url.clone()
                                };
                                el.child(
                                    h_flex()
                                        .w_full()
                                        .min_w_0()
                                        .flex_shrink_0()
                                        .justify_between()
                                        .items_center()
                                        .gap_3()
                                        .px_7()
                                        .py_2p5()
                                        .bg(theme.warning.opacity(0.10))
                                        .border_b_1()
                                        .border_color(theme.warning.opacity(0.35))
                                        .child(
                                            h_flex()
                                                .flex_1()
                                                .min_w_0()
                                                .items_center()
                                                .gap_2()
                                                .child(
                                                    KubaiIcon::new(
                                                        "ico-deeplink-warn",
                                                        KubaiIconName::ShieldAlert,
                                                    )
                                                    .size(px(15.))
                                                    .color(theme.warning)
                                                    .surface(theme.background),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .text_xs()
                                                        .text_color(theme.foreground)
                                                        .child(format!(
                                                            "{}{display_url}",
                                                            tr(
                                                                lang,
                                                                "收到外部订阅导入请求，确认拉取？",
                                                                "Confirm external subscription import: "
                                                            )
                                                        )),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .flex_shrink_0()
                                                .items_center()
                                                .gap_2()
                                                .child(
                                                    Button::new("confirm-deep-link")
                                                        .xsmall()
                                                        .primary()
                                                        .label(tr(lang, "确认导入", "Confirm Import"))
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            this.store.confirm_pending_deep_link();
                                                            cx.notify();
                                                        }))
                                                        .with_kubai_hover(),
                                                )
                                                .child(
                                                    Button::new("dismiss-deep-link")
                                                        .xsmall()
                                                        .ghost()
                                                        .label(tr(lang, "忽略", "Ignore"))
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            this.store.dismiss_pending_deep_link();
                                                            cx.notify();
                                                        }))
                                                        .with_kubai_hover(),
                                                ),
                                        ),
                                )
                            })
                            .when_some(notice, |el, (msg, is_err)| {
                                let tone = if is_err { theme.danger } else { theme.primary };
                                el.child(
                                    h_flex()
                                        .w_full()
                                        .min_w_0()
                                        .flex_shrink_0()
                                        .justify_between()
                                        .items_center()
                                        .gap_3()
                                        .px_7()
                                        .py_2()
                                        .bg(tone.opacity(0.08))
                                        .border_b_1()
                                        .border_color(tone.opacity(0.25))
                                        .child(
                                            h_flex()
                                                .flex_1()
                                                .min_w_0()
                                                .items_center()
                                                .gap_2()
                                                .child(
                                                    KubaiIcon::new(
                                                        "ico-notice-status",
                                                        if is_err {
                                                            KubaiIconName::ShieldAlert
                                                        } else {
                                                            KubaiIconName::CircleCheck
                                                        },
                                                    )
                                                    .size(px(14.5))
                                                    .color(tone)
                                                    .surface(theme.background),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .text_xs()
                                                        .text_color(theme.foreground)
                                                        .child(msg),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .id("dismiss-notice")
                                                .flex_shrink_0()
                                                .items_center()
                                                .gap_1()
                                                .cursor_pointer()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.store.notice = None;
                                                    cx.notify();
                                                }))
                                                .child(
                                                    KubaiIcon::new(
                                                        "ico-notice-dismiss",
                                                        KubaiIconName::CircleX,
                                                    )
                                                    .size(px(13.))
                                                    .color(theme.muted_foreground)
                                                    .surface(theme.background),
                                                )
                                                .child(tr(lang, "关闭", "Dismiss"))
                                                .with_kubai_hover(),
                                        ),
                                )
                            })
                            .child(
                                v_flex()
                                    .id("main-scroll-pane")
                                    .flex_1()
                                    .min_w_0()
                                    .min_h_0()
                                    .h_full()
                                    .overflow_y_scroll()
                                    .overflow_x_hidden()
                                    .px_7()
                                    .py_6()
                                    .child(
                                        v_flex()
                                            .w_full()
                                            .min_w_0()
                                            .max_w(px(1360.))
                                            .mx_auto()
                                            .gap_6()
                                            .pb_6()
                                            .child(page_content),
                                    ),
                            ),
                    ),
            )
            .when_some(editor_drawer, |el, drawer| el.child(drawer))
    }
}
