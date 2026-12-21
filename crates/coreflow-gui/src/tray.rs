use std::collections::HashMap;

use coreflow_ir::{
    ChainId, EngineMode, GroupId, NodeId, OutboundTarget, ProxyRunState, RoutingMode,
};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use crate::i18n::{UiLang, routing_mode_label, tr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayAction {
    ToggleProxy,
    SetRoutingMode(RoutingMode),
    SetEngineMode(EngineMode),
    SelectOutbound(OutboundTarget),
    RefreshAllSubs,
    CopyShellEnv,
    RecoverNetwork,
    ShowWindow,
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayMenuSnapshot {
    pub lang: UiLang,
    pub state: ProxyRunState,
    pub routing_mode: RoutingMode,
    pub engine_mode: EngineMode,
    pub available_engines: Vec<EngineMode>,
    pub default_outbound: OutboundTarget,
    pub groups: Vec<(GroupId, String)>,
    pub chains: Vec<(ChainId, String, Option<u32>)>,
    pub nodes: Vec<(NodeId, String, &'static str, Option<u32>)>,
}

/// Structural shape of the native menu. Only changes to language or the ordered list of IDs
/// require calling `tray.set_menu(...)`; state, selection, and latency updates mutate items in-place
/// so an open macOS Menu Bar dropdown is never abruptly dismissed or invalidated.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TrayTopologyKey {
    lang: UiLang,
    engine_modes: Vec<EngineMode>,
    group_ids: Vec<GroupId>,
    chain_ids: Vec<ChainId>,
    node_ids: Vec<NodeId>,
}

impl TrayTopologyKey {
    fn from_snapshot(snap: &TrayMenuSnapshot) -> Self {
        Self {
            lang: snap.lang,
            engine_modes: snap.available_engines.clone(),
            group_ids: snap.groups.iter().map(|(id, _)| *id).collect(),
            chain_ids: snap.chains.iter().map(|(id, _, _)| *id).collect(),
            node_ids: snap.nodes.iter().map(|(id, _, _, _)| *id).collect(),
        }
    }
}

struct TrayLiveHandles {
    toggle_item: MenuItem,
    mode_submenu: Submenu,
    routing_items: Vec<(RoutingMode, CheckMenuItem)>,
    engine_items: Vec<(EngineMode, CheckMenuItem)>,
    direct_item: CheckMenuItem,
    group_items: Vec<(GroupId, CheckMenuItem)>,
    chain_items: Vec<(ChainId, CheckMenuItem)>,
    node_items: Vec<(NodeId, CheckMenuItem)>,
}

pub struct MacTrayController {
    tray: TrayIcon,
    actions_by_id: HashMap<String, TrayAction>,
    handles: Option<TrayLiveHandles>,
    last_topology: Option<TrayTopologyKey>,
    last_revision: u64,
    last_snapshot: Option<TrayMenuSnapshot>,
    last_speed_key: Option<(bool, u64, u64)>,
    last_speed_title: Option<String>,
}

impl MacTrayController {
    /// Initializes a native Menu Bar / System Tray icon with dynamic submenus & live throughput title support.
    pub fn try_new() -> Option<Self> {
        let mut actions_by_id = HashMap::new();
        let initial_snap = TrayMenuSnapshot {
            lang: UiLang::ZhCn,
            state: ProxyRunState::Stopped,
            routing_mode: RoutingMode::Rule,
            engine_mode: EngineMode::UtunSplit,
            available_engines: vec![EngineMode::UtunSplit, EngineMode::SystemProxy],
            default_outbound: OutboundTarget::Direct,
            groups: Vec::new(),
            chains: Vec::new(),
            nodes: Vec::new(),
        };
        let topology = TrayTopologyKey::from_snapshot(&initial_snap);
        let (menu, handles) = build_dynamic_menu(&initial_snap, &mut actions_by_id);

        let icon = build_template_icon()?;
        let builder = TrayIconBuilder::new()
            .with_tooltip("CoreFlow · Cross-Platform Native Proxy Client")
            .with_menu(Box::new(menu));
        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(icon);
        #[cfg(not(target_os = "macos"))]
        let builder = builder.with_icon(icon);
        let tray = builder.build().ok()?;

        Some(Self {
            tray,
            actions_by_id,
            handles: Some(handles),
            last_topology: Some(topology),
            last_revision: 0,
            last_snapshot: Some(initial_snap),
            last_speed_key: None,
            last_speed_title: None,
        })
    }

    /// Checks `store.tray_revision` in O(1) before allocating a `TrayMenuSnapshot`.
    pub fn sync_if_needed(&mut self, store: &crate::store::AppStore) {
        if self.last_revision == store.tray_revision {
            return;
        }
        self.last_revision = store.tray_revision;
        let snap = Self::capture_snapshot(store);
        self.sync_menu(snap);
    }

    /// Updates the tray menu: mutates item labels and checkmarks in-place when topology is unchanged,
    /// and rebuilds the native `Menu` only when groups/chains/nodes or UI language structurally change.
    pub fn sync_menu(&mut self, snap: TrayMenuSnapshot) {
        if self.last_snapshot.as_ref() == Some(&snap) {
            return;
        }
        let next_topology = TrayTopologyKey::from_snapshot(&snap);
        if self.last_topology.as_ref() == Some(&next_topology)
            && let Some(handles) = &self.handles
        {
            update_handles_in_place(handles, &snap);
            self.last_snapshot = Some(snap);
            return;
        }

        let mut next_map = HashMap::new();
        let (menu, handles) = build_dynamic_menu(&snap, &mut next_map);
        self.tray.set_menu(Some(Box::new(menu)));
        self.actions_by_id = next_map;
        self.handles = Some(handles);
        self.last_topology = Some(next_topology);
        self.last_snapshot = Some(snap);
    }

    /// Updates the compact live speed text beside the macOS Menu Bar icon (e.g. ` ↑12K ↓3.4M`).
    /// Quantizes raw byte rates into display buckets first so `format!` only allocates when visible text changes.
    pub fn sync_speed_title(&mut self, show: bool, running: bool, up_bps: u64, down_bps: u64) {
        let active = show && running;
        let key = if active {
            (
                true,
                quantize_speed_bucket(up_bps),
                quantize_speed_bucket(down_bps),
            )
        } else {
            (false, 0, 0)
        };
        if self.last_speed_key == Some(key) {
            return;
        }
        self.last_speed_key = Some(key);
        let desired = if active {
            Some(format!(
                " ↑{} ↓{}",
                compact_speed(up_bps),
                compact_speed(down_bps)
            ))
        } else {
            None
        };
        if self.last_speed_title == desired {
            return;
        }
        self.tray.set_title(desired.as_deref());
        self.last_speed_title = desired;
    }

    pub fn poll_action(&self) -> Option<TrayAction> {
        let event = MenuEvent::receiver().try_recv().ok()?;
        self.resolve_menu_id(event.id.0.as_str())
    }

    pub fn resolve_menu_id(&self, menu_id: &str) -> Option<TrayAction> {
        self.actions_by_id.get(menu_id).cloned()
    }

    pub fn capture_snapshot(store: &crate::store::AppStore) -> TrayMenuSnapshot {
        let engine_mode = store.effective_engine_mode();
        let default_outbound = store.effective_default_outbound();
        let available_engines: Vec<EngineMode> = [
            EngineMode::UtunSplit,
            EngineMode::SystemProxy,
            EngineMode::WinDivert,
            EngineMode::NeAppProxy,
        ]
        .into_iter()
        .filter(|&eng| eng == engine_mode || store.engine_mode_available(eng))
        .collect();

        let lang = store.ui_lang();
        let disabled_tag = tr(lang, " [已禁用]", " [Disabled]");
        let mut nodes: Vec<_> = store
            .bundle
            .nodes
            .iter()
            .filter(|n| !store.is_node_in_disabled_sub(n.id))
            .take(30)
            .map(|n| {
                let ms = n.probe_cache.http204_ms.or(n.probe_cache.tcping_ms);
                (n.id, n.name.clone(), n.protocol_kind().short_badge(), ms)
            })
            .collect();
        if let OutboundTarget::Node(active_nid) = default_outbound
            && !nodes.iter().any(|(id, _, _, _)| *id == active_nid)
            && let Some(n) = store.bundle.nodes.iter().find(|n| n.id == active_nid)
        {
            let ms = n.probe_cache.http204_ms.or(n.probe_cache.tcping_ms);
            let name = if store.is_node_in_disabled_sub(n.id) {
                format!("{}{disabled_tag}", n.name)
            } else {
                n.name.clone()
            };
            nodes.push((n.id, name, n.protocol_kind().short_badge(), ms));
        }

        let groups: Vec<_> = store
            .bundle
            .proxy_groups
            .iter()
            .filter(|g| {
                !store.is_group_in_disabled_sub(g.id)
                    || default_outbound == OutboundTarget::Group(g.id)
            })
            .map(|g| {
                let mut label = match store.resolve_group_active_target(g.id) {
                    Some(act) => {
                        format!("{} → {}", g.name, store.describe_target_short(&act))
                    }
                    None => g.name.clone(),
                };
                if store.is_group_in_disabled_sub(g.id) {
                    label.push_str(disabled_tag);
                }
                (g.id, label)
            })
            .collect();

        let chains: Vec<_> = store
            .bundle
            .chains
            .iter()
            .filter(|c| {
                !store.is_chain_disabled(c.id) || default_outbound == OutboundTarget::Chain(c.id)
            })
            .map(|c| {
                let ms = store.chain_latencies.get(&c.id).copied().flatten();
                let mut name = c.name.clone();
                if store.is_chain_disabled(c.id) {
                    name.push_str(disabled_tag);
                }
                (c.id, name, ms)
            })
            .collect();

        TrayMenuSnapshot {
            lang,
            state: store.service_status.state,
            routing_mode: store.effective_routing_mode(),
            engine_mode,
            available_engines,
            default_outbound,
            groups,
            chains,
            nodes,
        }
    }
}

fn format_toggle_label(lang: UiLang, state: ProxyRunState) -> &'static str {
    match state {
        ProxyRunState::Running => tr(
            lang,
            "● 代理运行中 — 点击停止",
            "● Proxy Running — Click to Stop",
        ),
        ProxyRunState::Starting => tr(
            lang,
            "◐ 代理启动中 — 点击取消",
            "◐ Proxy Starting — Click to Cancel",
        ),
        ProxyRunState::Stopping => tr(lang, "◐ 代理停止中...", "◐ Proxy Stopping..."),
        ProxyRunState::Reconciling => tr(
            lang,
            "◐ 切网恢复中 — 点击停止",
            "◐ Reconciling Network — Click to Stop",
        ),
        ProxyRunState::Degraded => tr(
            lang,
            "▲ 代理降级异常 — 点击停止",
            "▲ Proxy Degraded — Click to Stop",
        ),
        ProxyRunState::Stopped => tr(
            lang,
            "○ 代理已停止 — 点击启动",
            "○ Proxy Stopped — Click to Start",
        ),
    }
}

fn format_mode_submenu_label(lang: UiLang, mode: RoutingMode) -> String {
    format!(
        "{} ({})",
        tr(lang, "路由模式", "Routing Mode"),
        routing_mode_label(lang, mode)
    )
}

fn format_group_item_label(lang: UiLang, name: &str) -> String {
    format!("{} {name}", tr(lang, "[策略组]", "[Group]"))
}

fn format_chain_item_label(lang: UiLang, name: &str, ms: Option<u32>) -> String {
    let prefix = tr(lang, "[链式]", "[Chain]");
    match ms {
        Some(v) => format!("{prefix} {name} ({v}ms)"),
        None => format!("{prefix} {name}"),
    }
}

fn format_node_item_label(name: &str, badge: &str, ms: Option<u32>) -> String {
    match ms {
        Some(v) => format!("{name} ({badge} {v}ms)"),
        None => format!("{name} ({badge})"),
    }
}

fn format_engine_item_label(lang: UiLang, eng: EngineMode) -> &'static str {
    match eng {
        EngineMode::UtunSplit => tr(lang, "TUN 虚拟网卡全局分流", "TUN Virtual Interface"),
        EngineMode::SystemProxy => tr(lang, "系统代理轻量模式", "System Proxy (Lightweight)"),
        EngineMode::WinDivert => tr(lang, "Wintun 进程分流", "Wintun Per-Process Split"),
        EngineMode::NeAppProxy => tr(lang, "Network Extension 透明代理", "Network Extension"),
    }
}

fn update_handles_in_place(handles: &TrayLiveHandles, snap: &TrayMenuSnapshot) {
    handles
        .toggle_item
        .set_text(format_toggle_label(snap.lang, snap.state));
    handles
        .mode_submenu
        .set_text(format_mode_submenu_label(snap.lang, snap.routing_mode));

    for (mode, chk) in &handles.routing_items {
        chk.set_checked(snap.routing_mode == *mode);
    }
    for (eng, chk) in &handles.engine_items {
        chk.set_checked(snap.engine_mode == *eng);
    }
    handles
        .direct_item
        .set_checked(snap.default_outbound == OutboundTarget::Direct);

    for ((gid, chk), (_, name)) in handles.group_items.iter().zip(snap.groups.iter()) {
        chk.set_text(format_group_item_label(snap.lang, name));
        chk.set_checked(snap.default_outbound == OutboundTarget::Group(*gid));
    }
    for ((cid, chk), (_, name, ms)) in handles.chain_items.iter().zip(snap.chains.iter()) {
        chk.set_text(format_chain_item_label(snap.lang, name, *ms));
        chk.set_checked(snap.default_outbound == OutboundTarget::Chain(*cid));
    }
    for ((nid, chk), (_, name, badge, ms)) in handles.node_items.iter().zip(snap.nodes.iter()) {
        chk.set_text(format_node_item_label(name, badge, *ms));
        chk.set_checked(snap.default_outbound == OutboundTarget::Node(*nid));
    }
}

fn build_dynamic_menu(
    snap: &TrayMenuSnapshot,
    actions: &mut HashMap<String, TrayAction>,
) -> (Menu, TrayLiveHandles) {
    let lang = snap.lang;
    let menu = Menu::new();

    let toggle_item = MenuItem::new(format_toggle_label(lang, snap.state), true, None);
    actions.insert(toggle_item.id().0.clone(), TrayAction::ToggleProxy);
    let _ = menu.append(&toggle_item);
    let _ = menu.append(&PredefinedMenuItem::separator());

    // 1. Routing Mode Submenu
    let mode_submenu = Submenu::new(format_mode_submenu_label(lang, snap.routing_mode), true);
    let mut routing_items = Vec::with_capacity(3);
    for mode in RoutingMode::all() {
        let chk = CheckMenuItem::new(
            routing_mode_label(lang, mode),
            true,
            snap.routing_mode == mode,
            None,
        );
        actions.insert(chk.id().0.clone(), TrayAction::SetRoutingMode(mode));
        let _ = mode_submenu.append(&chk);
        routing_items.push((mode, chk));
    }
    let _ = menu.append(&mode_submenu);

    // 2. Engine Mode Submenu
    let eng_sub = Submenu::new(tr(lang, "分流引擎模式", "Engine Mode"), true);
    let mut engine_items = Vec::with_capacity(snap.available_engines.len());
    for &eng in &snap.available_engines {
        let label = format_engine_item_label(lang, eng);
        let chk = CheckMenuItem::new(label, true, snap.engine_mode == eng, None);
        actions.insert(chk.id().0.clone(), TrayAction::SetEngineMode(eng));
        let _ = eng_sub.append(&chk);
        engine_items.push((eng, chk));
    }
    let _ = menu.append(&eng_sub);

    // 3. Outbound Target Switcher Submenu (Groups + Chains + Standalone/Sub Nodes)
    let out_sub = Submenu::new(tr(lang, "快速切换默认出口", "Default Outbound"), true);
    let direct_item = CheckMenuItem::new(
        tr(lang, "物理网卡直连 (DIRECT)", "Direct (Bypass Proxy)"),
        true,
        snap.default_outbound == OutboundTarget::Direct,
        None,
    );
    actions.insert(
        direct_item.id().0.clone(),
        TrayAction::SelectOutbound(OutboundTarget::Direct),
    );
    let _ = out_sub.append(&direct_item);

    let mut group_items = Vec::with_capacity(snap.groups.len());
    if !snap.groups.is_empty() {
        let _ = out_sub.append(&PredefinedMenuItem::separator());
        for (gid, name) in &snap.groups {
            let tgt = OutboundTarget::Group(*gid);
            let chk = CheckMenuItem::new(
                format_group_item_label(lang, name),
                true,
                snap.default_outbound == tgt,
                None,
            );
            actions.insert(chk.id().0.clone(), TrayAction::SelectOutbound(tgt));
            let _ = out_sub.append(&chk);
            group_items.push((*gid, chk));
        }
    }

    let mut chain_items = Vec::with_capacity(snap.chains.len());
    if !snap.chains.is_empty() {
        let _ = out_sub.append(&PredefinedMenuItem::separator());
        for (cid, name, ms) in &snap.chains {
            let tgt = OutboundTarget::Chain(*cid);
            let chk = CheckMenuItem::new(
                format_chain_item_label(lang, name, *ms),
                true,
                snap.default_outbound == tgt,
                None,
            );
            actions.insert(chk.id().0.clone(), TrayAction::SelectOutbound(tgt));
            let _ = out_sub.append(&chk);
            chain_items.push((*cid, chk));
        }
    }

    let mut node_items = Vec::with_capacity(snap.nodes.len());
    if !snap.nodes.is_empty() {
        let _ = out_sub.append(&PredefinedMenuItem::separator());
        for (nid, name, badge, ms) in &snap.nodes {
            let tgt = OutboundTarget::Node(*nid);
            let chk = CheckMenuItem::new(
                format_node_item_label(name, badge, *ms),
                true,
                snap.default_outbound == tgt,
                None,
            );
            actions.insert(chk.id().0.clone(), TrayAction::SelectOutbound(tgt));
            let _ = out_sub.append(&chk);
            node_items.push((*nid, chk));
        }
    }
    let _ = menu.append(&out_sub);

    let _ = menu.append(&PredefinedMenuItem::separator());

    let item_sub_sync = MenuItem::new(
        tr(lang, "更新全部远程订阅", "Update All Subscriptions"),
        true,
        None,
    );
    actions.insert(item_sub_sync.id().0.clone(), TrayAction::RefreshAllSubs);
    let _ = menu.append(&item_sub_sync);

    let item_copy_env = MenuItem::new(
        tr(lang, "复制终端代理命令", "Copy Terminal Proxy Env"),
        true,
        None,
    );
    actions.insert(item_copy_env.id().0.clone(), TrayAction::CopyShellEnv);
    let _ = menu.append(&item_copy_env);

    let item_recover = MenuItem::new(
        tr(
            lang,
            "Fail-Safe 恢复宿主机网络",
            "Fail-Safe Network Recovery",
        ),
        true,
        None,
    );
    actions.insert(item_recover.id().0.clone(), TrayAction::RecoverNetwork);
    let _ = menu.append(&item_recover);

    let _ = menu.append(&PredefinedMenuItem::separator());

    let item_show = MenuItem::new(
        tr(lang, "打开 CoreFlow 主界面", "Open CoreFlow Window"),
        true,
        None,
    );
    actions.insert(item_show.id().0.clone(), TrayAction::ShowWindow);
    let _ = menu.append(&item_show);

    let item_quit = MenuItem::new(tr(lang, "退出 CoreFlow", "Quit CoreFlow"), true, None);
    actions.insert(item_quit.id().0.clone(), TrayAction::Quit);
    let _ = menu.append(&item_quit);

    let handles = TrayLiveHandles {
        toggle_item,
        mode_submenu,
        routing_items,
        engine_items,
        direct_item,
        group_items,
        chain_items,
        node_items,
    };
    (menu, handles)
}

/// Maps `bps` into discrete buckets matching [`compact_speed`] formatting precision so unchanged
/// compact labels never allocate temporary strings.
pub fn quantize_speed_bucket(bps: u64) -> u64 {
    if bps >= 1024 * 1024 {
        // 0.1 MiB/s buckets (shifted above KiB space to avoid collisions)
        (1 << 40) | (((bps as f64 / (1024.0 * 1024.0)) * 10.0).round() as u64)
    } else if bps >= 1024 {
        (1 << 30) | ((bps as f64 / 1024.0).round() as u64)
    } else {
        bps
    }
}

pub fn compact_speed(bps: u64) -> String {
    if bps >= 1024 * 1024 {
        format!("{:.1}M", bps as f64 / (1024.0 * 1024.0))
    } else if bps >= 1024 {
        format!("{:.0}K", bps as f64 / 1024.0)
    } else {
        format!("{bps}B")
    }
}

/// Generates a crisp 36x36 (`18pt @2x` Retina) anti-aliased SDF monochrome template icon.
fn build_template_icon() -> Option<Icon> {
    let size = 36usize;
    let rgba = render_template_icon_rgba(size);
    Icon::from_rgba_with_scale(rgba, size as u32, size as u32, 2.0).ok()
}

fn render_template_icon_rgba(size: usize) -> Vec<u8> {
    let mut rgba = vec![0u8; size * size * 4];
    let scale = size as f32 / 36.0;
    let half = size as f32 * 0.5;

    let theta = -16.0_f32.to_radians();
    let (ux, uy) = (theta.cos(), theta.sin());
    let normal_angle = theta - std::f32::consts::FRAC_PI_2;
    let (nx, ny) = (normal_angle.cos(), normal_angle.sin());

    let r_core = 3.15 * scale;
    let r_orb = 9.40 * scale;
    let s_ext = 11.20 * scale;
    let w_pri = 1.65 * scale;
    let w_sec = 1.45 * scale;
    let r_ring = 14.80 * scale;
    let w_ring = 1.05 * scale;

    for y in 0..size {
        for x in 0..size {
            let dx = (x as f32 + 0.5) - half;
            let dy = (y as f32 + 0.5) - half;
            let s = dx * ux + dy * uy;
            let p = dx * nx + dy * ny;

            let sdf_core = (s * s + p * p).sqrt() - r_core;
            let sdf_pri = sdf_concentric_route(s, p, r_orb, s_ext) - w_pri;
            let sdf_sec = sdf_concentric_route(-s, -p, r_orb, s_ext) - w_sec;
            let sdf_ring = sdf_orbital_arc(s, p, r_ring, 94.0, 180.0)
                .min(sdf_orbital_arc(-s, -p, r_ring, 94.0, 180.0))
                - w_ring;

            let cov_core = (0.5 - sdf_core).clamp(0.0, 1.0);
            let cov_pri = (0.5 - sdf_pri).clamp(0.0, 1.0);
            let cov_sec = (0.5 - sdf_sec).clamp(0.0, 1.0) * 0.86;
            let cov_ring = (0.5 - sdf_ring).clamp(0.0, 1.0) * 0.58;

            let alpha = cov_core.max(cov_pri).max(cov_sec).max(cov_ring);
            let a_byte = (alpha * 255.0).round() as u8;
            if a_byte > 0 {
                let idx = (y * size + x) * 4;
                #[cfg(target_os = "macos")]
                let (r, g, b) = (255u8, 255u8, 255u8);
                #[cfg(not(target_os = "macos"))]
                let (r, g, b) = (56u8, 189u8, 248u8);
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = a_byte;
            }
        }
    }
    rgba
}

fn sdf_concentric_route(s: f32, p: f32, r_orb: f32, s_ext: f32) -> f32 {
    let seg_ds = s - s.clamp(0.0, s_ext);
    let seg_dp = p - r_orb;
    let d_seg = (seg_ds * seg_ds + seg_dp * seg_dp).sqrt();
    let d_arc = sdf_orbital_arc(s, p, r_orb, 90.0, 196.0);
    d_seg.min(d_arc)
}

fn sdf_orbital_arc(s: f32, p: f32, r: f32, deg_start: f32, deg_end: f32) -> f32 {
    let mut phi_deg = p.atan2(s).to_degrees();
    if phi_deg < -90.0 {
        phi_deg += 360.0;
    }
    if (deg_start..=deg_end).contains(&phi_deg) {
        ((s * s + p * p).sqrt() - r).abs()
    } else {
        let a0 = deg_start.to_radians();
        let a1 = deg_end.to_radians();
        let d0 = ((s - r * a0.cos()).powi(2) + (p - r * a0.sin()).powi(2)).sqrt();
        let d1 = ((s - r * a1.cos()).powi(2) + (p - r * a1.sin()).powi(2)).sqrt();
        d0.min(d1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_icon_and_compact_speed_work() {
        let rgba = render_template_icon_rgba(36);
        assert_eq!(rgba.len(), 36 * 36 * 4);
        assert_eq!(rgba[3], 0);
        assert_eq!(rgba[(18 * 36 + 18) * 4 + 3], 255);
        assert_eq!(compact_speed(512), "512B");
        assert_eq!(compact_speed(12 * 1024), "12K");
        assert_eq!(compact_speed(3 * 1024 * 1024), "3.0M");
        assert_eq!(
            quantize_speed_bucket(12 * 1024 + 10),
            quantize_speed_bucket(12 * 1024 + 200)
        );
        assert_ne!(
            quantize_speed_bucket(12 * 1024),
            quantize_speed_bucket(13 * 1024)
        );
    }
}
