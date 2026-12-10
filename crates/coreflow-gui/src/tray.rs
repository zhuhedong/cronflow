use std::collections::HashMap;

use coreflow_ir::{EngineMode, OutboundTarget, ProxyRunState, RoutingMode};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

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
    pub running: bool,
    pub routing_mode: RoutingMode,
    pub engine_mode: EngineMode,
    pub default_outbound: OutboundTarget,
    pub groups: Vec<(coreflow_ir::GroupId, String)>,
    pub chains: Vec<(coreflow_ir::ChainId, String)>,
    pub nodes: Vec<(coreflow_ir::NodeId, String, &'static str, Option<u32>)>,
}

pub struct MacTrayController {
    tray: TrayIcon,
    actions_by_id: HashMap<String, TrayAction>,
    last_revision: u64,
    last_snapshot: Option<TrayMenuSnapshot>,
    last_speed_key: Option<(bool, u64, u64)>,
    last_speed_title: Option<String>,
}

impl MacTrayController {
    /// Initializes a native macOS Menu Bar icon with dynamic submenus & live throughput title support.
    pub fn try_new() -> Option<Self> {
        let mut actions_by_id = HashMap::new();
        let initial_snap = TrayMenuSnapshot {
            running: false,
            routing_mode: RoutingMode::Rule,
            engine_mode: EngineMode::UtunSplit,
            default_outbound: OutboundTarget::Direct,
            groups: Vec::new(),
            chains: Vec::new(),
            nodes: Vec::new(),
        };
        let menu = build_dynamic_menu(&initial_snap, &mut actions_by_id);

        let icon = build_template_icon()?;
        let builder = TrayIconBuilder::new()
            .with_tooltip("CoreFlow · 全能原生代理客户端")
            .with_menu(Box::new(menu));
        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(icon);
        #[cfg(not(target_os = "macos"))]
        let builder = builder.with_icon(icon);
        let tray = builder.build().ok()?;

        Some(Self {
            tray,
            actions_by_id,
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

    /// Rebuilds the macOS Menu Bar submenu tree only when proxy state, mode, or outbound pool changes.
    pub fn sync_menu(&mut self, snap: TrayMenuSnapshot) {
        if self.last_snapshot.as_ref() == Some(&snap) {
            return;
        }
        let mut next_map = HashMap::new();
        let menu = build_dynamic_menu(&snap, &mut next_map);
        self.tray.set_menu(Some(Box::new(menu)));
        self.actions_by_id = next_map;
        self.last_snapshot = Some(snap);
    }

    /// Updates the compact live speed text beside the macOS Menu Bar icon (e.g. ` ↑12K ↓3.4M`).
    pub fn sync_speed_title(&mut self, show: bool, running: bool, up_bps: u64, down_bps: u64) {
        let active = show && running;
        let key = if active {
            (true, up_bps, down_bps)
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
        self.actions_by_id.get(event.id.0.as_str()).cloned()
    }

    pub fn capture_snapshot(store: &crate::store::AppStore) -> TrayMenuSnapshot {
        TrayMenuSnapshot {
            running: store.service_status.state == ProxyRunState::Running,
            routing_mode: store.bundle.runtime.routing_mode,
            engine_mode: store.bundle.runtime.engine_mode,
            default_outbound: store.bundle.runtime.default_outbound.clone(),
            groups: store
                .bundle
                .proxy_groups
                .iter()
                .map(|g| (g.id, g.name.clone()))
                .collect(),
            chains: store
                .bundle
                .chains
                .iter()
                .map(|c| (c.id, c.name.clone()))
                .collect(),
            nodes: store
                .bundle
                .nodes
                .iter()
                .take(30)
                .map(|n| {
                    let ms = n.probe_cache.http204_ms.or(n.probe_cache.tcping_ms);
                    (n.id, n.name.clone(), n.protocol_kind().short_badge(), ms)
                })
                .collect(),
        }
    }
}

fn build_dynamic_menu(
    snap: &TrayMenuSnapshot,
    actions: &mut HashMap<String, TrayAction>,
) -> Menu {
    let menu = Menu::new();

    let toggle_label = if snap.running {
        "● 代理运行中 — 点击停止"
    } else {
        "○ 代理已停止 — 点击启动"
    };
    let item_toggle = MenuItem::new(toggle_label, true, None);
    actions.insert(item_toggle.id().0.clone(), TrayAction::ToggleProxy);
    let _ = menu.append(&item_toggle);
    let _ = menu.append(&PredefinedMenuItem::separator());

    // 1. Routing Mode Submenu
    let mode_sub = Submenu::new(
        format!("路由模式 ({})", snap.routing_mode.display_name()),
        true,
    );
    for mode in RoutingMode::all() {
        let chk = CheckMenuItem::new(
            mode.display_name(),
            true,
            snap.routing_mode == mode,
            None,
        );
        actions.insert(chk.id().0.clone(), TrayAction::SetRoutingMode(mode));
        let _ = mode_sub.append(&chk);
    }
    let _ = menu.append(&mode_sub);

    // 2. Engine Mode Submenu
    let eng_sub = Submenu::new("分流引擎模式", true);
    for (eng, label) in [
        (EngineMode::UtunSplit, "TUN 虚拟网卡全局分流"),
        (EngineMode::SystemProxy, "系统代理轻量模式"),
    ] {
        let chk = CheckMenuItem::new(label, true, snap.engine_mode == eng, None);
        actions.insert(chk.id().0.clone(), TrayAction::SetEngineMode(eng));
        let _ = eng_sub.append(&chk);
    }
    let _ = menu.append(&eng_sub);

    // 3. Outbound Target Switcher Submenu (Groups + Chains + Standalone/Sub Nodes)
    let out_sub = Submenu::new("快速切换默认出口", true);
    let direct_item = CheckMenuItem::new(
        "物理网卡直连 (DIRECT)",
        true,
        snap.default_outbound == OutboundTarget::Direct,
        None,
    );
    actions.insert(
        direct_item.id().0.clone(),
        TrayAction::SelectOutbound(OutboundTarget::Direct),
    );
    let _ = out_sub.append(&direct_item);

    if !snap.groups.is_empty() {
        let _ = out_sub.append(&PredefinedMenuItem::separator());
        for (gid, name) in &snap.groups {
            let tgt = OutboundTarget::Group(*gid);
            let chk = CheckMenuItem::new(
                format!("[策略组] {name}"),
                true,
                snap.default_outbound == tgt,
                None,
            );
            actions.insert(chk.id().0.clone(), TrayAction::SelectOutbound(tgt));
            let _ = out_sub.append(&chk);
        }
    }

    if !snap.chains.is_empty() {
        let _ = out_sub.append(&PredefinedMenuItem::separator());
        for (cid, name) in &snap.chains {
            let tgt = OutboundTarget::Chain(*cid);
            let chk = CheckMenuItem::new(
                format!("[链式] {name}"),
                true,
                snap.default_outbound == tgt,
                None,
            );
            actions.insert(chk.id().0.clone(), TrayAction::SelectOutbound(tgt));
            let _ = out_sub.append(&chk);
        }
    }

    if !snap.nodes.is_empty() {
        let _ = out_sub.append(&PredefinedMenuItem::separator());
        for (nid, name, badge, ms) in &snap.nodes {
            let tgt = OutboundTarget::Node(*nid);
            let suffix = match ms {
                Some(v) => format!(" ({badge} {v}ms)"),
                None => format!(" ({badge})"),
            };
            let chk = CheckMenuItem::new(
                format!("{name}{suffix}"),
                true,
                snap.default_outbound == tgt,
                None,
            );
            actions.insert(chk.id().0.clone(), TrayAction::SelectOutbound(tgt));
            let _ = out_sub.append(&chk);
        }
    }
    let _ = menu.append(&out_sub);

    let _ = menu.append(&PredefinedMenuItem::separator());

    let item_sub_sync = MenuItem::new("更新全部远程订阅", true, None);
    actions.insert(item_sub_sync.id().0.clone(), TrayAction::RefreshAllSubs);
    let _ = menu.append(&item_sub_sync);

    let item_copy_env = MenuItem::new("复制终端代理命令", true, None);
    actions.insert(item_copy_env.id().0.clone(), TrayAction::CopyShellEnv);
    let _ = menu.append(&item_copy_env);

    let item_recover = MenuItem::new("Fail-Safe 恢复宿主机网络", true, None);
    actions.insert(item_recover.id().0.clone(), TrayAction::RecoverNetwork);
    let _ = menu.append(&item_recover);

    let _ = menu.append(&PredefinedMenuItem::separator());

    let item_show = MenuItem::new("打开 CoreFlow 主界面", true, None);
    actions.insert(item_show.id().0.clone(), TrayAction::ShowWindow);
    let _ = menu.append(&item_show);

    let item_quit = MenuItem::new("退出 CoreFlow", true, None);
    actions.insert(item_quit.id().0.clone(), TrayAction::Quit);
    let _ = menu.append(&item_quit);

    menu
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
    }
}
