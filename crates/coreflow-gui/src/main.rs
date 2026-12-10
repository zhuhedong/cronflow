#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

mod app;
mod bridge;
mod i18n;
mod kubai;
mod macos_integration;
mod qr;
mod store;
mod theme_hub;
mod tray;
mod views;

use std::sync::Arc;
use std::time::Duration;

use coreflow_ir::{IpcEvent, ProxyRunState};
use gpui_kit::component::TitleBar;
use gpui_kit::*;
use parking_lot::Mutex;
use tracing_subscriber::EnvFilter;

use crate::app::{
    CoreFlowApp, DismissOverlay, NavChains, NavDashboard, NavMonitor, NavNodes, NavRules,
    NavSettings, NewNode, ProbeNodes,
};
use crate::bridge::{BridgeMessage, GuiCommand};
use crate::store::{ActivePage, AppStore, MonitorTab};
use crate::tray::{MacTrayController, TrayAction};

struct CoreFlowShell {
    tray: Option<MacTrayController>,
    active_window: Option<(AnyWindowHandle, WeakEntity<CoreFlowApp>)>,
    parked_store: Option<AppStore>,
    _release_sub: Option<Subscription>,
    _quit_sub: Option<Subscription>,
}

impl Global for CoreFlowShell {}

fn open_or_focus_main_window(cx: &mut App) {
    let existing = cx
        .try_global::<CoreFlowShell>()
        .and_then(|s| s.active_window.as_ref())
        .and_then(|(handle, weak)| weak.upgrade().map(|ent| (*handle, ent)));

    if let Some((win_handle, app_ent)) = existing {
        app_ent.update(cx, |app, cx| {
            app.store.bridge.send(GuiCommand::RefreshStatus);
            cx.notify();
        });
        let updated = win_handle.update(cx, |_, window, cx| {
            window.activate_window();
            cx.activate(true);
        });
        if updated.is_ok() {
            return;
        }
    }

    let store = if cx.has_global::<CoreFlowShell>() {
        cx.global_mut::<CoreFlowShell>()
            .parked_store
            .take()
            .unwrap_or_else(AppStore::init)
    } else {
        AppStore::init()
    };

    let mut options = TitleBar::window_options();
    options.window_bounds = Some(WindowBounds::centered(None, size(px(1200.), px(780.)), cx));
    options.window_min_size = Some(size(px(820.), px(560.)));

    match gpui_kit::open_window(options, cx, |window, cx| {
        cx.new(|cx| CoreFlowApp::new_with_store(store, window, cx))
    }) {
        Ok((win_handle, app_ent)) => {
            let weak = app_ent.downgrade();
            let release_sub = cx.observe_release(&app_ent, |app, cx| {
                let parked = app.store.take_into_parked();
                if cx.has_global::<CoreFlowShell>() {
                    let shell = cx.global_mut::<CoreFlowShell>();
                    shell.parked_store = Some(parked);
                    shell.active_window = None;
                }
            });
            if cx.has_global::<CoreFlowShell>() {
                let shell = cx.global_mut::<CoreFlowShell>();
                shell.active_window = Some((win_handle, weak));
                shell._release_sub = Some(release_sub);
            }
            cx.activate(true);
        }
        Err(err) => {
            tracing::error!("failed to open CoreFlow main window: {err:#}");
        }
    }
}

fn dispatch_tray_action(
    store: &mut AppStore,
    action: TrayAction,
    cx: &mut App,
    should_show_window: &mut bool,
    should_quit: &mut bool,
) {
    match action {
        TrayAction::ToggleProxy => store.toggle_proxy(),
        TrayAction::SetRoutingMode(mode) => store.set_routing_mode(mode),
        TrayAction::SetEngineMode(eng) => store.set_engine_mode(eng),
        TrayAction::SelectOutbound(tgt) => store.set_default_outbound(tgt),
        TrayAction::RefreshAllSubs => store.refresh_all_subscriptions(),
        TrayAction::CopyShellEnv => {
            let cmd = store.shell_proxy_export_cmd();
            cx.write_to_clipboard(ClipboardItem::new_string(cmd));
            store.set_notice("已通过菜单栏复制终端代理命令。", false);
        }
        TrayAction::RecoverNetwork => {
            store.bridge.send(GuiCommand::NetworkRecover);
            store.set_notice("正在执行宿主机网络快照还原...", false);
        }
        TrayAction::ShowWindow => {
            store.bridge.send(GuiCommand::RefreshStatus);
            *should_show_window = true;
        }
        TrayAction::Quit => {
            *should_quit = true;
        }
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let pending_deep_links: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let url_queue = Arc::clone(&pending_deep_links);

    let application = gpui_kit::application().with_assets(gpui_kit::assets::AllAssets);
    application.on_open_urls(move |urls| {
        url_queue.lock().extend(urls);
    });
    application.on_reopen(|cx| {
        open_or_focus_main_window(cx);
    });

    application.run(move |cx| {
        gpui_kit::init(cx);
        theme_hub::init_theme_hub(cx);

        #[cfg(target_os = "macos")]
        cx.bind_keys([
            KeyBinding::new("cmd-1", NavDashboard, None),
            KeyBinding::new("cmd-2", NavNodes, None),
            KeyBinding::new("cmd-3", NavChains, None),
            KeyBinding::new("cmd-4", NavRules, None),
            KeyBinding::new("cmd-5", NavMonitor, None),
            KeyBinding::new("cmd-6", NavSettings, None),
            KeyBinding::new("cmd-n", NewNode, None),
            KeyBinding::new("cmd-r", ProbeNodes, None),
            KeyBinding::new("escape", DismissOverlay, None),
        ]);
        #[cfg(not(target_os = "macos"))]
        cx.bind_keys([
            KeyBinding::new("ctrl-1", NavDashboard, None),
            KeyBinding::new("ctrl-2", NavNodes, None),
            KeyBinding::new("ctrl-3", NavChains, None),
            KeyBinding::new("ctrl-4", NavRules, None),
            KeyBinding::new("ctrl-5", NavMonitor, None),
            KeyBinding::new("ctrl-6", NavSettings, None),
            KeyBinding::new("ctrl-n", NewNode, None),
            KeyBinding::new("ctrl-r", ProbeNodes, None),
            KeyBinding::new("escape", DismissOverlay, None),
        ]);

        let mut initial_store = AppStore::init();
        // Queue any CLI subscription deep-link argument behind explicit user confirmation
        for arg in std::env::args().skip(1) {
            if initial_store.queue_deep_link(&arg) {
                break;
            }
        }
        // Apply saved macOS Dock visibility preference on startup
        macos_integration::set_dock_icon_hidden(initial_store.bundle.runtime.hide_dock_icon);

        let rx = initial_store.bridge.msg_rx.clone();
        let tray = MacTrayController::try_new();

        // Gracefully stop an active proxy (with up to 2s timeout) on Cmd+Q, Dock Quit, or Tray Quit
        let quit_sub = cx.on_app_quit(|cx| {
            let stop_rx = cx.try_global::<CoreFlowShell>().and_then(|shell| {
                let bridge_and_running = if let Some((_, weak)) = &shell.active_window {
                    weak.upgrade().map(|ent| {
                        let app = ent.read(cx);
                        (
                            app.store.bridge.clone(),
                            app.store.service_status.state == ProxyRunState::Running,
                        )
                    })
                } else {
                    shell.parked_store.as_ref().map(|store| {
                        (
                            store.bridge.clone(),
                            store.service_status.state == ProxyRunState::Running,
                        )
                    })
                };
                if let Some((bridge, true)) = bridge_and_running {
                    let (ack_tx, ack_rx) = flume::bounded(1);
                    bridge.send(GuiCommand::StopProxyAndWait(ack_tx));
                    Some(ack_rx)
                } else {
                    None
                }
            });
            let bg = cx.background_executor().clone();
            async move {
                if let Some(ack_rx) = stop_rx {
                    use futures::FutureExt;
                    futures::select! {
                        _ = ack_rx.recv_async().fuse() => {},
                        _ = bg.timer(Duration::from_secs(2)).fuse() => {},
                    }
                }
            }
        });

        cx.set_global(CoreFlowShell {
            tray,
            active_window: None,
            parked_store: Some(initial_store),
            _release_sub: None,
            _quit_sub: Some(quit_sub),
        });

        open_or_focus_main_window(cx);

        // Single App-scoped 10Hz event loop: keeps IPC telemetry, On-Demand rules, deep-link
        // queueing, and the macOS menu bar tray alive even while the main window is closed!
        let deep_link_queue = Arc::clone(&pending_deep_links);
        cx.spawn(async move |cx: &mut AsyncApp| {
            let mut tick_count: u32 = 0;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(100))
                    .await;
                tick_count = tick_count.wrapping_add(1);

                let mut batch = Vec::new();
                while let Ok(msg) = rx.try_recv() {
                    batch.push(msg);
                }
                let incoming_urls: Vec<String> = {
                    let mut guard = deep_link_queue.lock();
                    std::mem::take(&mut *guard)
                };

                cx.update(|cx| {
                    if !cx.has_global::<CoreFlowShell>() {
                        return;
                    }
                    let mut tray = cx.global_mut::<CoreFlowShell>().tray.take();
                    let active_ent = cx
                        .global::<CoreFlowShell>()
                        .active_window
                        .as_ref()
                        .and_then(|(_, weak)| weak.upgrade());

                    let mut should_show_window = false;
                    let mut should_quit = false;

                    if let Some(app_ent) = active_ent {
                        let mut tray_actions = Vec::new();
                        app_ent.update(cx, |app, cx| {
                            let mut dirty = false;
                            let audit_period = if app.store.active_page == ActivePage::Monitor {
                                30
                            } else {
                                150
                            };
                            if tick_count.is_multiple_of(audit_period)
                                && app.store.service_connected
                            {
                                app.store.bridge.send(GuiCommand::RequestAuditSnapshot);
                            }

                            for url in &incoming_urls {
                                if app.store.queue_deep_link(url) {
                                    dirty = true;
                                    should_show_window = true;
                                }
                            }

                            for msg in batch {
                                match &msg {
                                    BridgeMessage::Event(IpcEvent::LogBatch(_)) => {
                                        app.store.apply_bridge_message(msg);
                                        if app.store.active_page == ActivePage::Monitor
                                            && app.store.monitor_tab == MonitorTab::Logs
                                            && !app.store.logs_paused
                                        {
                                            dirty = true;
                                        }
                                    }
                                    BridgeMessage::Event(IpcEvent::ConnectionsSnapshot(_)) => {
                                        let prev_len = app.store.connections.len();
                                        app.store.apply_bridge_message(msg);
                                        if app.store.active_page == ActivePage::Monitor
                                            || app.store.active_page == ActivePage::Dashboard
                                            || app.store.connections.len() != prev_len
                                        {
                                            dirty = true;
                                        }
                                    }
                                    BridgeMessage::Event(IpcEvent::TrafficTick(_)) => {
                                        let prev_rates = app
                                            .store
                                            .traffic_history
                                            .back()
                                            .map(|t| (t.down_bytes_per_sec, t.up_bytes_per_sec))
                                            .unwrap_or((0, 0));
                                        app.store.apply_bridge_message(msg);
                                        let next_rates = app
                                            .store
                                            .traffic_history
                                            .back()
                                            .map(|t| (t.down_bytes_per_sec, t.up_bytes_per_sec))
                                            .unwrap_or((0, 0));
                                        if app.store.active_page == ActivePage::Dashboard
                                            || app.store.active_page == ActivePage::Monitor
                                            || prev_rates != next_rates
                                        {
                                            dirty = true;
                                        }
                                    }
                                    BridgeMessage::AuditSnapshotUpdated(_) => {
                                        let prev_mode = app.store.bundle.runtime.routing_mode;
                                        let prev_ssid = app.store.audit_snapshot.current_ssid.clone();
                                        let prev_notice_len = app.store.logs.len();
                                        app.store.apply_bridge_message(msg);
                                        if app.store.active_page == ActivePage::Monitor
                                            || app.store.active_page == ActivePage::Dashboard
                                            || app.store.active_page == ActivePage::Rules
                                            || app.store.bundle.runtime.routing_mode != prev_mode
                                            || app.store.audit_snapshot.current_ssid != prev_ssid
                                            || app.store.logs.len() != prev_notice_len
                                        {
                                            dirty = true;
                                        }
                                    }
                                    _ => {
                                        app.store.apply_bridge_message(msg);
                                        dirty = true;
                                    }
                                }
                            }

                            let latest = app.store.traffic_history.back();
                            let up_bps = latest.map(|t| t.up_bytes_per_sec).unwrap_or(0);
                            let down_bps = latest.map(|t| t.down_bytes_per_sec).unwrap_or(0);
                            let show_speed = app.store.bundle.runtime.tray_show_speed;
                            let is_running =
                                app.store.service_status.state == ProxyRunState::Running;

                            if let Some(t) = &mut tray {
                                t.sync_if_needed(&app.store);
                                t.sync_speed_title(show_speed, is_running, up_bps, down_bps);
                                while let Some(action) = t.poll_action() {
                                    tray_actions.push(action);
                                }
                            }

                            for action in tray_actions {
                                dirty = true;
                                dispatch_tray_action(
                                    &mut app.store,
                                    action,
                                    cx,
                                    &mut should_show_window,
                                    &mut should_quit,
                                );
                            }

                            if dirty {
                                cx.notify();
                            }
                        });
                    } else if let Some(mut store) =
                        cx.global_mut::<CoreFlowShell>().parked_store.take()
                    {
                        if tick_count.is_multiple_of(150) && store.service_connected {
                            store.bridge.send(GuiCommand::RequestAuditSnapshot);
                        }
                        for url in &incoming_urls {
                            if store.queue_deep_link(url) {
                                should_show_window = true;
                            }
                        }
                        for msg in batch {
                            store.apply_bridge_message(msg);
                        }

                        let latest = store.traffic_history.back();
                        let up_bps = latest.map(|t| t.up_bytes_per_sec).unwrap_or(0);
                        let down_bps = latest.map(|t| t.down_bytes_per_sec).unwrap_or(0);
                        let show_speed = store.bundle.runtime.tray_show_speed;
                        let is_running = store.service_status.state == ProxyRunState::Running;

                        let mut tray_actions = Vec::new();
                        if let Some(t) = &mut tray {
                            t.sync_if_needed(&store);
                            t.sync_speed_title(show_speed, is_running, up_bps, down_bps);
                            while let Some(action) = t.poll_action() {
                                tray_actions.push(action);
                            }
                        }
                        for action in tray_actions {
                            dispatch_tray_action(
                                &mut store,
                                action,
                                cx,
                                &mut should_show_window,
                                &mut should_quit,
                            );
                        }

                        if cx.has_global::<CoreFlowShell>() {
                            cx.global_mut::<CoreFlowShell>().parked_store = Some(store);
                        }
                    }

                    if cx.has_global::<CoreFlowShell>() {
                        cx.global_mut::<CoreFlowShell>().tray = tray;
                    }

                    if should_quit {
                        cx.quit();
                    } else if should_show_window {
                        open_or_focus_main_window(cx);
                    }
                });
            }
        })
        .detach();
    });
}
