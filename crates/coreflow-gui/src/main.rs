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

use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::io::{BufRead, BufReader};
use std::time::{Duration, Instant};

#[cfg(unix)]
use coreflow_ir::CoreFlowStore;
use coreflow_ir::{IpcEvent, ProxyRunState};
use gpui_kit::component::TitleBar;
use gpui_kit::*;
use serde::{Deserialize, Serialize};
use tracing_subscriber::EnvFilter;
use tray_icon::menu::MenuEvent;

use crate::app::{
    CloseOrHideWindow, CoreFlowApp, DismissOverlay, NavChains, NavDashboard, NavMonitor, NavNodes,
    NavRules, NavSettings, NewNode, ProbeNodes, QuickSearch, QuitApp,
};
use crate::bridge::{BridgeMessage, GuiCommand};
use crate::i18n::tr;
use crate::store::{ActivePage, AppStore, MonitorTab, RulesTab};
use crate::tray::{MacTrayController, TrayAction};

#[derive(Debug, Serialize, Deserialize)]
struct SingleInstancePayload {
    show: bool,
    #[serde(default)]
    urls: Vec<String>,
}

enum SingleInstanceGuard {
    Primary {
        rx: flume::Receiver<SingleInstancePayload>,
    },
    ForwardedToExisting,
}

#[cfg(unix)]
fn acquire_or_forward_single_instance(cli_urls: &[String]) -> SingleInstanceGuard {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    let data_dir = CoreFlowStore::default_data_dir();
    let _ = fs::create_dir_all(&data_dir);
    let _ = fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700));
    let sock_path = data_dir.join("gui-instance.sock");

    if let Ok(mut stream) = UnixStream::connect(&sock_path) {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let payload = SingleInstancePayload {
            show: true,
            urls: cli_urls.to_vec(),
        };
        if let Ok(mut bytes) = serde_json::to_vec(&payload) {
            bytes.push(b'\n');
            if stream.write_all(&bytes).is_ok() && stream.flush().is_ok() {
                return SingleInstanceGuard::ForwardedToExisting;
            }
        }
    }

    let _ = fs::remove_file(&sock_path);
    let (tx, rx) = flume::unbounded::<SingleInstancePayload>();
    if let Ok(listener) = UnixListener::bind(&sock_path) {
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
        let _ = std::thread::Builder::new()
            .name("coreflow-gui-instance".to_string())
            .spawn(move || {
                for incoming in listener.incoming().flatten() {
                    let _ = incoming.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut line = String::new();
                    let mut reader = BufReader::new(incoming.take_ref_capped(64 * 1024));
                    if reader.read_line(&mut line).is_ok()
                        && let Ok(msg) = serde_json::from_str::<SingleInstancePayload>(line.trim())
                    {
                        let _ = tx.send(msg);
                    }
                }
            });
    }

    SingleInstanceGuard::Primary { rx }
}

#[cfg(unix)]
trait ReadCapExt: std::io::Read + Sized {
    fn take_ref_capped(self, limit: u64) -> std::io::Take<Self> {
        std::io::Read::take(self, limit)
    }
}

#[cfg(unix)]
impl<R: std::io::Read> ReadCapExt for R {}

#[cfg(windows)]
fn windows_gui_pipe_name() -> String {
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "default".to_string());
    let clean: String = user
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    format!(r"\\.\pipe\coreflow-gui-{clean}")
}

#[cfg(windows)]
fn pipe_served_by_current_user(client: &fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    let server_sid = coreflow_ir::winsec::named_pipe_server_pid(client.as_raw_handle())
        .and_then(coreflow_ir::winsec::process_user_sid);
    server_sid.is_some() && server_sid == coreflow_ir::winsec::current_process_user_sid()
}

#[cfg(windows)]
fn acquire_or_forward_single_instance(cli_urls: &[String]) -> SingleInstanceGuard {
    let pipe_name = windows_gui_pipe_name();

    // If a primary GUI instance of this same user already serves the pipe, forward args and exit.
    // Pipe names are machine-global, so a pipe served by another user's process is ignored.
    if let Ok(mut client) = fs::OpenOptions::new().write(true).open(&pipe_name)
        && pipe_served_by_current_user(&client)
    {
        let payload = SingleInstancePayload {
            show: true,
            urls: cli_urls.to_vec(),
        };
        if let Ok(mut bytes) = serde_json::to_vec(&payload) {
            bytes.push(b'\n');
            if client.write_all(&bytes).is_ok() && client.flush().is_ok() {
                return SingleInstanceGuard::ForwardedToExisting;
            }
        }
    }

    let (tx, rx) = flume::unbounded::<SingleInstancePayload>();
    let _ = std::thread::Builder::new()
        .name("coreflow-gui-instance".to_string())
        .spawn(move || {
            use tokio::io::{AsyncBufReadExt, BufReader as TokioBufReader};
            use tokio::net::windows::named_pipe::ServerOptions;

            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let mut first = true;
                loop {
                    let mut opts = ServerOptions::new();
                    opts.reject_remote_clients(true);
                    if first {
                        opts.first_pipe_instance(true);
                        first = false;
                    }
                    let Ok(server) = opts.create(&pipe_name) else {
                        break;
                    };
                    if server.connect().await.is_err() {
                        continue;
                    }
                    let tx_c = tx.clone();
                    tokio::spawn(async move {
                        let mut reader = TokioBufReader::new(server);
                        let mut line = String::new();
                        if tokio::time::timeout(
                            Duration::from_millis(500),
                            reader.read_line(&mut line),
                        )
                        .await
                        .is_ok()
                            && let Ok(msg) =
                                serde_json::from_str::<SingleInstancePayload>(line.trim())
                        {
                            let _ = tx_c.send(msg);
                        }
                    });
                }
            });
        });

    SingleInstanceGuard::Primary { rx }
}

struct CoreFlowShell {
    tray: Option<MacTrayController>,
    active_window: Option<(AnyWindowHandle, WeakEntity<CoreFlowApp>)>,
    parked_store: Option<AppStore>,
    _release_sub: Option<Subscription>,
    _quit_sub: Option<Subscription>,
}

impl Global for CoreFlowShell {}

fn compute_next_audit_interval(store: &AppStore, window_open: bool) -> Option<Duration> {
    let any_on_demand = store.bundle.on_demand_rules.iter().any(|r| r.enabled);
    let any_auto_sub = store
        .bundle
        .subscriptions
        .iter()
        .any(|s| s.enabled && s.update_interval_mins > 0);

    let audit_dur = if !store.service_connected {
        // Offline mode still supports Wi-Fi/SSID polling when On-Demand UI or rules are active
        if window_open
            && (store.active_page == ActivePage::Settings
                || (store.active_page == ActivePage::Rules
                    && store.rules_tab == RulesTab::OnDemand))
        {
            Some(Duration::from_secs(5))
        } else if any_on_demand {
            Some(Duration::from_secs(15))
        } else {
            None
        }
    } else if window_open
        && store.active_page == ActivePage::Monitor
        && store.monitor_tab == MonitorTab::HistoryDns
    {
        Some(Duration::from_secs(3))
    } else if window_open
        && (store.active_page == ActivePage::Settings
            || (store.active_page == ActivePage::Rules && store.rules_tab == RulesTab::OnDemand))
    {
        Some(Duration::from_secs(5))
    } else if (window_open && store.active_page == ActivePage::Dashboard) || any_on_demand {
        Some(Duration::from_secs(15))
    } else {
        None
    };

    match (audit_dur, any_auto_sub) {
        (Some(d), true) => Some(d.min(Duration::from_secs(30))),
        (Some(d), false) => Some(d),
        (None, true) => Some(Duration::from_secs(30)),
        (None, false) => None,
    }
}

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
                let mut parked = app.store.take_into_parked();
                let hide_dock = parked.bundle.runtime.hide_dock_icon;
                parked.sync_telemetry_subscription(false);

                let mut quit_because_headless = false;
                if cx.has_global::<CoreFlowShell>() {
                    let shell = cx.global_mut::<CoreFlowShell>();
                    let has_tray = shell.tray.is_some();
                    shell.parked_store = Some(parked);
                    shell.active_window = None;
                    // Never strand an un-reopenable headless background GUI when no tray icon exists!
                    if !has_tray && (!cfg!(target_os = "macos") || hide_dock) {
                        quit_because_headless = true;
                    }
                }
                if quit_because_headless {
                    cx.quit();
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
    let lang = store.ui_lang;
    match action {
        TrayAction::ToggleProxy => store.toggle_proxy(),
        TrayAction::SetRoutingMode(mode) => store.set_routing_mode(mode),
        TrayAction::SetEngineMode(eng) => store.set_engine_mode(eng),
        TrayAction::SelectOutbound(tgt) => store.set_default_outbound(tgt),
        TrayAction::RefreshAllSubs => store.refresh_all_subscriptions(),
        TrayAction::CopyShellEnv => {
            let cmd = store.shell_proxy_export_cmd();
            cx.write_to_clipboard(ClipboardItem::new_string(cmd));
            store.set_notice(
                tr(
                    lang,
                    "已通过菜单栏复制终端代理命令。",
                    "Copied terminal proxy command from tray menu.",
                ),
                false,
            );
        }
        TrayAction::RecoverNetwork => {
            store.bridge.send(GuiCommand::NetworkRecover);
            store.set_notice(
                tr(
                    lang,
                    "正在执行宿主机网络快照还原...",
                    "Restoring host network snapshot...",
                ),
                false,
            );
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

    let cli_urls: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.trim().is_empty() && !a.starts_with('-'))
        .collect();

    let instance_rx = match acquire_or_forward_single_instance(&cli_urls) {
        SingleInstanceGuard::ForwardedToExisting => return,
        SingleInstanceGuard::Primary { rx } => rx,
    };

    let (url_tx, url_rx) = flume::unbounded::<Vec<String>>();
    let (menu_tx, menu_rx) = flume::unbounded::<String>();
    let menu_handler: std::sync::Arc<dyn Fn(MenuEvent) + Send + Sync> =
        std::sync::Arc::new(move |event: MenuEvent| {
            let _ = menu_tx.send(event.id.0);
        });
    MenuEvent::set_event_handler(Some(menu_handler));

    let application = gpui_kit::application().with_assets(gpui_kit::assets::AllAssets);
    application.on_open_urls(move |urls| {
        let _ = url_tx.send(urls);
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
            KeyBinding::new("cmd-,", NavSettings, None),
            KeyBinding::new("cmd-k", QuickSearch, None),
            KeyBinding::new("cmd-n", NewNode, None),
            KeyBinding::new("cmd-r", ProbeNodes, None),
            KeyBinding::new("cmd-w", CloseOrHideWindow, None),
            KeyBinding::new("cmd-q", QuitApp, None),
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
            KeyBinding::new("ctrl-,", NavSettings, None),
            KeyBinding::new("ctrl-k", QuickSearch, None),
            KeyBinding::new("ctrl-n", NewNode, None),
            KeyBinding::new("ctrl-r", ProbeNodes, None),
            KeyBinding::new("ctrl-w", CloseOrHideWindow, None),
            KeyBinding::new("ctrl-q", QuitApp, None),
            KeyBinding::new("escape", DismissOverlay, None),
        ]);

        let mut initial_store = AppStore::init();
        for arg in &cli_urls {
            if initial_store.queue_deep_link(arg) {
                break;
            }
        }
        macos_integration::set_dock_icon_hidden(initial_store.bundle.runtime.hide_dock_icon);

        let rx = initial_store.bridge.msg_rx.clone();
        let tray = MacTrayController::try_new();

        // Gracefully stop any active/starting proxy, shut down auto-spawned user-mode sidecar,
        // and flush background SQLite writes on Quit.
        let quit_sub = cx.on_app_quit(|cx| {
            let (stop_rx, db_flush_rx) = cx
                .try_global::<CoreFlowShell>()
                .and_then(|shell| {
                    let info = if let Some((_, weak)) = &shell.active_window {
                        weak.upgrade().map(|ent| {
                            let app = ent.read(cx);
                            let is_priv = app
                                .store
                                .capabilities
                                .as_ref()
                                .is_some_and(|c| c.is_privileged);
                            let stop_proxy =
                                app.store.service_status.state != ProxyRunState::Stopped;
                            let shutdown_user_daemon = app.store.service_connected
                                && !is_priv
                                && app.store.bridge.was_user_daemon_autostarted();
                            (
                                app.store.bridge.clone(),
                                stop_proxy,
                                shutdown_user_daemon,
                                app.store.flush_db_writes(),
                            )
                        })
                    } else {
                        shell.parked_store.as_ref().map(|store| {
                            let is_priv =
                                store.capabilities.as_ref().is_some_and(|c| c.is_privileged);
                            let stop_proxy = store.service_status.state != ProxyRunState::Stopped;
                            let shutdown_user_daemon = store.service_connected
                                && !is_priv
                                && store.bridge.was_user_daemon_autostarted();
                            (
                                store.bridge.clone(),
                                stop_proxy,
                                shutdown_user_daemon,
                                store.flush_db_writes(),
                            )
                        })
                    };
                    info.map(|(bridge, stop_proxy, shutdown_user_daemon, db_ack)| {
                        let stop_ack = if stop_proxy || shutdown_user_daemon {
                            let (ack_tx, ack_rx) = flume::bounded(1);
                            bridge.send(GuiCommand::ShutdownForQuit {
                                stop_proxy,
                                shutdown_user_daemon,
                                ack: ack_tx,
                            });
                            Some(ack_rx)
                        } else {
                            None
                        };
                        (stop_ack, db_ack)
                    })
                })
                .unwrap_or((None, None));
            let bg = cx.background_executor().clone();
            async move {
                use futures::FutureExt;
                if let Some(db_rx) = db_flush_rx {
                    futures::select! {
                        _ = db_rx.recv_async().fuse() => {},
                        _ = bg.timer(Duration::from_secs(2)).fuse() => {},
                    }
                }
                if let Some(ack_rx) = stop_rx {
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

        let url_rx = url_rx.clone();
        let menu_rx = menu_rx.clone();
        let instance_rx = instance_rx.clone();
        cx.spawn(async move |cx: &mut AsyncApp| {
            let mut next_audit_interval: Option<Duration> = Some(Duration::from_secs(15));
            let mut last_audit_at = Instant::now();
            let mut last_sub_check_at = Instant::now();
            loop {
                let mut batch = Vec::new();
                let mut incoming_urls = Vec::new();
                let mut incoming_menu_ids = Vec::new();
                let mut force_show_window = false;
                let mut timer_due = false;

                {
                    use futures::FutureExt;
                    let wait_dur = match next_audit_interval {
                        Some(period) => period.saturating_sub(last_audit_at.elapsed()),
                        None => Duration::from_secs(3600),
                    };
                    let has_audit_timer = next_audit_interval.is_some();
                    let bg = cx.background_executor().clone();

                    futures::select! {
                        msg = rx.recv_async().fuse() => {
                            if let Ok(m) = msg {
                                batch.push(m);
                            } else {
                                break;
                            }
                        }
                        urls = url_rx.recv_async().fuse() => {
                            if let Ok(u) = urls {
                                incoming_urls.extend(u);
                            }
                        }
                        inst = instance_rx.recv_async().fuse() => {
                            if let Ok(payload) = inst {
                                if payload.show {
                                    force_show_window = true;
                                }
                                incoming_urls.extend(payload.urls);
                            }
                        }
                        menu_id = menu_rx.recv_async().fuse() => {
                            if let Ok(id) = menu_id {
                                incoming_menu_ids.push(id);
                            }
                        }
                        _ = bg.timer(wait_dur).fuse() => {
                            if has_audit_timer {
                                timer_due = true;
                            }
                        }
                    }
                }

                while let Ok(msg) = rx.try_recv() {
                    batch.push(msg);
                }
                while let Ok(urls) = url_rx.try_recv() {
                    incoming_urls.extend(urls);
                }
                while let Ok(payload) = instance_rx.try_recv() {
                    if payload.show {
                        force_show_window = true;
                    }
                    incoming_urls.extend(payload.urls);
                }
                while let Ok(id) = menu_rx.try_recv() {
                    incoming_menu_ids.push(id);
                }

                let audit_due = timer_due
                    || next_audit_interval.is_some_and(|period| last_audit_at.elapsed() >= period);
                if audit_due {
                    last_audit_at = Instant::now();
                }
                let sub_check_due = last_sub_check_at.elapsed() >= Duration::from_secs(30);
                if sub_check_due {
                    last_sub_check_at = Instant::now();
                }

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

                    let mut should_show_window = force_show_window;
                    let mut should_quit = false;

                    if let Some(app_ent) = active_ent {
                        let mut tray_actions = Vec::new();
                        app_ent.update(cx, |app, cx| {
                            let mut dirty = app.store.drain_db_errors();
                            if audit_due {
                                app.store.bridge.send(GuiCommand::RequestAuditSnapshot);
                            }
                            if sub_check_due {
                                app.store.check_auto_refresh_subscriptions();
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
                                        app.store.apply_bridge_message(msg);
                                        if app.store.active_page == ActivePage::Monitor
                                            && app.store.monitor_tab == MonitorTab::Connections
                                        {
                                            dirty = true;
                                        }
                                    }
                                    BridgeMessage::Event(IpcEvent::TrafficTick(_)) => {
                                        let prev_sig = app
                                            .store
                                            .traffic_history
                                            .back()
                                            .map(|t| {
                                                (
                                                    t.down_bytes_per_sec,
                                                    t.up_bytes_per_sec,
                                                    t.active_connections,
                                                )
                                            })
                                            .unwrap_or((0, 0, 0));
                                        app.store.apply_bridge_message(msg);
                                        let next_sig = app
                                            .store
                                            .traffic_history
                                            .back()
                                            .map(|t| {
                                                (
                                                    t.down_bytes_per_sec,
                                                    t.up_bytes_per_sec,
                                                    t.active_connections,
                                                )
                                            })
                                            .unwrap_or((0, 0, 0));
                                        if (app.store.active_page == ActivePage::Dashboard
                                            && (app.store.service_status.state
                                                == ProxyRunState::Running
                                                || prev_sig != next_sig))
                                            || (app.store.active_page == ActivePage::Monitor
                                                && prev_sig != next_sig)
                                        {
                                            dirty = true;
                                        }
                                    }
                                    BridgeMessage::AuditSnapshotUpdated(_) => {
                                        let prev_mode = app.store.bundle.runtime.routing_mode;
                                        let prev_ssid =
                                            app.store.audit_snapshot.current_ssid.clone();
                                        let prev_notice_len = app.store.logs.len();
                                        app.store.apply_bridge_message(msg);
                                        if (app.store.active_page == ActivePage::Monitor
                                            && app.store.monitor_tab == MonitorTab::HistoryDns)
                                            || app.store.active_page == ActivePage::Dashboard
                                            || app.store.active_page == ActivePage::Rules
                                            || app.store.active_page == ActivePage::Settings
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
                                for id in &incoming_menu_ids {
                                    if let Some(act) = t.resolve_menu_id(id) {
                                        tray_actions.push(act);
                                    }
                                }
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

                            app.store.sync_telemetry_subscription(true);
                            next_audit_interval = compute_next_audit_interval(&app.store, true);

                            if dirty {
                                cx.notify();
                            }
                        });
                    } else if let Some(mut store) =
                        cx.global_mut::<CoreFlowShell>().parked_store.take()
                    {
                        let _ = store.drain_db_errors();
                        if audit_due {
                            store.bridge.send(GuiCommand::RequestAuditSnapshot);
                        }
                        if sub_check_due {
                            store.check_auto_refresh_subscriptions();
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
                            for id in &incoming_menu_ids {
                                if let Some(act) = t.resolve_menu_id(id) {
                                    tray_actions.push(act);
                                }
                            }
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

                        store.sync_telemetry_subscription(false);
                        next_audit_interval = compute_next_audit_interval(&store, false);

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
