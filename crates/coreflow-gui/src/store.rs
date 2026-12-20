use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use coreflow_adapter::check_compatibility;
use coreflow_ir::{
    AppMatcher, AppRule, AppUpdateStatus, AuditSnapshot, ChainId, CompatDiagnostic,
    CompiledConfigPreview, ConnectionSnapshot, CoreBinary, CoreFlowStore, CoreKind,
    DiagnosticSeverity, EngineMode, FetchedSubscription, GroupId, InstalledAppInfo, IpIntelReport,
    IpcEvent, LogEntry, LogLevel, MitmCaInfo, NetworkGuardStatus, NodeId, OnDemandAction,
    OnDemandNetworkType, OnDemandRule, OutboundTarget, ProxyChain, ProxyGroup, ProxyGroupKind,
    ProxyRunState, RoutingMode, RuleId, RuleProvider, RunningProcessInfo, ServerExportBundle,
    ServerExportTarget, ServiceCapabilities, ServiceStatus, SubId, SubStorePipeline,
    SubscriptionImportMode, SubscriptionProfile, TrafficRule, TrafficRuleId, TrafficRuleKind,
    TrafficTick, TunStack, UnifiedIrBundle, WebDavConfig, WebDavSyncDirection,
    apply_substore_pipeline, export_vps_server_config, extract_subscription_deep_link,
    parse_share_links_batch, parse_subscription_full, sanitize_log_line, sanitize_ruleset_stem,
    to_share_link,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::bridge::{BridgeMessage, GuiCommand, IpcBridgeHandle};
use crate::i18n::{
    UiLang, engine_mode_label, import_mode_label, routing_mode_label, tr,
};
use crate::macos_integration;
use crate::qr;

const TRAFFIC_HISTORY_LEN: usize = 60;
const GUI_LOG_RING_LEN: usize = 1000;
const SUB_AUTO_REFRESH_RETRY_COOLDOWN: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivePage {
    Dashboard,
    Nodes,
    Chains,
    Rules,
    Monitor,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodesTab {
    SingleNodes,
    Subscriptions,
    ProxyGroups,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesTab {
    Apps,
    DomainGeo,
    RuleProviders,
    OnDemand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorTab {
    Connections,
    HistoryDns,
    Logs,
    Mitm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppPickerTab {
    InstalledApps,
    RunningProcesses,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnDemandNetDraft {
    WifiSsid,
    AnyWifi,
    Ethernet,
}

impl OnDemandNetDraft {
    pub const fn label_i18n(self, lang: UiLang) -> &'static str {
        match self {
            Self::WifiSsid => tr(lang, "匹配当前 / 指定 SSID", "Match Specific Wi-Fi SSID"),
            Self::AnyWifi => tr(lang, "任意 Wi-Fi 网络", "Any Wi-Fi Network"),
            Self::Ethernet => tr(lang, "有线以太网连接", "Wired Ethernet"),
        }
    }
}

type DbWriteJob = Box<dyn FnOnce(&CoreFlowStore) -> Result<(), String> + Send + 'static>;

pub struct AppStore {
    pub db: Option<Arc<CoreFlowStore>>,
    db_writer: Option<flume::Sender<DbWriteJob>>,
    pub db_error_rx: Option<flume::Receiver<String>>,
    pub db_init_error: Option<String>,
    pub bridge: IpcBridgeHandle,
    pub ui_lang: UiLang,
    pub active_page: ActivePage,
    pub nodes_tab: NodesTab,
    pub rules_tab: RulesTab,
    pub monitor_tab: MonitorTab,
    pub bundle: UnifiedIrBundle,
    pub diagnostics: Vec<CompatDiagnostic>,
    pub compat_error_nodes: HashSet<NodeId>,
    pub tray_revision: u64,

    // Transient unprivileged fallback state (never overwrites persisted EngineMode::UtunSplit in SQLite)
    pub unprivileged_mode_fallback: bool,
    pub desired_privileged_mode: Option<EngineMode>,
    pub daemon_has_active_bundle: bool,

    // Live daemon & telemetry state
    pub service_connected: bool,
    pub capabilities: Option<ServiceCapabilities>,
    pub service_status: ServiceStatus,
    pub network_guard: Option<NetworkGuardStatus>,
    pub cores: Vec<CoreBinary>,
    pub installed_apps: Vec<InstalledAppInfo>,
    pub running_processes: Vec<RunningProcessInfo>,
    pub traffic_history: VecDeque<TrafficTick>,
    pub connections: Vec<ConnectionSnapshot>,
    pub logs: VecDeque<LogEntry>,
    pub logs_paused: bool,
    pub log_level_filter: Option<LogLevel>,
    pub ip_intel: Option<IpIntelReport>,
    pub ip_intel_loading: bool,
    pub audit_snapshot: AuditSnapshot,
    pub last_evaluated_ssid: Option<String>,
    pub last_evaluated_net: Option<(Option<String>, bool, bool)>,
    pub on_demand_initialized: bool,
    pub mitm_ca: Option<MitmCaInfo>,
    pub compiled_preview: Option<CompiledConfigPreview>,
    pub app_update_status: Option<AppUpdateStatus>,
    pub chain_latencies: HashMap<ChainId, Option<u32>>,

    // Interactive view state
    pub node_group_filter: Option<String>,
    pub qr_preview: Option<(NodeId, String, String, Vec<u8>)>,
    pub editing_group_id: Option<GroupId>,
    pub selected_group_kind: ProxyGroupKind,
    pub selected_group_members: Vec<NodeId>,
    pub selected_group_subgroups: Vec<GroupId>,
    pub selected_group_include_direct: bool,
    pub selected_group_include_reject: bool,
    pub selected_group_include_all: bool,
    pub selected_group_lb_strategy: Option<String>,
    pub draft_group_preview: Mutex<ProxyGroup>,

    pub selected_substore_sub_id: Option<SubId>,
    pub substore_auto_flag: bool,
    pub substore_dedup: bool,
    pub substore_prefix: String,
    pub substore_suffix: String,
    auto_refresh_cooldowns: HashMap<SubId, Instant>,

    pub app_picker_tab: AppPickerTab,
    pub draft_app_include_children: bool,
    pub draft_traffic_rule_kind: TrafficRuleKind,
    pub draft_traffic_rule_target: OutboundTarget,
    pub draft_ondemand_net: OnDemandNetDraft,
    pub draft_ondemand_action: OnDemandAction,
    pub selected_audit_req_id: Option<String>,
    pub selected_mitm_req_id: Option<String>,
    pub pending_webdav_password: Zeroizing<String>,
    pub pending_deep_link: Option<String>,
    pub sync_inputs_pending: bool,
    pub pending_focus_search: bool,
    pub pending_custom_themes: Option<Vec<(String, Vec<String>)>>,
    pub editing_chain_id: Option<ChainId>,
    pub selected_chain_draft: Vec<NodeId>,
    pub vps_preview: Option<(NodeId, ServerExportBundle)>,
    pub vps_mask_secrets: bool,
    pub notice: Option<(String, bool)>,
    pub pending_batch_subs: HashSet<SubId>,
    pub batch_sub_updated: bool,
    last_telemetry_sub: Option<(bool, bool, bool)>,
}

pub fn extract_any_subscription_deep_link(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(url) = extract_subscription_deep_link(trimmed) {
        return Some(url);
    }
    if let Some(rest) = trimmed
        .strip_prefix("coreflow://")
        .or_else(|| trimmed.strip_prefix("COREFLOW://"))
    {
        return extract_subscription_deep_link(&format!("clash://{rest}"));
    }
    None
}

impl AppStore {
    pub fn init() -> Self {
        let mut db_init_error: Option<String> = None;
        let (db, mut bundle) = match CoreFlowStore::open_default() {
            Ok(store) => match store.load_bundle() {
                Ok(b) => (Some(Arc::new(store)), b),
                Err(err) => {
                    db_init_error = Some(format!(
                        "加密数据库读取失败（已进入只读保护模式防止数据覆写）：{err}"
                    ));
                    (None, UnifiedIrBundle::default())
                }
            },
            Err(err) => {
                db_init_error = Some(format!(
                    "加密数据库初始化失败（请检查系统钥匙串解锁状态，当前为只读保护模式）：{err}"
                ));
                (None, UnifiedIrBundle::default())
            }
        };

        #[cfg(not(target_os = "windows"))]
        {
            let os_autostart = macos_integration::is_launch_at_login_enabled();
            if os_autostart != bundle.runtime.launch_at_login {
                bundle.runtime.launch_at_login = os_autostart;
            }
        }

        let ui_lang = UiLang::from_code(&bundle.runtime.config_override.ui_language);
        let diagnostics = check_compatibility(&bundle, bundle.runtime.active_core);
        let compat_error_nodes: HashSet<NodeId> = diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .filter_map(|d| d.node_id)
            .collect();

        // Initialize Sub-Store controls from the first persisted subscription instead of hardcoded defaults
        let initial_sub_id = bundle.subscriptions.first().map(|s| s.id);
        let initial_pipe = bundle
            .subscriptions
            .first()
            .map(|s| s.pipeline.clone())
            .unwrap_or_default();

        // Spawn IPC bridge and offload startup scans (apps / cores / Wi-Fi env) off UI thread!
        let bridge = IpcBridgeHandle::spawn();
        bridge.send(GuiCommand::BootstrapScan);

        let now = Utc::now();
        let mut traffic_history = VecDeque::with_capacity(TRAFFIC_HISTORY_LEN);
        for idx in 0..TRAFFIC_HISTORY_LEN {
            let offset_secs = (TRAFFIC_HISTORY_LEN - 1 - idx) as i64;
            traffic_history.push_back(TrafficTick {
                up_bytes_per_sec: 0,
                down_bytes_per_sec: 0,
                total_up_bytes: 0,
                total_down_bytes: 0,
                active_connections: 0,
                timestamp: now - chrono::Duration::seconds(offset_secs),
            });
        }

        let mut logs = VecDeque::with_capacity(GUI_LOG_RING_LEN);
        logs.push_back(LogEntry {
            timestamp: now,
            level: if db_init_error.is_some() {
                LogLevel::Error
            } else {
                LogLevel::Info
            },
            source: "coreflow-gui".to_string(),
            message: db_init_error.clone().unwrap_or_else(|| {
                format!(
                    "已就绪（{} 个节点 · {} 个订阅 · {} 个策略组 · {} 条链路 · {} 条规则）",
                    bundle.nodes.len(),
                    bundle.subscriptions.len(),
                    bundle.proxy_groups.len(),
                    bundle.chains.len(),
                    bundle.app_rules.len() + bundle.traffic_rules.len(),
                )
            }),
        });

        let (db_writer, db_error_rx) = match db.as_ref() {
            Some(store_arc) => {
                let (tx, rx) = flume::unbounded::<DbWriteJob>();
                let (err_tx, err_rx) = flume::unbounded::<String>();
                let db_bg = Arc::clone(store_arc);
                match std::thread::Builder::new()
                    .name("coreflow-db-writer".to_string())
                    .spawn(move || {
                        while let Ok(job) = rx.recv() {
                            if let Err(err_msg) = job(&db_bg) {
                                let _ = err_tx.send(err_msg);
                            }
                        }
                    }) {
                    Ok(_) => (Some(tx), Some(err_rx)),
                    Err(_) => (None, None),
                }
            }
            None => (None, None),
        };

        let initial_notice = db_init_error.clone().map(|e| (e, true));

        Self {
            db,
            db_writer,
            db_error_rx,
            db_init_error,
            bridge,
            ui_lang,
            active_page: ActivePage::Dashboard,
            nodes_tab: NodesTab::SingleNodes,
            rules_tab: RulesTab::Apps,
            monitor_tab: MonitorTab::Connections,
            bundle,
            diagnostics,
            compat_error_nodes,
            tray_revision: 1,
            unprivileged_mode_fallback: false,
            desired_privileged_mode: None,
            daemon_has_active_bundle: false,
            service_connected: false,
            capabilities: None,
            service_status: ServiceStatus::default(),
            network_guard: None,
            cores: Vec::new(),
            installed_apps: Vec::new(),
            running_processes: Vec::new(),
            traffic_history,
            connections: Vec::new(),
            logs,
            logs_paused: false,
            log_level_filter: None,
            ip_intel: None,
            ip_intel_loading: false,
            audit_snapshot: AuditSnapshot::default(),
            last_evaluated_ssid: None,
            last_evaluated_net: None,
            on_demand_initialized: false,
            mitm_ca: None,
            compiled_preview: None,
            app_update_status: None,
            chain_latencies: HashMap::new(),
            node_group_filter: None,
            qr_preview: None,
            editing_group_id: None,
            selected_group_kind: ProxyGroupKind::UrlTest,
            selected_group_members: Vec::new(),
            selected_group_subgroups: Vec::new(),
            selected_group_include_direct: false,
            selected_group_include_reject: false,
            selected_group_include_all: false,
            selected_group_lb_strategy: None,
            draft_group_preview: Mutex::new(ProxyGroup::new(
                "_preview",
                ProxyGroupKind::Select,
                Vec::new(),
            )),
            selected_substore_sub_id: initial_sub_id,
            substore_auto_flag: initial_pipe.auto_region_flag,
            substore_dedup: initial_pipe.deduplicate,
            substore_prefix: initial_pipe.name_prefix,
            substore_suffix: initial_pipe.name_suffix,
            auto_refresh_cooldowns: HashMap::new(),
            app_picker_tab: AppPickerTab::InstalledApps,
            draft_app_include_children: false,
            draft_traffic_rule_kind: TrafficRuleKind::DomainSuffix,
            draft_traffic_rule_target: OutboundTarget::DefaultOutbound,
            draft_ondemand_net: OnDemandNetDraft::WifiSsid,
            draft_ondemand_action: OnDemandAction::Connect,
            selected_audit_req_id: None,
            selected_mitm_req_id: None,
            pending_webdav_password: Zeroizing::new(String::new()),
            pending_deep_link: None,
            sync_inputs_pending: false,
            pending_focus_search: false,
            pending_custom_themes: None,
            editing_chain_id: None,
            selected_chain_draft: Vec::new(),
            vps_preview: None,
            vps_mask_secrets: true,
            notice: initial_notice,
            pending_batch_subs: HashSet::new(),
            batch_sub_updated: false,
            last_telemetry_sub: None,
        }
    }

    #[inline]
    pub const fn ui_lang(&self) -> UiLang {
        self.ui_lang
    }

    /// Swaps this live `AppStore` out into an App-scoped parking slot when the window closes,
    /// leaving an inert lightweight tombstone behind on the closing view.
    pub fn take_into_parked(&mut self) -> Self {
        let tombstone = Self {
            db: None,
            db_writer: None,
            db_error_rx: None,
            db_init_error: None,
            bridge: self.bridge.clone(),
            ui_lang: self.ui_lang,
            active_page: ActivePage::Dashboard,
            nodes_tab: NodesTab::SingleNodes,
            rules_tab: RulesTab::Apps,
            monitor_tab: MonitorTab::Connections,
            bundle: UnifiedIrBundle::default(),
            diagnostics: Vec::new(),
            compat_error_nodes: HashSet::new(),
            tray_revision: 0,
            unprivileged_mode_fallback: false,
            desired_privileged_mode: None,
            daemon_has_active_bundle: false,
            service_connected: false,
            capabilities: None,
            service_status: ServiceStatus::default(),
            network_guard: None,
            cores: Vec::new(),
            installed_apps: Vec::new(),
            running_processes: Vec::new(),
            traffic_history: VecDeque::new(),
            connections: Vec::new(),
            logs: VecDeque::new(),
            logs_paused: false,
            log_level_filter: None,
            ip_intel: None,
            ip_intel_loading: false,
            audit_snapshot: AuditSnapshot::default(),
            last_evaluated_ssid: None,
            last_evaluated_net: None,
            on_demand_initialized: false,
            mitm_ca: None,
            compiled_preview: None,
            app_update_status: None,
            chain_latencies: HashMap::new(),
            node_group_filter: None,
            qr_preview: None,
            editing_group_id: None,
            selected_group_kind: ProxyGroupKind::UrlTest,
            selected_group_members: Vec::new(),
            selected_group_subgroups: Vec::new(),
            selected_group_include_direct: false,
            selected_group_include_reject: false,
            selected_group_include_all: false,
            selected_group_lb_strategy: None,
            draft_group_preview: Mutex::new(ProxyGroup::new(
                "_preview",
                ProxyGroupKind::Select,
                Vec::new(),
            )),
            selected_substore_sub_id: None,
            substore_auto_flag: true,
            substore_dedup: true,
            substore_prefix: String::new(),
            substore_suffix: String::new(),
            auto_refresh_cooldowns: HashMap::new(),
            app_picker_tab: AppPickerTab::InstalledApps,
            draft_app_include_children: false,
            draft_traffic_rule_kind: TrafficRuleKind::DomainSuffix,
            draft_traffic_rule_target: OutboundTarget::DefaultOutbound,
            draft_ondemand_net: OnDemandNetDraft::WifiSsid,
            draft_ondemand_action: OnDemandAction::Connect,
            selected_audit_req_id: None,
            selected_mitm_req_id: None,
            pending_webdav_password: Zeroizing::new(String::new()),
            pending_deep_link: None,
            sync_inputs_pending: false,
            pending_focus_search: false,
            pending_custom_themes: None,
            editing_chain_id: None,
            selected_chain_draft: Vec::new(),
            vps_preview: None,
            vps_mask_secrets: true,
            notice: None,
            pending_batch_subs: HashSet::new(),
            batch_sub_updated: false,
            last_telemetry_sub: None,
        };
        std::mem::replace(self, tombstone)
    }

    /// Enqueues a SQLite/vault persistence closure onto the single FIFO background writer thread
    /// so UI mutations never block on SQLite's `Mutex` and causal write ordering is 100% preserved.
    pub fn enqueue_db_write<F>(&self, job: F)
    where
        F: FnOnce(&CoreFlowStore) -> coreflow_ir::Result<()> + Send + 'static,
    {
        let boxed: DbWriteJob = Box::new(move |db| job(db).map_err(|e| e.to_string()));
        match &self.db_writer {
            Some(tx) => {
                if let Err(flume::SendError(unhandled)) = tx.send(boxed)
                    && let Some(db) = self.db.as_deref()
                {
                    let _ = unhandled(db);
                }
            }
            None => {
                if let Some(db) = self.db.as_deref() {
                    let _ = boxed(db);
                }
            }
        }
    }

    /// Drains any asynchronous SQLite persistence errors reported by `db_writer` and surfaces them as UI notices.
    pub fn drain_db_errors(&mut self) -> bool {
        let mut errs = Vec::new();
        if let Some(rx) = &self.db_error_rx {
            while let Ok(err) = rx.try_recv() {
                errs.push(err);
            }
        }
        if errs.is_empty() {
            return false;
        }
        let prefix = tr(self.ui_lang, "数据库写入异常", "Database persistence error");
        for err in errs {
            self.set_notice(format!("{prefix}：{err}"), true);
        }
        true
    }

    /// Enqueues a flush barrier on the background SQLite writer thread and returns a receiver that
    /// resolves once all previously queued writes have committed.
    pub fn flush_db_writes(&self) -> Option<flume::Receiver<()>> {
        let tx = self.db_writer.as_ref()?;
        let (ack_tx, ack_rx) = flume::bounded(1);
        tx.send(Box::new(move |_| {
            let _ = ack_tx.send(());
            Ok(())
        }))
        .ok()?;
        Some(ack_rx)
    }

    /// Updates the daemon's per-client `SubscribeTelemetry` filter so live logs, 2Hz connection
    /// snapshots, and 1Hz traffic ticks are pushed ONLY while visible or needed by the Menu Bar speed indicator.
    pub fn sync_telemetry_subscription(&mut self, window_open: bool) {
        if !self.service_connected {
            self.last_telemetry_sub = None;
            return;
        }
        let enable_logs = window_open
            && self.active_page == ActivePage::Monitor
            && self.monitor_tab == MonitorTab::Logs
            && !self.logs_paused;
        let enable_connections = window_open
            && self.active_page == ActivePage::Monitor
            && self.monitor_tab == MonitorTab::Connections;
        let enable_traffic = (window_open && self.active_page == ActivePage::Dashboard)
            || (self.bundle.runtime.tray_show_speed
                && self.service_status.state == ProxyRunState::Running);
        let desired = (enable_logs, enable_connections, enable_traffic);
        if self.last_telemetry_sub != Some(desired) {
            self.last_telemetry_sub = Some(desired);
            self.bridge.send(GuiCommand::SubscribeTelemetry {
                enable_logs,
                enable_connections,
                enable_traffic,
            });
        }
    }

    fn ensure_writable_db(&mut self) -> bool {
        if self.db.is_some() {
            true
        } else {
            let msg = self.db_init_error.clone().unwrap_or_else(|| {
                tr(
                    self.ui_lang,
                    "数据库不可用（只读保护模式）",
                    "Database unavailable (read-only safety mode)",
                )
                .to_string()
            });
            self.set_notice(msg, true);
            false
        }
    }

    /// Persists `RuntimeConfig` while preserving the user's chosen privileged `EngineMode` if
    /// the session is currently running under a transient unprivileged `SystemProxy` fallback.
    fn persist_runtime(&self) {
        let mut rt = self.bundle.runtime.clone();
        if self.unprivileged_mode_fallback
            && let Some(saved_mode) = self.desired_privileged_mode
        {
            rt.engine_mode = saved_mode;
            rt.tun_enabled = matches!(saved_mode, EngineMode::UtunSplit | EngineMode::WinDivert);
        }
        self.enqueue_db_write(move |db| db.save_runtime_config(&rt));
    }

    /// Returns a copy of the bundle with VPS reverse-export secrets and WebDAV credentials scrubbed
    /// before transmission over local IPC to `coreflow-service`.
    pub fn scrubbed_bundle(&self) -> UnifiedIrBundle {
        self.bundle.scrubbed_for_ipc()
    }

    fn cleanup_stale_group_filter(&mut self) {
        if let Some(active_g) = &self.node_group_filter
            && !self.bundle.nodes.iter().any(|n| &n.group == active_g)
        {
            self.node_group_filter = None;
        }
        if let Some(sel_sub) = self.selected_substore_sub_id
            && !self.bundle.subscriptions.iter().any(|s| s.id == sel_sub)
        {
            self.selected_substore_sub_id = self.bundle.subscriptions.first().map(|s| s.id);
        }
    }

    pub fn queue_deep_link(&mut self, raw: &str) -> bool {
        if let Some(sub_url) = extract_any_subscription_deep_link(raw) {
            self.pending_deep_link = Some(sub_url);
            self.active_page = ActivePage::Nodes;
            self.nodes_tab = NodesTab::Subscriptions;
            true
        } else if !raw.trim().is_empty() && raw.contains("://") {
            let _ = self.import_links(raw);
            self.active_page = ActivePage::Nodes;
            self.nodes_tab = NodesTab::SingleNodes;
            true
        } else {
            false
        }
    }

    pub fn confirm_pending_deep_link(&mut self) {
        if let Some(url) = self.pending_deep_link.take() {
            self.active_page = ActivePage::Nodes;
            self.nodes_tab = NodesTab::Subscriptions;
            let _ = self.create_and_fetch_subscription("", &url);
        }
    }

    pub fn dismiss_pending_deep_link(&mut self) {
        self.pending_deep_link = None;
    }

    pub fn recompute_compat(&mut self) {
        self.diagnostics = check_compatibility(&self.bundle, self.bundle.runtime.active_core);
        self.compat_error_nodes = self
            .diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .filter_map(|d| d.node_id)
            .collect();
        self.tray_revision = self.tray_revision.wrapping_add(1);
    }

    pub fn set_notice(&mut self, msg: impl Into<String>, is_error: bool) {
        let msg = msg.into();
        self.push_log(
            if is_error {
                LogLevel::Error
            } else {
                LogLevel::Info
            },
            "coreflow-gui",
            msg.clone(),
        );
        self.notice = Some((msg, is_error));
    }

    pub fn push_log(&mut self, level: LogLevel, source: &str, message: String) {
        if self.logs_paused {
            return;
        }
        if self.logs.len() >= GUI_LOG_RING_LEN {
            self.logs.pop_front();
        }
        self.logs.push_back(LogEntry {
            timestamp: Utc::now(),
            level,
            source: source.to_string(),
            message: sanitize_log_line(&message),
        });
    }

    /// Periodically checks enabled subscriptions with `update_interval_mins > 0` and triggers
    /// background refreshes when due.
    pub fn check_auto_refresh_subscriptions(&mut self) {
        let now_utc = Utc::now();
        let now_inst = Instant::now();
        let due_ids: Vec<SubId> = self
            .bundle
            .subscriptions
            .iter()
            .filter(|s| s.enabled && s.update_interval_mins > 0 && !s.url.trim().is_empty())
            .filter(|s| {
                s.updated_at.is_none_or(|ts| {
                    now_utc.signed_duration_since(ts).num_minutes()
                        >= i64::from(s.update_interval_mins)
                })
            })
            .filter(|s| {
                self.auto_refresh_cooldowns
                    .get(&s.id)
                    .is_none_or(|last| now_inst.duration_since(*last) >= SUB_AUTO_REFRESH_RETRY_COOLDOWN)
            })
            .map(|s| s.id)
            .collect();

        for sid in due_ids {
            self.auto_refresh_cooldowns.insert(sid, now_inst);
            self.refresh_subscription(sid);
        }
    }

    pub fn apply_bridge_message(&mut self, msg: BridgeMessage) {
        let lang = self.ui_lang;
        match msg {
            BridgeMessage::BootstrapReady {
                installed_apps,
                local_cores,
                audit_env,
            } => {
                self.installed_apps = installed_apps;
                if self.cores.is_empty() {
                    self.cores = local_cores;
                }
                if !self.on_demand_initialized {
                    self.audit_snapshot.current_ssid = audit_env.current_ssid;
                    self.audit_snapshot.is_wifi = audit_env.is_wifi;
                    self.audit_snapshot.is_ethernet = audit_env.is_ethernet;
                    self.audit_snapshot.intranet_ips = audit_env.intranet_ips;
                }
            }
            BridgeMessage::InstalledAppsScanned(apps) => {
                let count = apps.len();
                self.installed_apps = apps;
                self.set_notice(
                    match lang {
                        UiLang::ZhCn => format!("已扫描到 {count} 个本地应用"),
                        UiLang::EnUs => format!("Scanned {count} installed applications"),
                    },
                    false,
                );
            }
            BridgeMessage::RunningProcessesScanned(procs) => {
                let count = procs.len();
                self.running_processes = procs;
                self.set_notice(
                    match lang {
                        UiLang::ZhCn => format!("已读取 {count} 个运行中进程"),
                        UiLang::EnUs => format!("Loaded {count} running processes"),
                    },
                    false,
                );
            }
            BridgeMessage::LaunchAtLoginUpdated { enabled, result } => match result {
                Ok(path) => {
                    self.bundle.runtime.launch_at_login = enabled;
                    self.persist_runtime();
                    let msg = if enabled {
                        match lang {
                            UiLang::ZhCn => format!("已启用开机自动启动（{path}）"),
                            UiLang::EnUs => format!("Enabled Launch at Login ({path})"),
                        }
                    } else {
                        tr(
                            lang,
                            "已关闭开机自动启动",
                            "Disabled Launch at Login",
                        )
                        .to_string()
                    };
                    self.set_notice(msg, false);
                }
                Err(err) => {
                    let prefix = tr(lang, "设置开机自启失败", "Failed to update Launch at Login");
                    self.set_notice(format!("{prefix}：{err}"), true);
                }
            },
            BridgeMessage::CustomThemesLoaded(files) => {
                self.pending_custom_themes = Some(files);
            }
            BridgeMessage::BundleRestored { bundle, notice } => {
                match self.apply_restored_bundle(*bundle) {
                    Ok(()) => self.set_notice(notice, false),
                    Err(err) => {
                        let p = tr(lang, "数据库恢复失败", "Database restore failed");
                        self.set_notice(format!("{p}：{err}"), true);
                    }
                }
            }
            BridgeMessage::Connected(caps) => {
                self.service_connected = true;
                let is_privileged = caps.is_privileged;
                self.capabilities = Some(caps);
                if !is_privileged
                    && matches!(
                        self.bundle.runtime.engine_mode,
                        EngineMode::UtunSplit | EngineMode::WinDivert
                    )
                    && self.service_status.state != ProxyRunState::Running
                {
                    self.desired_privileged_mode = Some(self.bundle.runtime.engine_mode);
                    self.unprivileged_mode_fallback = true;
                    self.bundle.runtime.engine_mode = EngineMode::SystemProxy;
                    self.bundle.runtime.tun_enabled = false;
                    self.recompute_compat();
                    self.set_notice(
                        tr(
                            lang,
                            "守护服务当前以普通用户权限运行，本次会话已临时切换为「轻量模式 · 系统代理」；授权安装提权服务后将自动恢复 TUN 分流。",
                            "Daemon is running without root/admin privileges; temporarily using System Proxy mode until privileged TUN service is enabled.",
                        ),
                        false,
                    );
                } else if is_privileged && self.unprivileged_mode_fallback {
                    let restored = self
                        .desired_privileged_mode
                        .take()
                        .unwrap_or(EngineMode::UtunSplit);
                    self.unprivileged_mode_fallback = false;
                    self.bundle.runtime.engine_mode = restored;
                    self.bundle.runtime.tun_enabled =
                        matches!(restored, EngineMode::UtunSplit | EngineMode::WinDivert);
                    self.recompute_compat();
                }
                self.tray_revision = self.tray_revision.wrapping_add(1);
            }
            BridgeMessage::Disconnected(_reason) => {
                self.service_connected = false;
                self.daemon_has_active_bundle = false;
                self.last_telemetry_sub = None;
                self.capabilities = None;
                self.service_status.state = ProxyRunState::Stopped;
                self.ip_intel_loading = false;
                self.pending_webdav_password = Zeroizing::new(String::new());
                self.pending_batch_subs.clear();
                self.batch_sub_updated = false;
                self.tray_revision = self.tray_revision.wrapping_add(1);
            }
            BridgeMessage::StatusUpdated(st) => {
                if st.state == ProxyRunState::Stopped {
                    self.daemon_has_active_bundle = false;
                }
                if self.service_status.state != st.state {
                    self.tray_revision = self.tray_revision.wrapping_add(1);
                }
                self.service_status = st;
            }
            BridgeMessage::CoresUpdated(cores) => {
                if !cores.is_empty() {
                    self.cores = cores;
                }
            }
            BridgeMessage::CoreInstalled(bin) => {
                self.set_notice(
                    match lang {
                        UiLang::ZhCn => format!(
                            "已安装 {} ({})，SHA-256 校验通过。",
                            bin.kind.display_name(),
                            bin.version
                        ),
                        UiLang::EnUs => format!(
                            "Installed {} ({}) with verified SHA-256.",
                            bin.kind.display_name(),
                            bin.version
                        ),
                    },
                    false,
                );
                self.cores.retain(|c| c.kind != bin.kind);
                self.cores.push(bin);
            }
            BridgeMessage::ProbeResults(results) => {
                let mut ok_count = 0usize;
                let index_by_id: HashMap<NodeId, usize> = self
                    .bundle
                    .nodes
                    .iter()
                    .enumerate()
                    .map(|(i, n)| (n.id, i))
                    .collect();
                let mut updated_indices = Vec::with_capacity(results.len());
                let mut any_chain_updated = false;
                for res in results {
                    if let Some(cid) = res.chain_id {
                        let ms = res.http204_ms.or(res.tcping_ms);
                        if ms.is_some() {
                            ok_count += 1;
                        }
                        self.chain_latencies.insert(cid, ms);
                        any_chain_updated = true;
                    }
                    if let Some(node_id) = res.node_id
                        && let Some(&idx) = index_by_id.get(&node_id)
                    {
                        let node = &mut self.bundle.nodes[idx];
                        if res.tcping_ms.is_some() {
                            node.probe_cache.tcping_ms = res.tcping_ms;
                        }
                        if res.http204_ms.is_some() {
                            node.probe_cache.http204_ms = res.http204_ms;
                        }
                        node.probe_cache.checked_at = Some(res.checked_at);
                        if res.tcping_ms.is_some() || res.http204_ms.is_some() {
                            ok_count += 1;
                        }
                        updated_indices.push((idx, res.checked_at));
                    }
                }
                if !updated_indices.is_empty() {
                    let owned_batch: Vec<(coreflow_ir::StandaloneNode, chrono::DateTime<Utc>)> =
                        updated_indices
                            .into_iter()
                            .map(|(idx, ts)| (self.bundle.nodes[idx].clone(), ts))
                            .collect();
                    self.enqueue_db_write(move |db| {
                        let refs: Vec<(&coreflow_ir::StandaloneNode, chrono::DateTime<Utc>)> =
                            owned_batch.iter().map(|(n, ts)| (n, *ts)).collect();
                        db.record_probe_results_batch(&refs)
                    });
                }
                if !self.bundle.nodes.is_empty() || any_chain_updated {
                    self.tray_revision = self.tray_revision.wrapping_add(1);
                }
                self.set_notice(
                    match lang {
                        UiLang::ZhCn => format!("测速完成，{ok_count} 个目标可达"),
                        UiLang::EnUs => format!("Latency test complete: {ok_count} reachable"),
                    },
                    false,
                );
            }
            BridgeMessage::NetworkGuardUpdated(ng) => {
                self.network_guard = Some(ng);
            }
            BridgeMessage::IpIntelUpdated(report) => {
                self.ip_intel_loading = false;
                let unlocked = report
                    .services
                    .iter()
                    .filter(|s| s.status == coreflow_ir::ServiceUnlockStatus::Unlocked)
                    .count();
                let exit_str = report
                    .exit_ipv4
                    .as_deref()
                    .or(report.exit_ipv6.as_deref())
                    .unwrap_or(tr(lang, "未知", "Unknown"));
                self.set_notice(
                    match lang {
                        UiLang::ZhCn => format!(
                            "出口检测完成：{exit_str}（{unlocked}/{} 项服务已解锁）",
                            report.services.len()
                        ),
                        UiLang::EnUs => format!(
                            "Exit IP check complete: {exit_str} ({unlocked}/{} services unlocked)",
                            report.services.len()
                        ),
                    },
                    false,
                );
                self.ip_intel = Some(report);
            }
            BridgeMessage::IpIntelFailed(err) => {
                self.ip_intel_loading = false;
                self.set_notice(err, true);
            }
            BridgeMessage::SubscriptionFetched {
                sub_id,
                group_name,
                url,
                fetched,
            } => {
                self.apply_fetched_subscription(sub_id, &group_name, &url, fetched);
            }
            BridgeMessage::SubscriptionFetchFailed { sub_id, message } => {
                if let Some(sid) = sub_id
                    && self.pending_batch_subs.remove(&sid)
                    && self.pending_batch_subs.is_empty()
                    && self.batch_sub_updated
                {
                    self.batch_sub_updated = false;
                    self.reload_if_running();
                }
                self.set_notice(message, true);
            }
            BridgeMessage::WebDavSynced { direction, result } => match direction {
                WebDavSyncDirection::Upload => {
                    let detail = if result.message.is_empty() {
                        tr(
                            lang,
                            "加密备份已上传至远端 WebDAV",
                            "Encrypted backup uploaded to WebDAV",
                        )
                        .to_string()
                    } else {
                        result.message
                    };
                    let p = tr(lang, "WebDAV 云同步成功", "WebDAV sync succeeded");
                    self.set_notice(format!("{p}：{detail}"), false);
                }
                WebDavSyncDirection::Download => {
                    let pw = std::mem::replace(
                        &mut self.pending_webdav_password,
                        Zeroizing::new(String::new()),
                    );
                    let Some(payload) = result.payload_json else {
                        self.set_notice(
                            tr(
                                lang,
                                "WebDAV 远端未返回有效备份内容",
                                "WebDAV server returned an empty backup payload",
                            ),
                            true,
                        );
                        return;
                    };
                    self.bridge.send(GuiCommand::WebDavDecryptDownloaded {
                        payload_json: payload,
                        backup_password: pw,
                    });
                    self.set_notice(
                        tr(
                            lang,
                            "已下载云端备份，正在后台验证密码并解密...",
                            "Backup downloaded; verifying passphrase & decrypting...",
                        ),
                        false,
                    );
                }
            },
            BridgeMessage::WebDavFailed(err) => {
                self.pending_webdav_password = Zeroizing::new(String::new());
                self.set_notice(err, true);
            }
            BridgeMessage::ConfigPreviewLoaded(preview) => {
                self.compiled_preview = Some(preview);
            }
            BridgeMessage::AuditSnapshotUpdated(snap) => {
                let net_key = (snap.current_ssid.clone(), snap.is_wifi, snap.is_ethernet);
                let net_changed =
                    !self.on_demand_initialized || self.last_evaluated_net.as_ref() != Some(&net_key);
                self.audit_snapshot = snap;
                if net_changed {
                    self.evaluate_on_demand_rules();
                }
            }
            BridgeMessage::MitmCaUpdated(info) => {
                self.mitm_ca = Some(info);
            }
            BridgeMessage::ProvidersUpdated(updated) => {
                let count = updated.len();
                let mut bg_batch = Vec::new();
                for up in updated {
                    if let Some(existing) = self
                        .bundle
                        .rule_providers
                        .iter_mut()
                        .find(|p| p.name == up.name)
                    {
                        existing.updated_at = up.updated_at;
                        bg_batch.push(existing.clone());
                    }
                }
                if !bg_batch.is_empty() {
                    self.enqueue_db_write(move |db| db.upsert_rule_providers_batch(&bg_batch));
                }
                self.reload_if_running();
                self.set_notice(
                    match lang {
                        UiLang::ZhCn => format!("已同步更新 {count} 个远程规则集"),
                        UiLang::EnUs => format!("Synchronized {count} remote rule-sets"),
                    },
                    false,
                );
            }
            BridgeMessage::AppUpdateChecked(status) => {
                if status.update_available {
                    self.set_notice(
                        match lang {
                            UiLang::ZhCn => format!(
                                "检测到新版本 v{}（当前 v{}）：{}",
                                status.latest_version, status.current_version, status.release_url
                            ),
                            UiLang::EnUs => format!(
                                "Update available: v{} (current v{}) — {}",
                                status.latest_version, status.current_version, status.release_url
                            ),
                        },
                        false,
                    );
                } else {
                    self.set_notice(
                        match lang {
                            UiLang::ZhCn => format!("当前已是最新版本（v{}）", status.current_version),
                            UiLang::EnUs => {
                                format!("CoreFlow is up to date (v{})", status.current_version)
                            }
                        },
                        false,
                    );
                }
                self.app_update_status = Some(status);
            }
            BridgeMessage::Notice { message, is_error } => {
                self.set_notice(message, is_error);
            }
            BridgeMessage::Event(ev) => match ev {
                IpcEvent::TrafficTick(tick) => {
                    if self.traffic_history.len() >= TRAFFIC_HISTORY_LEN {
                        self.traffic_history.pop_front();
                    }
                    self.traffic_history.push_back(tick);
                }
                IpcEvent::ConnectionsSnapshot(conns) => {
                    self.connections = conns;
                }
                IpcEvent::LogBatch(batch) => {
                    for entry in batch {
                        self.push_log(entry.level, &entry.source, entry.message);
                    }
                }
                IpcEvent::StateChanged(st) => {
                    if st.state == ProxyRunState::Stopped {
                        self.daemon_has_active_bundle = false;
                    }
                    if self.service_status.state != st.state {
                        self.tray_revision = self.tray_revision.wrapping_add(1);
                    }
                    self.service_status = st;
                }
                IpcEvent::Alert {
                    severity,
                    title,
                    message,
                    recent_logs,
                } => {
                    for line in recent_logs {
                        self.push_log(LogLevel::Error, "core-sidecar", line);
                    }
                    self.set_notice(
                        format!("{title}: {message}"),
                        severity == DiagnosticSeverity::Error,
                    );
                }
            },
        }
    }

    // ---- On-Demand SSID & Network Evaluator ----

    pub fn evaluate_on_demand_rules(&mut self) {
        self.on_demand_initialized = true;
        self.last_evaluated_ssid = self.audit_snapshot.current_ssid.clone();
        self.last_evaluated_net = Some((
            self.audit_snapshot.current_ssid.clone(),
            self.audit_snapshot.is_wifi,
            self.audit_snapshot.is_ethernet,
        ));

        let cur_ssid = self
            .audit_snapshot
            .current_ssid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_lan = !self.audit_snapshot.intranet_ips.is_empty();
        let is_wifi = self.audit_snapshot.is_wifi || cur_ssid.is_some();
        let is_eth =
            self.audit_snapshot.is_ethernet || (!is_wifi && cur_ssid.is_none() && has_lan);

        let matched_rule = self
            .bundle
            .on_demand_rules
            .iter()
            .filter(|r| r.enabled)
            .find(|r| match &r.network_type {
                OnDemandNetworkType::WifiSsid(target) => cur_ssid
                    .map(|s| s.eq_ignore_ascii_case(target.trim()))
                    .unwrap_or(false),
                _ => false,
            })
            .or_else(|| {
                self.bundle
                    .on_demand_rules
                    .iter()
                    .filter(|r| r.enabled)
                    .find(|r| match &r.network_type {
                        OnDemandNetworkType::AnyWifi => is_wifi,
                        OnDemandNetworkType::Ethernet => is_eth && !is_wifi,
                        OnDemandNetworkType::WifiSsid(_) => false,
                    })
            })
            .cloned();

        let Some(rule) = matched_rule else {
            return;
        };

        let lang = self.ui_lang;
        let env_label = cur_ssid.map(|s| format!("Wi-Fi {s}")).unwrap_or_else(|| {
            if is_wifi {
                tr(lang, "Wi-Fi（SSID 未公开）", "Wi-Fi (Hidden SSID)").to_string()
            } else if is_eth {
                tr(lang, "有线以太网", "Ethernet").to_string()
            } else {
                tr(lang, "当前网络", "Active Network").to_string()
            }
        });

        match rule.action {
            OnDemandAction::Connect => {
                if self.service_status.state != ProxyRunState::Running && self.service_connected {
                    self.recompute_compat();
                    if !coreflow_adapter::has_blocking_errors(&self.diagnostics) {
                        self.daemon_has_active_bundle = true;
                        self.bridge
                            .send(GuiCommand::StartProxy(Box::new(self.scrubbed_bundle())));
                        self.set_notice(
                            match lang {
                                UiLang::ZhCn => format!(
                                    "按需策略「{}」命中（{env_label}），已自动启动代理",
                                    rule.name
                                ),
                                UiLang::EnUs => format!(
                                    "On-Demand rule '{}' matched ({env_label}): proxy started",
                                    rule.name
                                ),
                            },
                            false,
                        );
                    }
                }
            }
            OnDemandAction::Disconnect => {
                if self.service_status.state != ProxyRunState::Running && self.service_status.state == ProxyRunState::Stopped {
                    return;
                }
                if self.service_connected && self.service_status.state != ProxyRunState::Stopped {
                    self.daemon_has_active_bundle = false;
                    self.bridge.send(GuiCommand::StopProxy);
                    self.set_notice(
                        match lang {
                            UiLang::ZhCn => format!(
                                "按需策略「{}」命中（{env_label}），已自动停止代理",
                                rule.name
                            ),
                            UiLang::EnUs => format!(
                                "On-Demand rule '{}' matched ({env_label}): proxy stopped",
                                rule.name
                            ),
                        },
                        false,
                    );
                }
            }
            OnDemandAction::SwitchMode(mode) => {
                if self.bundle.runtime.routing_mode != mode {
                    self.bundle.runtime.routing_mode = mode;
                    self.persist_runtime();
                    self.recompute_compat();
                    self.reload_if_running();
                    let mode_lbl = routing_mode_label(lang, mode);
                    self.set_notice(
                        match lang {
                            UiLang::ZhCn => format!(
                                "按需策略「{}」命中（{env_label}），已切换为{mode_lbl}",
                                rule.name
                            ),
                            UiLang::EnUs => format!(
                                "On-Demand rule '{}' matched ({env_label}): switched to {mode_lbl}",
                                rule.name
                            ),
                        },
                        false,
                    );
                }
            }
        }
    }

    // ---- Language & Desktop Preferences ----

    pub fn set_ui_language(&mut self, lang: UiLang) {
        if self.ui_lang == lang {
            return;
        }
        self.ui_lang = lang;
        self.bundle.runtime.config_override.ui_language = lang.code().to_string();
        self.tray_revision = self.tray_revision.wrapping_add(1);
        self.persist_runtime();
    }

    pub fn toggle_ui_language(&mut self) {
        self.set_ui_language(self.ui_lang.toggle());
    }

    pub fn toggle_launch_at_login(&mut self) {
        let next = !self.bundle.runtime.launch_at_login;
        self.bridge.send(GuiCommand::SetLaunchAtLogin(next));
    }

    pub fn toggle_hide_dock_icon(&mut self) {
        let next = !self.bundle.runtime.hide_dock_icon;
        macos_integration::set_dock_icon_hidden(next);
        self.bundle.runtime.hide_dock_icon = next;
        self.persist_runtime();
        let lang = self.ui_lang;
        self.set_notice(
            if next {
                tr(
                    lang,
                    "已隐藏程序坞 Dock 图标（可通过右上角菜单栏图标控制）",
                    "Dock icon hidden (accessible via Menu Bar tray icon)",
                )
            } else {
                tr(
                    lang,
                    "已恢复显示程序坞 Dock 图标",
                    "Dock icon restored",
                )
            },
            false,
        );
    }

    pub fn toggle_ntp_sync(&mut self, server_raw: &str) {
        let next = !self.bundle.runtime.config_override.ntp_enabled;
        self.bundle.runtime.config_override.ntp_enabled = next;
        let srv = server_raw.trim();
        if !srv.is_empty() {
            self.bundle.runtime.config_override.ntp_server = srv.to_string();
        }
        self.persist_runtime();
        self.reload_if_running();
        let lang = self.ui_lang;
        let server = self.bundle.runtime.config_override.ntp_server.clone();
        self.set_notice(
            if next {
                match lang {
                    UiLang::ZhCn => format!("已开启内核 NTP 时间同步（{server}）"),
                    UiLang::EnUs => format!("Enabled core NTP sync ({server})"),
                }
            } else {
                tr(lang, "已关闭内核 NTP 时间同步", "Disabled core NTP sync").to_string()
            },
            false,
        );
    }

    // ---- Proxy Control & Routing Mode ----

    pub fn toggle_proxy(&mut self) {
        let lang = self.ui_lang;
        if self.service_status.state != ProxyRunState::Stopped {
            self.daemon_has_active_bundle = false;
            self.bridge.send(GuiCommand::StopProxy);
            self.set_notice(
                tr(
                    lang,
                    "已请求停止代理并还原宿主机网络。",
                    "Stopping proxy and restoring host network settings...",
                ),
                false,
            );
        } else {
            self.recompute_compat();
            if coreflow_adapter::has_blocking_errors(&self.diagnostics) {
                self.set_notice(
                    tr(
                        lang,
                        "存在阻断级内核兼容性告警，请先修复或一键切换至推荐内核。",
                        "Blocking core compatibility errors detected; please switch to the recommended core first.",
                    ),
                    true,
                );
                return;
            }
            self.daemon_has_active_bundle = true;
            self.bridge
                .send(GuiCommand::StartProxy(Box::new(self.scrubbed_bundle())));
            let core_name = self.bundle.runtime.active_core.display_name();
            let mode_name = engine_mode_label(lang, self.bundle.runtime.engine_mode);
            self.set_notice(
                match lang {
                    UiLang::ZhCn => format!("正在通过 {core_name} 启动代理（{mode_name}）..."),
                    UiLang::EnUs => format!("Starting {core_name} ({mode_name})..."),
                },
                false,
            );
        }
    }

    pub fn set_routing_mode(&mut self, mode: RoutingMode) {
        if self.bundle.runtime.routing_mode == mode {
            return;
        }
        self.bundle.runtime.routing_mode = mode;
        self.persist_runtime();
        self.recompute_compat();
        self.reload_immediately_if_running();
        let lbl = routing_mode_label(self.ui_lang, mode);
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("已切换路由模式为：{lbl}"),
                UiLang::EnUs => format!("Switched routing mode to: {lbl}"),
            },
            false,
        );
    }

    pub fn set_active_core(&mut self, core: CoreKind) {
        self.bundle.runtime.active_core = core;
        self.persist_runtime();
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("已切换默认内核为 {}。", core.display_name()),
                UiLang::EnUs => format!("Switched active core to {}.", core.display_name()),
            },
            false,
        );
    }

    pub fn set_engine_mode(&mut self, mode: EngineMode) {
        self.unprivileged_mode_fallback = false;
        self.desired_privileged_mode = None;
        self.bundle.runtime.engine_mode = mode;
        self.bundle.runtime.tun_enabled =
            matches!(mode, EngineMode::UtunSplit | EngineMode::WinDivert);
        self.persist_runtime();
        self.recompute_compat();
        self.reload_if_running();
        let lbl = engine_mode_label(self.ui_lang, mode);
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("已切换分流引擎为：{lbl}。"),
                UiLang::EnUs => format!("Switched engine mode to: {lbl}."),
            },
            false,
        );
    }

    pub fn trigger_ip_intel_check(&mut self) {
        self.ip_intel_loading = true;
        let mixed_port = if self.service_status.state == ProxyRunState::Running {
            self.bundle.runtime.mixed_port
        } else {
            0
        };
        self.bridge.send(GuiCommand::IpIntelCheck { mixed_port });
        self.set_notice(
            tr(
                self.ui_lang,
                "正在检测出口 IP 质量与 7 项 AI / 流媒体解锁状态...",
                "Probing exit IP reputation & 7 AI/streaming unlock targets...",
            ),
            false,
        );
    }

    pub fn toggle_mitm_capture(&mut self) {
        let next = !self
            .mitm_ca
            .as_ref()
            .map(|c| c.capture_enabled)
            .unwrap_or(false);
        self.bridge.send(GuiCommand::MitmCaptureToggle { enabled: next });
        self.set_notice(
            if next {
                tr(
                    self.ui_lang,
                    "正在开启本地 HTTP/HTTPS 调试抓包代理...",
                    "Enabling local HTTP/HTTPS inspection capture...",
                )
            } else {
                tr(
                    self.ui_lang,
                    "已关闭本地 HTTP/HTTPS 调试抓包。",
                    "Disabled local HTTP/HTTPS inspection capture.",
                )
            },
            false,
        );
    }

    // ---- Nodes, QR Share, Subscriptions & Policy Groups ----

    pub fn import_links(&mut self, raw: &str) -> bool {
        let lang = self.ui_lang;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            self.set_notice(
                tr(
                    lang,
                    "请输入有效的分享链接、订阅链接或配置内容。",
                    "Please enter valid share links, subscription URL, or profile config.",
                ),
                true,
            );
            return false;
        }

        if let Some(sub_url) = extract_any_subscription_deep_link(trimmed) {
            self.nodes_tab = NodesTab::Subscriptions;
            return self.create_and_fetch_subscription("", &sub_url);
        }

        if !trimmed.contains('\n')
            && (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
            && looks_like_remote_subscription_url(trimmed)
        {
            self.nodes_tab = NodesTab::Subscriptions;
            return self.create_and_fetch_subscription("", trimmed);
        }

        if !self.ensure_writable_db() {
            return false;
        }

        if let Ok(parsed) = parse_subscription_full(trimmed, "独立节点", None)
            && !parsed.nodes.is_empty()
        {
            let added = parsed.nodes.len();
            let mut runtime_dirty = false;
            if matches!(self.bundle.runtime.default_outbound, OutboundTarget::Direct)
                && let Some(first) = parsed.nodes.first()
            {
                self.bundle.runtime.default_outbound = OutboundTarget::Node(first.id);
                runtime_dirty = true;
            }
            let nodes_bg = parsed.nodes.clone();
            self.bundle.nodes.extend(parsed.nodes);

            let added_groups = parsed.proxy_groups.len();
            let groups_bg = parsed.proxy_groups.clone();
            self.bundle.proxy_groups.extend(parsed.proxy_groups);

            let new_provs: Vec<_> = parsed
                .rule_providers
                .into_iter()
                .filter(|prov| !self.bundle.rule_providers.iter().any(|p| p.name == prov.name))
                .collect();
            let provs_bg = new_provs.clone();
            if !new_provs.is_empty() {
                self.bundle.rule_providers.extend(new_provs);
            }

            let added_rules = parsed.traffic_rules.len();
            let rules_bg = parsed.traffic_rules.clone();
            self.bundle.traffic_rules.extend(parsed.traffic_rules);

            if let Some(def_tgt) = parsed.default_target
                && matches!(def_tgt, OutboundTarget::Group(_))
            {
                self.bundle.runtime.default_outbound = def_tgt;
                runtime_dirty = true;
            }
            let rt_bg = runtime_dirty.then(|| self.bundle.runtime.clone());
            self.enqueue_db_write(move |db| {
                db.upsert_nodes_batch(&nodes_bg)?;
                if !groups_bg.is_empty() {
                    db.upsert_proxy_groups_batch(&groups_bg)?;
                }
                if !provs_bg.is_empty() {
                    db.upsert_rule_providers_batch(&provs_bg)?;
                }
                if !rules_bg.is_empty() {
                    db.upsert_traffic_rules_batch(&rules_bg)?;
                }
                if let Some(rt) = rt_bg {
                    db.save_runtime_config(&rt)?;
                }
                Ok(())
            });
            self.recompute_compat();
            self.reload_if_running();
            if added_groups > 0 || added_rules > 0 {
                self.set_notice(
                    match lang {
                        UiLang::ZhCn => format!(
                            "成功无损导入 {added} 个节点、{added_groups} 个策略组与 {added_rules} 条分流规则。"
                        ),
                        UiLang::EnUs => format!(
                            "Imported {added} nodes, {added_groups} groups, and {added_rules} routing rules."
                        ),
                    },
                    false,
                );
            } else {
                self.set_notice(
                    match lang {
                        UiLang::ZhCn => format!("成功加密导入 {added} 个节点。"),
                        UiLang::EnUs => format!("Encrypted and imported {added} nodes."),
                    },
                    false,
                );
            }
            return true;
        }

        let parsed = parse_share_links_batch(trimmed);
        if parsed.is_empty() {
            self.set_notice(
                tr(
                    lang,
                    "请输入有效的分享链接或 WireGuard .conf 配置。",
                    "Please enter valid proxy share links or WireGuard .conf text.",
                ),
                true,
            );
            return false;
        }
        let mut valid_nodes = Vec::new();
        let mut last_err = None;
        for item in parsed {
            match item {
                Ok(node) => valid_nodes.push(node),
                Err(err) => last_err = Some(err.to_string()),
            }
        }
        let mut added = 0usize;
        if !valid_nodes.is_empty() {
            added = valid_nodes.len();
            let mut rt_bg = None;
            if matches!(self.bundle.runtime.default_outbound, OutboundTarget::Direct)
                && let Some(first) = valid_nodes.first()
            {
                self.bundle.runtime.default_outbound = OutboundTarget::Node(first.id);
                rt_bg = Some(self.bundle.runtime.clone());
            }
            let nodes_bg = valid_nodes.clone();
            self.bundle.nodes.extend(valid_nodes);
            self.enqueue_db_write(move |db| {
                db.upsert_nodes_batch(&nodes_bg)?;
                if let Some(rt) = rt_bg {
                    db.save_runtime_config(&rt)?;
                }
                Ok(())
            });
        }
        self.recompute_compat();
        self.reload_if_running();
        if added > 0 {
            self.set_notice(
                match lang {
                    UiLang::ZhCn => format!("成功加密导入 {added} 个自建节点。"),
                    UiLang::EnUs => format!("Imported {added} standalone nodes."),
                },
                false,
            );
            true
        } else {
            if let Some(err) = last_err {
                let p = tr(lang, "导入失败", "Import failed");
                self.set_notice(format!("{p}：{err}"), true);
            }
            false
        }
    }

    pub fn import_demo_standalone_nodes(&mut self) {
        let demo = "\
vless://11111111-2222-3333-4444-555555555555@hk-relay.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.apple.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=a1b2&type=tcp#香港-CN2-中转机\n\
hysteria2://hy2-demo-pass@jp-edge.example.com:8443?sni=jp-edge.example.com&obfs=salamander&obfs-password=demoobfs&mport=20000-30000#日本-东京-HY2\n\
anytls://anytls-demo-pass@sg-edge.example.com:443/?sni=sg-edge.example.com&fp=chrome&idle_session_timeout=30#新加坡-AnyTLS\n\
socks5://homeuser:homepass@us-home.example.com:1080#美国-住宅家宽-落地机";
        let _ = self.import_links(demo);
    }

    pub fn open_qr_preview(&mut self, node_id: NodeId) {
        let Some(node) = self.bundle.nodes.iter().find(|n| n.id == node_id) else {
            return;
        };
        let link = match to_share_link(node) {
            Ok(l) => l,
            Err(err) => {
                let p = tr(self.ui_lang, "无法导出分享链接", "Cannot export share URI");
                self.set_notice(format!("{p}：{err}"), true);
                return;
            }
        };
        match qr::encode_qr_svg(&link, "#111111", "none") {
            Ok(svg_bytes) => {
                self.qr_preview = Some((node_id, node.name.clone(), link, svg_bytes));
            }
            Err(err) => {
                let p = tr(self.ui_lang, "生成二维码失败", "Failed to generate QR code");
                self.set_notice(format!("{p}：{err}"), true);
            }
        }
    }

    pub fn export_qr_svg_to_file(&mut self) {
        let Some((_, ref name, ref uri, _)) = self.qr_preview else {
            return;
        };
        let svg_bytes = match qr::encode_qr_svg_standalone(uri, "#111827", "#FFFFFF") {
            Ok(b) => b,
            Err(err) => {
                let p = tr(self.ui_lang, "生成独立 SVG 失败", "Failed to build SVG");
                self.set_notice(format!("{p}：{err}"), true);
                return;
            }
        };
        let svg_text = match String::from_utf8(svg_bytes) {
            Ok(s) => s,
            Err(err) => {
                self.set_notice(format!("SVG UTF-8 error: {err}"), true);
                return;
            }
        };
        let stem = sanitize_ruleset_stem(name);
        let path = CoreFlowStore::default_data_dir()
            .join("exports")
            .join(format!("qr-{stem}.svg"));
        let prefix = tr(
            self.ui_lang,
            "已导出节点二维码 SVG 文件",
            "Saved QR code SVG to",
        )
        .to_string();
        self.bridge.send(GuiCommand::ExportTextFile {
            path,
            content: svg_text,
            private_mode: true,
            success_prefix: prefix,
        });
    }

    pub fn create_and_fetch_subscription(&mut self, name_raw: &str, url_raw: &str) -> bool {
        let lang = self.ui_lang;
        let resolved_url = extract_any_subscription_deep_link(url_raw)
            .unwrap_or_else(|| url_raw.trim().to_string());
        if !(resolved_url.starts_with("http://") || resolved_url.starts_with("https://")) {
            self.set_notice(
                tr(
                    lang,
                    "订阅地址需以 https:// 或 http:// 开头（或 clash:// 链接）",
                    "Subscription URL must start with https:// or http:// (or clash://)",
                ),
                true,
            );
            return false;
        }

        if let Some(existing) = self
            .bundle
            .subscriptions
            .iter()
            .find(|s| s.url == resolved_url)
            .map(|s| s.id)
        {
            self.refresh_subscription(existing);
            return true;
        }

        if !self.ensure_writable_db() {
            return false;
        }

        let name = if name_raw.trim().is_empty() {
            derive_subscription_name(&resolved_url, self.bundle.subscriptions.len() + 1)
        } else {
            name_raw.trim().to_string()
        };

        let sub = SubscriptionProfile::new(name.clone(), resolved_url.clone());
        let sub_id = sub.id;
        let ua = sub.user_agent.clone();
        let import_mode = sub.import_mode;
        let pipeline = sub.pipeline.clone();
        let sub_bg = sub.clone();
        self.enqueue_db_write(move |db| db.upsert_subscription(&sub_bg));
        if self.selected_substore_sub_id.is_none() {
            self.selected_substore_sub_id = Some(sub_id);
        }
        self.bundle.subscriptions.push(sub);

        self.bridge.send(GuiCommand::SubscriptionFetch {
            sub_id: Some(sub_id),
            url: resolved_url,
            user_agent: ua,
            group_name: name.clone(),
            import_mode,
            pipeline: Box::new(pipeline),
        });
        self.set_notice(
            match lang {
                UiLang::ZhCn => format!("正在拉取远程订阅「{name}」..."),
                UiLang::EnUs => format!("Fetching subscription '{name}'..."),
            },
            false,
        );
        true
    }

    pub fn refresh_subscription(&mut self, sub_id: SubId) {
        let Some(sub) = self
            .bundle
            .subscriptions
            .iter()
            .find(|s| s.id == sub_id)
            .cloned()
        else {
            return;
        };
        let lang = self.ui_lang;
        self.bridge.send(GuiCommand::SubscriptionFetch {
            sub_id: Some(sub.id),
            url: sub.url.clone(),
            user_agent: sub.user_agent.clone(),
            group_name: sub.name.clone(),
            import_mode: sub.import_mode,
            pipeline: Box::new(sub.pipeline.clone()),
        });
        self.set_notice(
            match lang {
                UiLang::ZhCn => format!("正在更新订阅「{}」...", sub.name),
                UiLang::EnUs => format!("Refreshing subscription '{}'...", sub.name),
            },
            false,
        );
    }

    pub fn toggle_subscription_enabled(&mut self, sub_id: SubId) {
        if !self.ensure_writable_db() {
            return;
        }
        let Some(sub) = self.bundle.subscriptions.iter_mut().find(|s| s.id == sub_id) else {
            return;
        };
        sub.enabled = !sub.enabled;
        let sub_bg = sub.clone();
        let enabled = sub.enabled;
        let name = sub.name.clone();
        self.enqueue_db_write(move |db| db.upsert_subscription(&sub_bg));
        let lang = self.ui_lang;
        self.set_notice(
            if enabled {
                match lang {
                    UiLang::ZhCn => format!("已启用订阅「{name}」自动同步"),
                    UiLang::EnUs => format!("Enabled auto-sync for '{name}'"),
                }
            } else {
                match lang {
                    UiLang::ZhCn => format!("已暂停订阅「{name}」自动同步"),
                    UiLang::EnUs => format!("Paused auto-sync for '{name}'"),
                }
            },
            false,
        );
    }

    pub fn cycle_subscription_interval(&mut self, sub_id: SubId) {
        if !self.ensure_writable_db() {
            return;
        }
        let Some(sub) = self.bundle.subscriptions.iter_mut().find(|s| s.id == sub_id) else {
            return;
        };
        sub.update_interval_mins = match sub.update_interval_mins {
            0 => 60,
            1..=60 => 360,
            61..=360 => 720,
            361..=720 => 1440,
            _ => 0,
        };
        let mins = sub.update_interval_mins;
        let name = sub.name.clone();
        let sub_bg = sub.clone();
        self.enqueue_db_write(move |db| db.upsert_subscription(&sub_bg));
        let lang = self.ui_lang;
        let desc = if mins == 0 {
            tr(lang, "仅手动更新", "Manual only").to_string()
        } else {
            format!("{}h", mins / 60)
        };
        self.set_notice(
            match lang {
                UiLang::ZhCn => format!("订阅「{name}」更新周期设为：{desc}"),
                UiLang::EnUs => format!("Set '{name}' auto-refresh interval to: {desc}"),
            },
            false,
        );
    }

    pub fn cycle_subscription_user_agent(&mut self, sub_id: SubId) {
        if !self.ensure_writable_db() {
            return;
        }
        let Some(sub) = self.bundle.subscriptions.iter_mut().find(|s| s.id == sub_id) else {
            return;
        };
        const UAS: [&str; 4] = [
            "clash.meta/v1.19.0",
            "sing-box 1.12.0",
            "v2rayN/7.0",
            "CoreFlow/0.2",
        ];
        let cur_idx = UAS
            .iter()
            .position(|u| sub.user_agent.eq_ignore_ascii_case(u))
            .unwrap_or(0);
        let next_ua = UAS[(cur_idx + 1) % UAS.len()];
        sub.user_agent = next_ua.to_string();
        let name = sub.name.clone();
        let sub_bg = sub.clone();
        self.enqueue_db_write(move |db| db.upsert_subscription(&sub_bg));
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("订阅「{name}」User-Agent 已切换为 {next_ua}"),
                UiLang::EnUs => format!("Switched '{name}' User-Agent to {next_ua}"),
            },
            false,
        );
    }

    pub fn select_substore_subscription(&mut self, sub_id: SubId) -> Option<SubStorePipeline> {
        if let Some(sub) = self.bundle.subscriptions.iter().find(|s| s.id == sub_id) {
            self.selected_substore_sub_id = Some(sub.id);
            self.substore_auto_flag = sub.pipeline.auto_region_flag;
            self.substore_dedup = sub.pipeline.deduplicate;
            self.substore_prefix = sub.pipeline.name_prefix.clone();
            self.substore_suffix = sub.pipeline.name_suffix.clone();
            Some(sub.pipeline.clone())
        } else {
            None
        }
    }

    pub fn toggle_subscription_import_mode(&mut self, sub_id: SubId) {
        if !self.ensure_writable_db() {
            return;
        }
        let Some(sub) = self.bundle.subscriptions.iter_mut().find(|s| s.id == sub_id) else {
            return;
        };
        sub.import_mode = match sub.import_mode {
            SubscriptionImportMode::FullTopology => SubscriptionImportMode::NodesOnly,
            SubscriptionImportMode::NodesOnly => SubscriptionImportMode::FullTopology,
        };
        let mode_label = import_mode_label(self.ui_lang, sub.import_mode);
        let sub_bg = sub.clone();
        self.enqueue_db_write(move |db| db.upsert_subscription(&sub_bg));
        self.refresh_subscription(sub_id);
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("已切换订阅导入模式为「{mode_label}」并触发重新同步"),
                UiLang::EnUs => format!("Switched import mode to '{mode_label}' and triggered sync"),
            },
            false,
        );
    }

    /// Applies Sub-Store regex filtering, renaming, prefix/suffix, region flag injection, and deduplication
    /// strictly to the selected subscription's own nodes — NEVER overwriting other subscriptions or deleting
    /// user-created standalone nodes.
    pub fn apply_substore_to_pool(
        &mut self,
        inc_re: &str,
        exc_re: &str,
        ren_from: &str,
        ren_to: &str,
        prefix_raw: &str,
        suffix_raw: &str,
    ) {
        let lang = self.ui_lang;
        if !self.ensure_writable_db() {
            return;
        }

        let pipe = SubStorePipeline {
            enabled: true,
            include_regex: inc_re.trim().to_string(),
            exclude_regex: exc_re.trim().to_string(),
            rename_pattern: ren_from.trim().to_string(),
            rename_replacement: ren_to.to_string(),
            auto_region_flag: self.substore_auto_flag,
            name_prefix: prefix_raw.trim().to_string(),
            name_suffix: suffix_raw.trim().to_string(),
            deduplicate: self.substore_dedup,
        };
        if let Err(err) = pipe.validate_regexes() {
            self.set_notice(err.to_string(), true);
            return;
        }
        self.substore_prefix = pipe.name_prefix.clone();
        self.substore_suffix = pipe.name_suffix.clone();

        let target_idx = self
            .selected_substore_sub_id
            .and_then(|sid| self.bundle.subscriptions.iter().position(|s| s.id == sid))
            .or_else(|| (!self.bundle.subscriptions.is_empty()).then_some(0));

        let Some(sub_idx) = target_idx else {
            self.set_notice(
                tr(
                    lang,
                    "请先添加并选中一个远程订阅（Sub-Store 流水线不会删除手动自建单机节点）",
                    "Please add and select a subscription first (Sub-Store never deletes standalone manual nodes)",
                ),
                true,
            );
            return;
        };

        self.selected_substore_sub_id = Some(self.bundle.subscriptions[sub_idx].id);
        self.bundle.subscriptions[sub_idx].pipeline = pipe.clone();
        let sub_name = self.bundle.subscriptions[sub_idx].name.clone();
        let target_node_set: HashSet<NodeId> = self.bundle.subscriptions[sub_idx]
            .node_ids
            .iter()
            .copied()
            .collect();

        if target_node_set.is_empty() {
            let sub_bg = self.bundle.subscriptions[sub_idx].clone();
            self.enqueue_db_write(move |db| db.upsert_subscription(&sub_bg));
            self.set_notice(
                match lang {
                    UiLang::ZhCn => format!("已保存订阅「{sub_name}」的 Sub-Store 规则，下次刷新生效"),
                    UiLang::EnUs => format!("Saved Sub-Store pipeline for '{sub_name}'"),
                },
                false,
            );
            return;
        }

        let chain_hops: HashSet<NodeId> = self
            .bundle
            .chains
            .iter()
            .flat_map(|c| c.hops.iter().copied())
            .collect();

        let mut sub_nodes = Vec::new();
        let mut untouched_nodes = Vec::new();
        for node in &self.bundle.nodes {
            if target_node_set.contains(&node.id) {
                sub_nodes.push(node.clone());
            } else {
                untouched_nodes.push(node.clone());
            }
        }
        let before = sub_nodes.len();
        let mut transformed = apply_substore_pipeline(sub_nodes.clone(), &pipe);
        let mut kept_sub_ids: HashSet<NodeId> = transformed.iter().map(|n| n.id).collect();

        // Retain chain-referenced hop nodes so active multi-hop chains remain valid
        let mut retained_chain_count = 0usize;
        for orig in &sub_nodes {
            if chain_hops.contains(&orig.id) && kept_sub_ids.insert(orig.id) {
                transformed.push(orig.clone());
                retained_chain_count += 1;
            }
        }

        let to_delete: Vec<NodeId> = sub_nodes
            .iter()
            .map(|n| n.id)
            .filter(|id| !kept_sub_ids.contains(id))
            .collect();
        let del_set: HashSet<NodeId> = to_delete.iter().copied().collect();

        let after = transformed.len();
        let updated_sub_nodes_bg = transformed.clone();
        untouched_nodes.extend(transformed);
        self.bundle.nodes = untouched_nodes;

        let mut runtime_dirty = false;
        if let OutboundTarget::Node(nid) = self.bundle.runtime.default_outbound
            && del_set.contains(&nid)
        {
            self.bundle.runtime.default_outbound = OutboundTarget::Direct;
            runtime_dirty = true;
        }

        let mut groups_dirty = false;
        for grp in &mut self.bundle.proxy_groups {
            let prev = grp.members.len();
            grp.members.retain(|id| !del_set.contains(id));
            if let Some(OutboundTarget::Node(nid)) = grp.selected
                && del_set.contains(&nid)
            {
                grp.selected = None;
                groups_dirty = true;
            }
            if grp.members.len() != prev {
                groups_dirty = true;
            }
        }

        // Scrub app_rules and traffic_rules referencing pruned nodes!
        let mut touched_app_rules = Vec::new();
        for rule in &mut self.bundle.app_rules {
            if let OutboundTarget::Node(nid) = rule.target
                && del_set.contains(&nid)
            {
                rule.target = OutboundTarget::DefaultOutbound;
                touched_app_rules.push(rule.clone());
            }
        }
        let mut touched_traffic_rules = Vec::new();
        for rule in &mut self.bundle.traffic_rules {
            if let OutboundTarget::Node(nid) = rule.target
                && del_set.contains(&nid)
            {
                rule.target = OutboundTarget::DefaultOutbound;
                touched_traffic_rules.push(rule.clone());
            }
        }

        self.bundle.subscriptions[sub_idx]
            .node_ids
            .retain(|id| kept_sub_ids.contains(id));
        let sub_bg = self.bundle.subscriptions[sub_idx].clone();
        let groups_bg = groups_dirty.then(|| self.bundle.proxy_groups.clone());
        let rt_bg = runtime_dirty.then(|| self.bundle.runtime.clone());

        self.enqueue_db_write(move |db| {
            if !to_delete.is_empty() {
                let _skipped = db.delete_nodes_batch(&to_delete)?;
            }
            if !updated_sub_nodes_bg.is_empty() {
                db.upsert_nodes_batch(&updated_sub_nodes_bg)?;
            }
            if let Some(grps) = groups_bg {
                db.upsert_proxy_groups_batch(&grps)?;
            }
            for ar in &touched_app_rules {
                db.upsert_app_rule(ar)?;
            }
            if !touched_traffic_rules.is_empty() {
                db.upsert_traffic_rules_batch(&touched_traffic_rules)?;
            }
            if let Some(rt) = rt_bg {
                db.save_runtime_config(&rt)?;
            }
            db.upsert_subscription(&sub_bg)?;
            Ok(())
        });

        self.cleanup_stale_group_filter();
        self.recompute_compat();
        self.reload_if_running();

        let removed = before.saturating_sub(after);
        let chain_note = if retained_chain_count > 0 {
            match lang {
                UiLang::ZhCn => format!("，{retained_chain_count} 个链式引用节点已保护保留"),
                UiLang::EnUs => format!(", {retained_chain_count} chain-referenced nodes protected"),
            }
        } else {
            String::new()
        };
        self.set_notice(
            match lang {
                UiLang::ZhCn => format!(
                    "订阅「{sub_name}」清洗完成：保留 {after} 个节点（过滤/去重 {removed} 个{chain_note}）"
                ),
                UiLang::EnUs => format!(
                    "Cleaned '{sub_name}': kept {after} nodes (filtered/deduped {removed}{chain_note})"
                ),
            },
            false,
        );
    }

    pub fn refresh_all_subscriptions(&mut self) {
        let subs: Vec<_> = self
            .bundle
            .subscriptions
            .iter()
            .filter(|s| s.enabled)
            .map(|s| s.id)
            .collect();
        if subs.is_empty() {
            self.set_notice(
                tr(
                    self.ui_lang,
                    "暂无启用的远程订阅",
                    "No enabled remote subscriptions",
                ),
                false,
            );
            return;
        }
        self.pending_batch_subs.clear();
        self.batch_sub_updated = false;
        if subs.len() > 1 {
            self.pending_batch_subs.extend(subs.iter().copied());
        }
        let count = subs.len();
        for sid in subs {
            self.refresh_subscription(sid);
        }
        if count > 1 {
            self.set_notice(
                match self.ui_lang {
                    UiLang::ZhCn => format!("正在并发刷新 {count} 个远程订阅..."),
                    UiLang::EnUs => format!("Refreshing {count} subscriptions concurrently..."),
                },
                false,
            );
        }
    }

    fn apply_fetched_subscription(
        &mut self,
        sub_id: Option<SubId>,
        group_name: &str,
        url: &str,
        fetched: FetchedSubscription,
    ) {
        let sub_idx = sub_id
            .and_then(|id| self.bundle.subscriptions.iter().position(|s| s.id == id))
            .or_else(|| self.bundle.subscriptions.iter().position(|s| s.url == url));
        let resolved_sub_id = sub_id.or_else(|| sub_idx.map(|i| self.bundle.subscriptions[i].id));

        // Always clear pending_batch_subs even if database is in read-only safety mode!
        if !self.ensure_writable_db() {
            if let Some(sid) = resolved_sub_id
                && self.pending_batch_subs.remove(&sid)
                && self.pending_batch_subs.is_empty()
                && self.batch_sub_updated
            {
                self.batch_sub_updated = false;
                self.reload_if_running();
            }
            return;
        }

        let old_node_ids = sub_idx
            .map(|idx| self.bundle.subscriptions[idx].node_ids.clone())
            .unwrap_or_default();
        let old_group_ids = sub_idx
            .map(|idx| self.bundle.subscriptions[idx].group_ids.clone())
            .unwrap_or_default();
        let old_rule_ids = sub_idx
            .map(|idx| self.bundle.subscriptions[idx].rule_ids.clone())
            .unwrap_or_default();
        let old_providers = sub_idx
            .map(|idx| self.bundle.subscriptions[idx].provider_names.clone())
            .unwrap_or_default();

        let target_group = sub_idx
            .map(|idx| self.bundle.subscriptions[idx].name.clone())
            .unwrap_or_else(|| {
                if group_name.trim().is_empty() {
                    "远程订阅".to_string()
                } else {
                    group_name.to_string()
                }
            });

        let mut runtime_dirty = false;

        if !old_group_ids.is_empty() {
            let grp_set: HashSet<GroupId> = old_group_ids.iter().copied().collect();
            self.bundle.proxy_groups.retain(|g| !grp_set.contains(&g.id));
            for grp in &mut self.bundle.proxy_groups {
                grp.sub_groups.retain(|sg| !grp_set.contains(sg));
                if let Some(OutboundTarget::Group(gid)) = grp.selected
                    && grp_set.contains(&gid)
                {
                    grp.selected = None;
                }
            }
            if let OutboundTarget::Group(gid) = self.bundle.runtime.default_outbound
                && grp_set.contains(&gid)
            {
                self.bundle.runtime.default_outbound = OutboundTarget::Direct;
                runtime_dirty = true;
            }
        }
        if !old_rule_ids.is_empty() {
            let rule_set: HashSet<TrafficRuleId> = old_rule_ids.iter().copied().collect();
            self.bundle
                .traffic_rules
                .retain(|r| !rule_set.contains(&r.id));
        }
        if !old_providers.is_empty() {
            let prov_set: HashSet<&str> = old_providers.iter().map(String::as_str).collect();
            self.bundle
                .rule_providers
                .retain(|p| !prov_set.contains(p.name.as_str()));
        }

        let chain_hops: HashSet<NodeId> = self
            .bundle
            .chains
            .iter()
            .flat_map(|c| c.hops.iter().copied())
            .collect();
        let deletable_nodes: Vec<NodeId> = old_node_ids
            .iter()
            .copied()
            .filter(|nid| !chain_hops.contains(nid))
            .collect();

        let mut groups_after_node_prune: Option<Vec<ProxyGroup>> = None;
        if !deletable_nodes.is_empty() {
            let del_set: HashSet<NodeId> = deletable_nodes.iter().copied().collect();
            self.bundle.nodes.retain(|n| !del_set.contains(&n.id));
            let mut groups_dirty = false;
            for grp in &mut self.bundle.proxy_groups {
                let prev = grp.members.len();
                grp.members.retain(|m| !del_set.contains(m));
                if let Some(OutboundTarget::Node(nid)) = grp.selected
                    && del_set.contains(&nid)
                {
                    grp.selected = None;
                    groups_dirty = true;
                }
                if grp.members.len() != prev {
                    groups_dirty = true;
                }
            }
            if groups_dirty {
                groups_after_node_prune = Some(self.bundle.proxy_groups.clone());
            }
            if let OutboundTarget::Node(nid) = self.bundle.runtime.default_outbound
                && del_set.contains(&nid)
            {
                self.bundle.runtime.default_outbound = OutboundTarget::Direct;
                runtime_dirty = true;
            }
        }

        let mut new_node_ids: Vec<NodeId> = old_node_ids
            .into_iter()
            .filter(|nid| chain_hops.contains(nid))
            .collect();
        let mut nodes_bg = Vec::with_capacity(fetched.nodes.len());
        for mut node in fetched.nodes {
            node.group = target_group.clone();
            new_node_ids.push(node.id);
            nodes_bg.push(node.clone());
            self.bundle.nodes.push(node);
        }

        let mut new_group_ids = Vec::with_capacity(fetched.proxy_groups.len());
        let mut groups_bg = Vec::with_capacity(fetched.proxy_groups.len());
        for mut grp in fetched.proxy_groups {
            grp.source_sub_id = resolved_sub_id;
            new_group_ids.push(grp.id);
            groups_bg.push(grp.clone());
            self.bundle.proxy_groups.push(grp);
        }

        let mut new_provider_names = Vec::with_capacity(fetched.rule_providers.len());
        let mut providers_bg = Vec::with_capacity(fetched.rule_providers.len());
        for mut prov in fetched.rule_providers {
            prov.source_sub_id = resolved_sub_id;
            new_provider_names.push(prov.name.clone());
            self.bundle.rule_providers.retain(|p| p.name != prov.name);
            providers_bg.push(prov.clone());
            self.bundle.rule_providers.push(prov);
        }

        let base_prio = self
            .bundle
            .traffic_rules
            .iter()
            .map(|r| r.priority)
            .max()
            .unwrap_or(0)
            + 10;
        let mut new_rule_ids = Vec::with_capacity(fetched.traffic_rules.len());
        let mut rules_bg = Vec::with_capacity(fetched.traffic_rules.len());
        for (i, mut rule) in fetched.traffic_rules.into_iter().enumerate() {
            rule.source_sub_id = resolved_sub_id;
            rule.priority = base_prio + (i as i32) * 10;
            new_rule_ids.push(rule.id);
            rules_bg.push(rule.clone());
            self.bundle.traffic_rules.push(rule);
        }

        if matches!(self.bundle.runtime.default_outbound, OutboundTarget::Direct) {
            if let Some(tgt) = fetched.default_target {
                self.bundle.runtime.default_outbound = tgt;
                runtime_dirty = true;
            } else if let Some(&first_grp) = new_group_ids.first() {
                self.bundle.runtime.default_outbound = OutboundTarget::Group(first_grp);
                runtime_dirty = true;
            } else if let Some(&first_node) = new_node_ids.first() {
                self.bundle.runtime.default_outbound = OutboundTarget::Node(first_node);
                runtime_dirty = true;
            }
        }

        let updated_sub_bg = if let Some(idx) = sub_idx {
            let sub = &mut self.bundle.subscriptions[idx];
            sub.node_ids = new_node_ids.clone();
            sub.group_ids = new_group_ids.clone();
            sub.rule_ids = new_rule_ids.clone();
            sub.provider_names = new_provider_names;
            sub.upload_bytes = fetched.upload_bytes;
            sub.download_bytes = fetched.download_bytes;
            sub.total_bytes = fetched.total_bytes;
            sub.expire_unix = fetched.expire_unix;
            sub.updated_at = Some(Utc::now());
            Some(sub.clone())
        } else {
            None
        };
        let rt_bg = runtime_dirty.then(|| self.bundle.runtime.clone());

        self.enqueue_db_write(move |db| {
            if !old_group_ids.is_empty() {
                db.delete_proxy_groups_batch(&old_group_ids)?;
            }
            if !old_rule_ids.is_empty() {
                db.delete_traffic_rules_batch(&old_rule_ids)?;
            }
            if !old_providers.is_empty() {
                db.delete_rule_providers_batch(&old_providers)?;
            }
            if !deletable_nodes.is_empty() {
                let _ = db.delete_nodes_batch(&deletable_nodes)?;
            }
            if let Some(grps) = groups_after_node_prune {
                db.upsert_proxy_groups_batch(&grps)?;
            }
            if !nodes_bg.is_empty() {
                db.upsert_nodes_batch(&nodes_bg)?;
            }
            if !groups_bg.is_empty() {
                db.upsert_proxy_groups_batch(&groups_bg)?;
            }
            if !providers_bg.is_empty() {
                db.upsert_rule_providers_batch(&providers_bg)?;
            }
            if !rules_bg.is_empty() {
                db.upsert_traffic_rules_batch(&rules_bg)?;
            }
            if let Some(rt) = rt_bg {
                db.save_runtime_config(&rt)?;
            }
            if let Some(sub) = updated_sub_bg {
                db.upsert_subscription(&sub)?;
            }
            Ok(())
        });

        self.cleanup_stale_group_filter();
        self.recompute_compat();
        let defer_reload = if let Some(sid) = resolved_sub_id
            && self.pending_batch_subs.remove(&sid)
        {
            self.batch_sub_updated = true;
            if self.pending_batch_subs.is_empty() {
                self.batch_sub_updated = false;
                false
            } else {
                true
            }
        } else {
            false
        };
        if !defer_reload {
            self.reload_if_running();
        }
        let lang = self.ui_lang;
        self.set_notice(
            if !new_group_ids.is_empty() || !new_rule_ids.is_empty() {
                match lang {
                    UiLang::ZhCn => format!(
                        "订阅「{target_group}」完整拓扑同步完成：{} 个节点 · {} 个策略组 · {} 条规则",
                        new_node_ids.len(),
                        new_group_ids.len(),
                        new_rule_ids.len()
                    ),
                    UiLang::EnUs => format!(
                        "Synced '{target_group}': {} nodes, {} groups, {} rules",
                        new_node_ids.len(),
                        new_group_ids.len(),
                        new_rule_ids.len()
                    ),
                }
            } else {
                match lang {
                    UiLang::ZhCn => {
                        format!("订阅「{target_group}」同步完成，共载入 {} 个节点", new_node_ids.len())
                    }
                    UiLang::EnUs => {
                        format!("Synced '{target_group}': loaded {} nodes", new_node_ids.len())
                    }
                }
            },
            false,
        );
    }

    pub fn delete_subscription(&mut self, sub_id: SubId, remove_nodes: bool) {
        if !self.ensure_writable_db() {
            return;
        }
        let Some(pos) = self.bundle.subscriptions.iter().position(|s| s.id == sub_id) else {
            return;
        };
        self.pending_batch_subs.remove(&sub_id);
        self.auto_refresh_cooldowns.remove(&sub_id);
        let sub = self.bundle.subscriptions.remove(pos);

        if remove_nodes {
            if !sub.group_ids.is_empty() {
                let grp_set: HashSet<GroupId> = sub.group_ids.iter().copied().collect();
                self.bundle.proxy_groups.retain(|g| !grp_set.contains(&g.id));
                for grp in &mut self.bundle.proxy_groups {
                    grp.sub_groups.retain(|sg| !grp_set.contains(sg));
                    if let Some(OutboundTarget::Group(gid)) = grp.selected
                        && grp_set.contains(&gid)
                    {
                        grp.selected = None;
                    }
                }
                if let OutboundTarget::Group(gid) = self.bundle.runtime.default_outbound
                    && grp_set.contains(&gid)
                {
                    self.bundle.runtime.default_outbound = OutboundTarget::Direct;
                }
                for rule in &mut self.bundle.app_rules {
                    if let OutboundTarget::Group(gid) = rule.target
                        && grp_set.contains(&gid)
                    {
                        rule.target = OutboundTarget::DefaultOutbound;
                    }
                }
                for rule in &mut self.bundle.traffic_rules {
                    if let OutboundTarget::Group(gid) = rule.target
                        && grp_set.contains(&gid)
                    {
                        rule.target = OutboundTarget::DefaultOutbound;
                    }
                }
            }
            if !sub.rule_ids.is_empty() {
                let rule_set: HashSet<TrafficRuleId> = sub.rule_ids.iter().copied().collect();
                self.bundle
                    .traffic_rules
                    .retain(|r| !rule_set.contains(&r.id));
            }
            if !sub.provider_names.is_empty() {
                let prov_set: HashSet<&str> =
                    sub.provider_names.iter().map(String::as_str).collect();
                self.bundle
                    .rule_providers
                    .retain(|p| !prov_set.contains(p.name.as_str()));
            }
            if !sub.node_ids.is_empty() {
                let chain_hops: HashSet<NodeId> = self
                    .bundle
                    .chains
                    .iter()
                    .flat_map(|c| c.hops.iter().copied())
                    .collect();
                let del_set: HashSet<NodeId> = sub
                    .node_ids
                    .iter()
                    .copied()
                    .filter(|nid| !chain_hops.contains(nid))
                    .collect();
                if !del_set.is_empty() {
                    self.bundle.nodes.retain(|n| !del_set.contains(&n.id));
                    if let OutboundTarget::Node(nid) = self.bundle.runtime.default_outbound
                        && del_set.contains(&nid)
                    {
                        self.bundle.runtime.default_outbound = OutboundTarget::Direct;
                    }
                    for grp in &mut self.bundle.proxy_groups {
                        grp.members.retain(|m| !del_set.contains(m));
                        if let Some(OutboundTarget::Node(nid)) = grp.selected
                            && del_set.contains(&nid)
                        {
                            grp.selected = None;
                        }
                    }
                    for rule in &mut self.bundle.app_rules {
                        if let OutboundTarget::Node(nid) = rule.target
                            && del_set.contains(&nid)
                        {
                            rule.target = OutboundTarget::DefaultOutbound;
                        }
                    }
                    for rule in &mut self.bundle.traffic_rules {
                        if let OutboundTarget::Node(nid) = rule.target
                            && del_set.contains(&nid)
                        {
                            rule.target = OutboundTarget::DefaultOutbound;
                        }
                    }
                }
            }
        }

        // CoreFlowStore::delete_subscription_with_children cascades child cleanup atomically inside a single transaction!
        self.enqueue_db_write(move |db| {
            let _skipped = db.delete_subscription_with_children(sub_id, remove_nodes)?;
            Ok(())
        });

        self.cleanup_stale_group_filter();
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("已删除订阅「{}」", sub.name),
                UiLang::EnUs => format!("Deleted subscription '{}'", sub.name),
            },
            false,
        );
    }

    // ---- Policy Groups ----

    pub fn toggle_group_member_draft(&mut self, node_id: NodeId) {
        if let Some(pos) = self.selected_group_members.iter().position(|id| *id == node_id) {
            self.selected_group_members.remove(pos);
        } else {
            self.selected_group_members.push(node_id);
        }
    }

    pub fn select_all_filtered_group_members(&mut self) {
        self.selected_group_members = self.bundle.nodes.iter().map(|n| n.id).collect();
    }

    pub fn select_filtered_group_members(&mut self, filter_re: &str, exclude_re: &str) {
        let f_trim = filter_re.trim();
        let e_trim = exclude_re.trim();
        if f_trim.is_empty() && e_trim.is_empty() {
            self.select_all_filtered_group_members();
            return;
        }
        if let Ok(mut preview) = self.draft_group_preview.lock() {
            preview.include_all_nodes = true;
            preview.filter_regex = (!f_trim.is_empty()).then(|| f_trim.to_string());
            preview.exclude_regex = (!e_trim.is_empty()).then(|| e_trim.to_string());
            self.selected_group_members = preview.resolve_matching_nodes(&self.bundle.nodes);
        }
    }

    /// Evaluates dynamic regex matching using `self.draft_group_preview`'s internal `CachedRegexSlot`
    /// so `RegexBuilder` is compiled only when input strings actually change (never per render frame).
    pub fn preview_group_regex_matches(&self, filter_re: &str, exclude_re: &str) -> Vec<NodeId> {
        let f_trim = filter_re.trim();
        let e_trim = exclude_re.trim();
        if f_trim.is_empty() && e_trim.is_empty() {
            return self.bundle.nodes.iter().map(|n| n.id).collect();
        }
        let Ok(mut preview) = self.draft_group_preview.lock() else {
            return Vec::new();
        };
        preview.include_all_nodes = true;
        if preview.filter_regex.as_deref() != (!f_trim.is_empty()).then_some(f_trim) {
            preview.filter_regex = (!f_trim.is_empty()).then(|| f_trim.to_string());
        }
        if preview.exclude_regex.as_deref() != (!e_trim.is_empty()).then_some(e_trim) {
            preview.exclude_regex = (!e_trim.is_empty()).then(|| e_trim.to_string());
        }
        preview.resolve_matching_nodes(&self.bundle.nodes)
    }

    pub fn toggle_group_subgroup_draft(&mut self, group_id: GroupId) {
        if self.editing_group_id == Some(group_id) {
            return;
        }
        if let Some(pos) = self
            .selected_group_subgroups
            .iter()
            .position(|id| *id == group_id)
        {
            self.selected_group_subgroups.remove(pos);
        } else {
            self.selected_group_subgroups.push(group_id);
        }
    }

    pub fn start_edit_proxy_group(&mut self, group_id: GroupId) -> Option<ProxyGroup> {
        let grp = self
            .bundle
            .proxy_groups
            .iter()
            .find(|g| g.id == group_id)?
            .clone();
        self.editing_group_id = Some(grp.id);
        self.selected_group_kind = grp.kind;
        self.selected_group_members = grp.members.clone();
        self.selected_group_subgroups = grp.sub_groups.clone();
        self.selected_group_include_direct = grp.include_direct;
        self.selected_group_include_reject = grp.include_reject;
        self.selected_group_include_all = grp.include_all_nodes;
        self.selected_group_lb_strategy = grp.load_balance_strategy.clone();
        Some(grp)
    }

    pub fn cancel_edit_proxy_group(&mut self) {
        self.editing_group_id = None;
        self.selected_group_members.clear();
        self.selected_group_subgroups.clear();
        self.selected_group_include_direct = false;
        self.selected_group_include_reject = false;
        self.selected_group_include_all = false;
        self.selected_group_lb_strategy = None;
    }

    pub fn save_proxy_group_full(
        &mut self,
        name_raw: &str,
        filter_regex_raw: &str,
        exclude_regex_raw: &str,
        test_url_raw: &str,
        interval_raw: &str,
        tolerance_raw: &str,
    ) -> bool {
        let lang = self.ui_lang;
        let filter_clean = filter_regex_raw.trim();
        let exclude_clean = exclude_regex_raw.trim();
        if self.selected_group_members.is_empty()
            && self.selected_group_subgroups.is_empty()
            && filter_clean.is_empty()
            && !self.selected_group_include_all
            && !self.selected_group_include_direct
            && !self.selected_group_include_reject
        {
            self.set_notice(
                tr(
                    lang,
                    "请至少选择节点/嵌套策略组、开启包含全部节点，或填写名称筛选正则",
                    "Select at least one node/sub-group, enable Include All, or enter a filter regex",
                ),
                true,
            );
            return false;
        }
        if !self.ensure_writable_db() {
            return false;
        }

        let label = if name_raw.trim().is_empty() {
            format!("策略组-{}", self.bundle.proxy_groups.len() + 1)
        } else {
            name_raw.trim().to_string()
        };
        let interval_secs = interval_raw
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&v| v >= 5)
            .unwrap_or(300);
        let tolerance_ms = tolerance_raw.trim().parse::<u16>().unwrap_or(50);
        let test_url = if test_url_raw.trim().is_empty() {
            "https://www.gstatic.com/generate_204".to_string()
        } else {
            test_url_raw.trim().to_string()
        };

        let mut group = ProxyGroup::new(
            label.clone(),
            self.selected_group_kind,
            self.selected_group_members.clone(),
        );
        if let Some(edit_id) = self.editing_group_id {
            group.id = edit_id;
            if let Some(old) = self.bundle.proxy_groups.iter().find(|g| g.id == edit_id) {
                group.selected = old.selected.clone();
                group.source_sub_id = old.source_sub_id;
                group.smart_collect_data = old.smart_collect_data;
                group.smart_policy_priority = old.smart_policy_priority.clone();
            }
        }
        group.sub_groups = self.selected_group_subgroups.clone();
        group.include_direct = self.selected_group_include_direct;
        group.include_reject = self.selected_group_include_reject;
        group.include_all_nodes = self.selected_group_include_all;
        group.filter_regex = (!filter_clean.is_empty()).then(|| filter_clean.to_string());
        group.exclude_regex = (!exclude_clean.is_empty()).then(|| exclude_clean.to_string());
        group.load_balance_strategy = if group.kind == ProxyGroupKind::LoadBalance {
            Some(
                self.selected_group_lb_strategy
                    .clone()
                    .unwrap_or_else(|| "consistent-hashing".to_string()),
            )
        } else {
            None
        };
        group.test_url = test_url;
        group.interval_secs = interval_secs;
        group.tolerance_ms = tolerance_ms;

        // Validate DAG cycle-freedom before mutating state
        let mut candidate_groups = self.bundle.proxy_groups.clone();
        if let Some(pos) = candidate_groups.iter().position(|g| g.id == group.id) {
            candidate_groups[pos] = group.clone();
        } else {
            candidate_groups.push(group.clone());
        }
        if let Err(err) = ProxyGroup::validate_dag(&candidate_groups) {
            self.set_notice(err.to_string(), true);
            return false;
        }

        let was_edit = self.editing_group_id.is_some();
        let grp_bg = group.clone();
        self.bundle.proxy_groups = candidate_groups;
        self.enqueue_db_write(move |db| db.upsert_proxy_group(&grp_bg));

        self.cancel_edit_proxy_group();
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            if was_edit {
                match lang {
                    UiLang::ZhCn => format!("已更新策略组「{label}」"),
                    UiLang::EnUs => format!("Updated proxy group '{label}'"),
                }
            } else {
                match lang {
                    UiLang::ZhCn => format!("已创建策略组「{label}」"),
                    UiLang::EnUs => format!("Created proxy group '{label}'"),
                }
            },
            false,
        );
        true
    }

    pub fn delete_proxy_group(&mut self, group_id: GroupId) {
        if !self.ensure_writable_db() {
            return;
        }
        if self.editing_group_id == Some(group_id) {
            self.cancel_edit_proxy_group();
        }
        self.bundle.proxy_groups.retain(|g| g.id != group_id);
        self.selected_group_subgroups.retain(|id| *id != group_id);
        for grp in &mut self.bundle.proxy_groups {
            grp.sub_groups.retain(|sg| *sg != group_id);
            if grp.selected == Some(OutboundTarget::Group(group_id)) {
                grp.selected = None;
            }
        }
        if self.bundle.runtime.default_outbound == OutboundTarget::Group(group_id) {
            self.bundle.runtime.default_outbound = OutboundTarget::Direct;
        }
        for rule in &mut self.bundle.app_rules {
            if rule.target == OutboundTarget::Group(group_id) {
                rule.target = OutboundTarget::DefaultOutbound;
            }
        }
        for rule in &mut self.bundle.traffic_rules {
            if rule.target == OutboundTarget::Group(group_id) {
                rule.target = OutboundTarget::DefaultOutbound;
            }
        }
        // CoreFlowStore::delete_proxy_group cascades child references atomically in SQLite
        self.enqueue_db_write(move |db| db.delete_proxy_group(group_id));
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            tr(self.ui_lang, "已删除策略组", "Deleted proxy group"),
            false,
        );
    }

    pub fn upsert_node_direct(&mut self, node: coreflow_ir::StandaloneNode) -> bool {
        if !self.ensure_writable_db() {
            return false;
        }
        let is_new = !self.bundle.nodes.iter().any(|n| n.id == node.id);
        let mut rt_bg = None;
        if let Some(existing) = self.bundle.nodes.iter_mut().find(|n| n.id == node.id) {
            *existing = node.clone();
        } else {
            if matches!(self.bundle.runtime.default_outbound, OutboundTarget::Direct) {
                self.bundle.runtime.default_outbound = OutboundTarget::Node(node.id);
                rt_bg = Some(self.bundle.runtime.clone());
            }
            self.bundle.nodes.push(node.clone());
        }
        let node_name = node.name.clone();
        let node_bg = node;
        self.enqueue_db_write(move |db| {
            db.upsert_node(&node_bg)?;
            if let Some(rt) = rt_bg {
                db.save_runtime_config(&rt)?;
            }
            Ok(())
        });
        self.recompute_compat();
        self.reload_if_running();
        let lang = self.ui_lang;
        self.set_notice(
            if is_new {
                match lang {
                    UiLang::ZhCn => format!("已新建并加密保存节点「{node_name}」。"),
                    UiLang::EnUs => format!("Created and encrypted node '{node_name}'."),
                }
            } else {
                match lang {
                    UiLang::ZhCn => format!("已更新并加密保存节点「{node_name}」。"),
                    UiLang::EnUs => format!("Updated and encrypted node '{node_name}'."),
                }
            },
            false,
        );
        true
    }

    pub fn delete_node(&mut self, node_id: NodeId) {
        if !self.ensure_writable_db() {
            return;
        }
        if let Some(chain) = self.bundle.chains.iter().find(|c| c.hops.contains(&node_id)) {
            let cname = chain.name.clone();
            self.set_notice(
                match self.ui_lang {
                    UiLang::ZhCn => format!("无法删除：节点正被链式代理「{cname}」引用，请先修改或删除该链路"),
                    UiLang::EnUs => format!("Cannot delete: node is referenced by chain '{cname}'"),
                },
                true,
            );
            return;
        }

        self.bundle.nodes.retain(|n| n.id != node_id);
        if self.bundle.runtime.default_outbound == OutboundTarget::Node(node_id) {
            self.bundle.runtime.default_outbound = OutboundTarget::Direct;
        }
        for grp in &mut self.bundle.proxy_groups {
            grp.members.retain(|m| *m != node_id);
            if grp.selected == Some(OutboundTarget::Node(node_id)) {
                grp.selected = None;
            }
        }
        for sub in &mut self.bundle.subscriptions {
            sub.node_ids.retain(|id| *id != node_id);
        }
        for rule in &mut self.bundle.app_rules {
            if rule.target == OutboundTarget::Node(node_id) {
                rule.target = OutboundTarget::DefaultOutbound;
            }
        }
        for rule in &mut self.bundle.traffic_rules {
            if rule.target == OutboundTarget::Node(node_id) {
                rule.target = OutboundTarget::DefaultOutbound;
            }
        }
        self.selected_group_members.retain(|id| *id != node_id);
        self.selected_chain_draft.retain(|id| *id != node_id);
        if self.vps_preview.as_ref().map(|(id, _)| *id) == Some(node_id) {
            self.vps_preview = None;
        }
        if self.qr_preview.as_ref().map(|(id, _, _, _)| *id) == Some(node_id) {
            self.qr_preview = None;
        }

        // CoreFlowStore::delete_node cascades cleanup across groups/subs/rules/runtime in SQLite
        self.enqueue_db_write(move |db| db.delete_node(node_id));
        self.cleanup_stale_group_filter();
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(tr(self.ui_lang, "已删除节点。", "Deleted node."), false);
    }

    pub fn set_default_outbound(&mut self, target: OutboundTarget) {
        if self.bundle.runtime.default_outbound == target {
            return;
        }
        self.bundle.runtime.default_outbound = target;
        self.persist_runtime();
        self.recompute_compat();
        self.reload_immediately_if_running();
        self.set_notice(
            tr(
                self.ui_lang,
                "已平滑切换默认出口目标。",
                "Switched default outbound target.",
            ),
            false,
        );
    }

    pub fn select_group_member(&mut self, group_id: GroupId, target: OutboundTarget) {
        let mut group_name = String::new();
        let mut grp_bg = None;
        if let Some(grp) = self
            .bundle
            .proxy_groups
            .iter_mut()
            .find(|g| g.id == group_id)
        {
            grp.selected = Some(target.clone());
            group_name = grp.name.clone();
            grp_bg = Some(grp.clone());
        }
        let Some(grp_to_save) = grp_bg else {
            return;
        };
        self.enqueue_db_write(move |db| db.upsert_proxy_group(&grp_to_save));

        let target_label = self.describe_target(&target);
        if self.service_status.state == ProxyRunState::Running && self.service_connected {
            let fallback = Box::new(self.scrubbed_bundle());
            let opt_bundle = (!self.daemon_has_active_bundle).then(|| fallback.clone());
            self.bridge.send(GuiCommand::SelectProxyGroup {
                group_id,
                target,
                bundle: opt_bundle,
                fallback_bundle: fallback,
            });
            self.daemon_has_active_bundle = true;
        }
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("策略组「{group_name}」已无损切换至：{target_label}"),
                UiLang::EnUs => format!("Group '{group_name}' switched to: {target_label}"),
            },
            false,
        );
    }

    pub fn export_node_share_link(&self, node_id: NodeId) -> Option<String> {
        let node = self.bundle.nodes.iter().find(|n| n.id == node_id)?;
        to_share_link(node).ok()
    }

    pub fn open_vps_export(&mut self, node_id: NodeId, target: ServerExportTarget) {
        let Some(node) = self.bundle.nodes.iter().find(|n| n.id == node_id) else {
            return;
        };
        match export_vps_server_config(node, target) {
            Ok(exported) => {
                self.vps_mask_secrets = true;
                self.vps_preview = Some((node_id, exported));
            }
            Err(err) => self.set_notice(err.to_string(), true),
        }
    }

    pub fn toggle_vps_mask_secrets(&mut self) {
        self.vps_mask_secrets = !self.vps_mask_secrets;
    }

    pub fn export_vps_config_to_file(&mut self) {
        let Some((node_id, ref bundle)) = self.vps_preview else {
            return;
        };
        let node_name = self
            .bundle
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .map(|n| n.name.as_str())
            .unwrap_or("vps-server");
        let stem = sanitize_ruleset_stem(node_name);
        let ext = if bundle.target == ServerExportTarget::Hysteria2Yaml {
            "yaml"
        } else {
            "json"
        };
        let path = CoreFlowStore::default_data_dir()
            .join("exports")
            .join(format!("vps-{stem}.{ext}"));
        let prefix = tr(
            self.ui_lang,
            "已导出 VPS 服务端配置文件（0600 权限）",
            "Exported VPS server config (mode 0600)",
        )
        .to_string();
        self.bridge.send(GuiCommand::ExportTextFile {
            path,
            content: bundle.server_config.clone(),
            private_mode: true,
            success_prefix: prefix,
        });
    }

    pub fn reload_if_running(&mut self) {
        if self.service_status.state == ProxyRunState::Running
            && !coreflow_adapter::has_blocking_errors(&self.diagnostics)
        {
            self.daemon_has_active_bundle = true;
            self.bridge
                .send(GuiCommand::ReloadProxy(Box::new(self.scrubbed_bundle())));
        }
    }

    pub fn reload_immediately_if_running(&mut self) {
        if self.service_status.state == ProxyRunState::Running
            && !coreflow_adapter::has_blocking_errors(&self.diagnostics)
        {
            self.daemon_has_active_bundle = true;
            self.bridge.send(GuiCommand::ReloadProxyImmediate(Box::new(
                self.scrubbed_bundle(),
            )));
        }
    }

    pub fn trigger_tcping_all(&mut self) {
        if self.bundle.nodes.is_empty() {
            self.set_notice(
                tr(self.ui_lang, "当前节点池为空", "Node pool is empty"),
                true,
            );
            return;
        }
        let targets: Vec<_> = self
            .bundle
            .nodes
            .iter()
            .filter(|n| coreflow_adapter::node_supports_tcping(n))
            .map(|n| (n.id, n.server.clone(), n.port))
            .collect();
        if targets.is_empty() {
            self.set_notice(
                tr(
                    self.ui_lang,
                    "当前节点均为纯 UDP/QUIC 协议，请启动代理后使用 HTTP 204 真连接测速",
                    "All nodes are UDP/QUIC-only; start proxy and use HTTP 204 URL-Test instead",
                ),
                false,
            );
            return;
        }
        let count = targets.len();
        self.bridge.send(GuiCommand::ProbeTcping(targets));
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("正在并发探测 {count} 个节点的 TCP 延迟..."),
                UiLang::EnUs => format!("Probing TCP RTT across {count} nodes..."),
            },
            false,
        );
    }

    pub fn trigger_tcping_single(&mut self, node_id: NodeId) {
        if let Some(node) = self.bundle.nodes.iter().find(|n| n.id == node_id) {
            if !coreflow_adapter::node_supports_tcping(node) {
                self.set_notice(
                    tr(
                        self.ui_lang,
                        "该节点为 UDP/QUIC 协议，请使用 HTTP 204 真连接测速",
                        "UDP/QUIC protocol node: use HTTP 204 URL-Test instead of TCPing",
                    ),
                    false,
                );
                return;
            }
            let name = node.name.clone();
            let target = vec![(node.id, node.server.clone(), node.port)];
            self.bridge.send(GuiCommand::ProbeTcping(target));
            self.set_notice(
                match self.ui_lang {
                    UiLang::ZhCn => format!("正在探测节点「{name}」TCP 延迟..."),
                    UiLang::EnUs => format!("Probing TCP RTT for '{name}'..."),
                },
                false,
            );
        }
    }

    pub fn trigger_url_test(&mut self, node_ids: Vec<NodeId>) {
        if self.service_status.state != ProxyRunState::Running {
            self.set_notice(
                tr(
                    self.ui_lang,
                    "HTTP 204 真连接测速需要先启动代理",
                    "Start the proxy first to run HTTP 204 URL-Test",
                ),
                true,
            );
            return;
        }
        if node_ids.is_empty() {
            self.set_notice(
                tr(self.ui_lang, "没有可测速的节点", "No nodes selected for probing"),
                true,
            );
            return;
        }
        let count = node_ids.len();
        let opt_bundle = (!self.daemon_has_active_bundle).then(|| Box::new(self.scrubbed_bundle()));
        self.bridge.send(GuiCommand::ProbeUrlTest {
            bundle: opt_bundle,
            node_ids,
            chain_ids: Vec::new(),
            test_url: "https://www.gstatic.com/generate_204".to_string(),
        });
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("正在对 {count} 个节点执行 HTTP 204 真连接测速..."),
                UiLang::EnUs => format!("Running HTTP 204 URL-Test on {count} nodes..."),
            },
            false,
        );
    }

    pub fn trigger_url_test_all(&mut self) {
        let ids: Vec<NodeId> = self.bundle.nodes.iter().map(|n| n.id).collect();
        self.trigger_url_test(ids);
    }

    pub fn trigger_chain_url_test(&mut self, chain_ids: Vec<ChainId>) {
        if self.service_status.state != ProxyRunState::Running {
            self.set_notice(
                tr(
                    self.ui_lang,
                    "链式端到端 HTTP 204 测速需要先启动代理",
                    "Start the proxy first to run end-to-end chain HTTP 204 test",
                ),
                true,
            );
            return;
        }
        if chain_ids.is_empty() {
            self.set_notice(
                tr(self.ui_lang, "暂无可测速的链式代理", "No proxy chains to probe"),
                true,
            );
            return;
        }
        let count = chain_ids.len();
        let opt_bundle = (!self.daemon_has_active_bundle).then(|| Box::new(self.scrubbed_bundle()));
        self.bridge.send(GuiCommand::ProbeUrlTest {
            bundle: opt_bundle,
            node_ids: Vec::new(),
            chain_ids,
            test_url: "https://www.gstatic.com/generate_204".to_string(),
        });
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("正在对 {count} 条多跳链路执行端到端延迟测速..."),
                UiLang::EnUs => format!("Probing end-to-end HTTP 204 latency for {count} chains..."),
            },
            false,
        );
    }

    pub fn trigger_chain_url_test_all(&mut self) {
        let ids: Vec<ChainId> = self.bundle.chains.iter().map(|c| c.id).collect();
        self.trigger_chain_url_test(ids);
    }

    // ---- Chains ----

    pub fn remove_chain_draft_hop(&mut self, index: usize) {
        if index < self.selected_chain_draft.len() {
            self.selected_chain_draft.remove(index);
        }
    }

    pub fn reverse_chain_draft(&mut self) {
        self.selected_chain_draft.reverse();
    }

    pub fn start_edit_chain(&mut self, chain_id: ChainId) -> Option<String> {
        let chain = self.bundle.chains.iter().find(|c| c.id == chain_id)?;
        let name = chain.name.clone();
        self.editing_chain_id = Some(chain.id);
        self.selected_chain_draft = chain.hops.clone();
        Some(name)
    }

    pub fn cancel_edit_chain(&mut self) {
        self.editing_chain_id = None;
        self.selected_chain_draft.clear();
    }

    pub fn create_chain_from_draft(&mut self, name: &str) -> bool {
        let lang = self.ui_lang;
        if self.selected_chain_draft.len() < 2 {
            self.set_notice(
                tr(
                    lang,
                    "链式代理至少需要依次选择 2 个节点（入口中转 → 出口落地）",
                    "A proxy chain requires at least 2 hops (entry relay → landing exit)",
                ),
                true,
            );
            return false;
        }
        if !self.ensure_writable_db() {
            return false;
        }
        let label = if name.trim().is_empty() {
            format!("中转落地链-{}", self.bundle.chains.len() + 1)
        } else {
            name.trim().to_string()
        };
        let mut chain = ProxyChain::new(label.clone(), self.selected_chain_draft.clone());
        if let Some(edit_id) = self.editing_chain_id {
            chain.id = edit_id;
        }
        let node_map: HashMap<NodeId, &coreflow_ir::StandaloneNode> =
            self.bundle.nodes.iter().map(|n| (n.id, n)).collect();
        if let Err(err) = chain.validate_ref(&node_map) {
            self.set_notice(err.to_string(), true);
            return false;
        }

        let was_edit = self.editing_chain_id.is_some();
        let chain_bg = chain.clone();
        if let Some(pos) = self.bundle.chains.iter().position(|c| c.id == chain.id) {
            self.bundle.chains[pos] = chain;
        } else {
            self.bundle.chains.push(chain);
        }
        self.enqueue_db_write(move |db| db.upsert_chain(&chain_bg));

        self.editing_chain_id = None;
        self.selected_chain_draft.clear();
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            if was_edit {
                match lang {
                    UiLang::ZhCn => format!("已更新链式代理「{label}」"),
                    UiLang::EnUs => format!("Updated proxy chain '{label}'"),
                }
            } else {
                match lang {
                    UiLang::ZhCn => format!("已保存链式代理「{label}」"),
                    UiLang::EnUs => format!("Saved proxy chain '{label}'"),
                }
            },
            false,
        );
        true
    }

    pub fn delete_chain(&mut self, chain_id: ChainId) {
        if !self.ensure_writable_db() {
            return;
        }
        if self.editing_chain_id == Some(chain_id) {
            self.cancel_edit_chain();
        }
        self.bundle.chains.retain(|c| c.id != chain_id);
        self.chain_latencies.remove(&chain_id);
        if self.bundle.runtime.default_outbound == OutboundTarget::Chain(chain_id) {
            self.bundle.runtime.default_outbound = OutboundTarget::Direct;
        }
        for rule in &mut self.bundle.app_rules {
            if rule.target == OutboundTarget::Chain(chain_id) {
                rule.target = OutboundTarget::DefaultOutbound;
            }
        }
        for rule in &mut self.bundle.traffic_rules {
            if rule.target == OutboundTarget::Chain(chain_id) {
                rule.target = OutboundTarget::DefaultOutbound;
            }
        }
        self.enqueue_db_write(move |db| db.delete_chain(chain_id));
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            tr(self.ui_lang, "已删除链式代理", "Deleted proxy chain"),
            false,
        );
    }

    // ---- App Rules, Traffic/Geo Rules, Rule-Set Providers & On-Demand ----

    pub fn add_app_rule(
        &mut self,
        display_name: String,
        matcher: AppMatcher,
        target: OutboundTarget,
    ) -> bool {
        let lang = self.ui_lang;
        if self.bundle.app_rules.iter().any(|r| r.matcher == matcher) {
            self.set_notice(
                match lang {
                    UiLang::ZhCn => format!("「{display_name}」已在分流规则列表中"),
                    UiLang::EnUs => format!("'{display_name}' already has an app routing rule"),
                },
                false,
            );
            return false;
        }
        if !self.ensure_writable_db() {
            return false;
        }
        let mut rule = AppRule::new(display_name, matcher, target);
        rule.include_child_processes = self.draft_app_include_children;
        rule.priority = (self.bundle.app_rules.len() as i32 + 1) * 10;
        let rule_bg = rule.clone();
        self.bundle.app_rules.push(rule);
        self.enqueue_db_write(move |db| db.upsert_app_rule(&rule_bg));
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            tr(lang, "已添加应用分流规则", "Added app routing rule"),
            false,
        );
        true
    }

    pub fn toggle_app_rule_enabled(&mut self, rule_id: RuleId) {
        if !self.ensure_writable_db() {
            return;
        }
        if let Some(rule) = self.bundle.app_rules.iter_mut().find(|r| r.id == rule_id) {
            rule.enabled = !rule.enabled;
            let rule_bg = rule.clone();
            self.enqueue_db_write(move |db| db.upsert_app_rule(&rule_bg));
        }
        self.recompute_compat();
        self.reload_if_running();
    }

    pub fn toggle_app_rule_dns(&mut self, rule_id: RuleId) {
        if !self.ensure_writable_db() {
            return;
        }
        if let Some(rule) = self.bundle.app_rules.iter_mut().find(|r| r.id == rule_id) {
            rule.force_dns_hijack = !rule.force_dns_hijack;
            let rule_bg = rule.clone();
            self.enqueue_db_write(move |db| db.upsert_app_rule(&rule_bg));
        }
        self.reload_if_running();
    }

    pub fn toggle_app_rule_children(&mut self, rule_id: RuleId) {
        if !self.ensure_writable_db() {
            return;
        }
        if let Some(rule) = self.bundle.app_rules.iter_mut().find(|r| r.id == rule_id) {
            rule.include_child_processes = !rule.include_child_processes;
            let rule_bg = rule.clone();
            self.enqueue_db_write(move |db| db.upsert_app_rule(&rule_bg));
        }
        self.reload_if_running();
    }

    pub fn move_app_rule(&mut self, rule_id: RuleId, up: bool) {
        if !self.ensure_writable_db() {
            return;
        }
        let Some(idx) = self.bundle.app_rules.iter().position(|r| r.id == rule_id) else {
            return;
        };
        let swap_idx = if up {
            let Some(prev) = idx.checked_sub(1) else {
                return;
            };
            prev
        } else {
            if idx + 1 >= self.bundle.app_rules.len() {
                return;
            }
            idx + 1
        };
        self.bundle.app_rules.swap(idx, swap_idx);
        for (i, r) in self.bundle.app_rules.iter_mut().enumerate() {
            r.priority = (i as i32 + 1) * 10;
        }
        let a = self.bundle.app_rules[idx].clone();
        let b = self.bundle.app_rules[swap_idx].clone();
        self.enqueue_db_write(move |db| {
            db.upsert_app_rule(&a)?;
            db.upsert_app_rule(&b)?;
            Ok(())
        });
        self.reload_if_running();
    }

    pub fn set_app_rule_target(&mut self, rule_id: RuleId, target: OutboundTarget) {
        if !self.ensure_writable_db() {
            return;
        }
        if let Some(rule) = self.bundle.app_rules.iter_mut().find(|r| r.id == rule_id) {
            rule.target = target;
            let rule_bg = rule.clone();
            self.enqueue_db_write(move |db| db.upsert_app_rule(&rule_bg));
        }
        self.recompute_compat();
        self.reload_if_running();
    }

    pub fn delete_app_rule(&mut self, rule_id: RuleId) {
        if !self.ensure_writable_db() {
            return;
        }
        self.bundle.app_rules.retain(|r| r.id != rule_id);
        self.enqueue_db_write(move |db| db.delete_app_rule(rule_id));
        self.recompute_compat();
        self.reload_if_running();
    }

    pub fn add_traffic_rule(
        &mut self,
        kind: TrafficRuleKind,
        payload_raw: &str,
        target: OutboundTarget,
    ) -> bool {
        let lang = self.ui_lang;
        let payload = payload_raw.trim();
        if payload.is_empty() {
            self.set_notice(
                tr(
                    lang,
                    "请输入匹配域名、IP 网段、端口或 Geo 标签",
                    "Please enter a domain, CIDR, port, process, or Geo tag",
                ),
                true,
            );
            return false;
        }
        if !self.ensure_writable_db() {
            return false;
        }
        let mut rule = TrafficRule::new(kind, payload, target);
        if matches!(
            kind,
            TrafficRuleKind::IpCidr | TrafficRuleKind::IpSuffix | TrafficRuleKind::GeoIp | TrafficRuleKind::IpAsn
        ) {
            rule.no_resolve = true;
        }

        // Insert user-created rules BEFORE any imported subscription rules / trailing catch-all rules
        // so high-priority custom overrides are never shadowed by subscription catch-alls!
        let insert_idx = self
            .bundle
            .traffic_rules
            .iter()
            .position(|r| r.source_sub_id.is_some() || is_catch_all_traffic_rule(r))
            .unwrap_or(self.bundle.traffic_rules.len());
        self.bundle.traffic_rules.insert(insert_idx, rule);
        let mut touched = Vec::new();
        for (i, r) in self.bundle.traffic_rules.iter_mut().enumerate() {
            let desired_prio = (i as i32 + 1) * 10;
            if r.priority != desired_prio || i == insert_idx {
                r.priority = desired_prio;
                touched.push(r.clone());
            }
        }
        self.enqueue_db_write(move |db| db.upsert_traffic_rules_batch(&touched));
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            match lang {
                UiLang::ZhCn => format!("已添加 {} 规则：{payload}", kind.clash_type_name()),
                UiLang::EnUs => format!("Added {} rule: {payload}", kind.clash_type_name()),
            },
            false,
        );
        true
    }

    pub fn move_traffic_rule(&mut self, rule_id: TrafficRuleId, up: bool) {
        if !self.ensure_writable_db() {
            return;
        }
        let Some(idx) = self
            .bundle
            .traffic_rules
            .iter()
            .position(|r| r.id == rule_id)
        else {
            return;
        };
        let swap_idx = if up {
            let Some(prev) = idx.checked_sub(1) else {
                return;
            };
            prev
        } else {
            if idx + 1 >= self.bundle.traffic_rules.len() {
                return;
            }
            idx + 1
        };
        self.bundle.traffic_rules.swap(idx, swap_idx);
        for (i, r) in self.bundle.traffic_rules.iter_mut().enumerate() {
            r.priority = (i as i32 + 1) * 10;
        }
        let batch = vec![
            self.bundle.traffic_rules[idx].clone(),
            self.bundle.traffic_rules[swap_idx].clone(),
        ];
        self.enqueue_db_write(move |db| db.upsert_traffic_rules_batch(&batch));
        self.reload_if_running();
    }

    pub fn toggle_traffic_rule(&mut self, rule_id: TrafficRuleId) {
        if !self.ensure_writable_db() {
            return;
        }
        if let Some(rule) = self
            .bundle
            .traffic_rules
            .iter_mut()
            .find(|r| r.id == rule_id)
        {
            rule.enabled = !rule.enabled;
            let rule_bg = rule.clone();
            self.enqueue_db_write(move |db| db.upsert_traffic_rule(&rule_bg));
        }
        self.recompute_compat();
        self.reload_if_running();
    }

    pub fn set_traffic_rule_target(&mut self, rule_id: TrafficRuleId, target: OutboundTarget) {
        if !self.ensure_writable_db() {
            return;
        }
        if let Some(rule) = self
            .bundle
            .traffic_rules
            .iter_mut()
            .find(|r| r.id == rule_id)
        {
            rule.target = target;
            let rule_bg = rule.clone();
            self.enqueue_db_write(move |db| db.upsert_traffic_rule(&rule_bg));
        }
        self.recompute_compat();
        self.reload_if_running();
    }

    pub fn delete_traffic_rule(&mut self, rule_id: TrafficRuleId) {
        if !self.ensure_writable_db() {
            return;
        }
        self.bundle.traffic_rules.retain(|r| r.id != rule_id);
        self.enqueue_db_write(move |db| db.delete_traffic_rule(rule_id));
        self.recompute_compat();
        self.reload_if_running();
    }

    pub fn add_preset_rule_provider(&mut self, preset_id: &str) {
        let (name, url, behavior, target) = match preset_id {
            "apple" => (
                "geosite-apple",
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple.srs",
                "domain",
                OutboundTarget::Direct,
            ),
            "geosite-cn" => (
                "geosite-cn",
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
                "domain",
                OutboundTarget::Direct,
            ),
            "geoip-cn" => (
                "geoip-cn",
                "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
                "ipcidr",
                OutboundTarget::Direct,
            ),
            "ads" => (
                "geosite-category-ads-all",
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
                "domain",
                OutboundTarget::Block,
            ),
            _ => return,
        };

        if !self.ensure_writable_db() {
            return;
        }

        let mut prov_bg = None;
        if !self.bundle.rule_providers.iter().any(|p| p.name == name) {
            let provider = RuleProvider::new(name, url, behavior, "srs");
            prov_bg = Some(provider.clone());
            self.bundle.rule_providers.push(provider);
        }

        let has_rule = self
            .bundle
            .traffic_rules
            .iter()
            .any(|r| r.kind == TrafficRuleKind::RuleSet && r.payload == name);
        let mut rule_bg = None;
        if !has_rule {
            let mut rule = TrafficRule::new(TrafficRuleKind::RuleSet, name, target);
            rule.priority = (self.bundle.traffic_rules.len() as i32 + 1) * 10;
            rule_bg = Some(rule.clone());
            self.bundle.traffic_rules.push(rule);
        }

        self.enqueue_db_write(move |db| {
            if let Some(p) = prov_bg {
                db.upsert_rule_provider(&p)?;
            }
            if let Some(r) = rule_bg {
                db.upsert_traffic_rule(&r)?;
            }
            Ok(())
        });

        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("已启用规则集预设「{name}」并关联分流规则"),
                UiLang::EnUs => format!("Added rule-set preset '{name}' and routing rule"),
            },
            false,
        );
    }

    pub fn add_custom_rule_provider(&mut self, name_raw: &str, url_raw: &str) -> bool {
        let lang = self.ui_lang;
        let url = url_raw.trim();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            self.set_notice(
                tr(
                    lang,
                    "规则集地址需以 https:// 或 http:// 开头",
                    "Rule-set URL must start with https:// or http://",
                ),
                true,
            );
            return false;
        }
        if !self.ensure_writable_db() {
            return false;
        }
        let name = if name_raw.trim().is_empty() {
            url.split(['?', '#'])
                .next()
                .unwrap_or(url)
                .rsplit('/')
                .next()
                .unwrap_or("custom-ruleset")
                .trim_end_matches(".srs")
                .trim_end_matches(".mrs")
                .trim_end_matches(".yaml")
                .trim_end_matches(".yml")
                .to_string()
        } else {
            name_raw.trim().to_string()
        };
        let behavior = if name.contains("ip") { "ipcidr" } else { "domain" };
        // Pass "" so RuleProvider::new normalizes `.srs?query` / `.mrs?query` / `.yaml` automatically!
        let provider = RuleProvider::new(name.clone(), url, behavior, "");
        let prov_bg = provider.clone();
        self.bundle.rule_providers.retain(|p| p.name != name);
        self.bundle.rule_providers.push(provider);
        self.enqueue_db_write(move |db| db.upsert_rule_provider(&prov_bg));
        self.reload_if_running();
        self.set_notice(
            match lang {
                UiLang::ZhCn => format!("已添加自定义规则集「{name}」"),
                UiLang::EnUs => format!("Added custom rule-set '{name}'"),
            },
            false,
        );
        true
    }

    pub fn toggle_rule_provider(&mut self, name: &str) {
        if !self.ensure_writable_db() {
            return;
        }
        if let Some(p) = self.bundle.rule_providers.iter_mut().find(|p| p.name == name) {
            p.enabled = !p.enabled;
            let prov_bg = p.clone();
            self.enqueue_db_write(move |db| db.upsert_rule_provider(&prov_bg));
        }
        self.reload_if_running();
    }

    pub fn delete_rule_provider(&mut self, name: &str) {
        if !self.ensure_writable_db() {
            return;
        }
        self.bundle.rule_providers.retain(|p| p.name != name);
        let orphan_rules: Vec<TrafficRuleId> = self
            .bundle
            .traffic_rules
            .iter()
            .filter(|r| r.kind == TrafficRuleKind::RuleSet && r.payload == name)
            .map(|r| r.id)
            .collect();
        if !orphan_rules.is_empty() {
            let del_set: HashSet<TrafficRuleId> = orphan_rules.iter().copied().collect();
            self.bundle
                .traffic_rules
                .retain(|r| !del_set.contains(&r.id));
        }
        let name_owned = name.to_string();
        self.enqueue_db_write(move |db| {
            db.delete_rule_provider(&name_owned)?;
            if !orphan_rules.is_empty() {
                db.delete_traffic_rules_batch(&orphan_rules)?;
            }
            Ok(())
        });
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("已移除规则集「{name}」及其关联规则"),
                UiLang::EnUs => format!("Removed rule-set '{name}' and associated rules"),
            },
            false,
        );
    }

    pub fn refresh_all_rule_providers(&mut self) {
        if self.bundle.rule_providers.is_empty() {
            self.set_notice(
                tr(
                    self.ui_lang,
                    "当前未配置任何远程规则集",
                    "No remote rule-sets configured",
                ),
                false,
            );
            return;
        }
        self.bridge.send(GuiCommand::RefreshRuleProviders {
            providers: self.bundle.rule_providers.clone(),
            mirror_prefix: (!self.bundle.runtime.github_mirror.trim().is_empty())
                .then(|| self.bundle.runtime.github_mirror.clone()),
        });
        self.set_notice(
            tr(
                self.ui_lang,
                "正在后台同步更新全部规则集...",
                "Synchronizing all remote rule-sets in background...",
            ),
            false,
        );
    }

    pub fn add_on_demand_rule(&mut self, ssid_input_raw: &str) -> bool {
        let lang = self.ui_lang;
        let net_type = match self.draft_ondemand_net {
            OnDemandNetDraft::WifiSsid => {
                let typed = ssid_input_raw.trim();
                let ssid = if typed.is_empty() {
                    self.audit_snapshot
                        .current_ssid
                        .clone()
                        .unwrap_or_default()
                } else {
                    typed.to_string()
                };
                if ssid.trim().is_empty() {
                    self.set_notice(
                        tr(lang, "请输入目标 Wi-Fi SSID 名称", "Please enter a target Wi-Fi SSID"),
                        true,
                    );
                    return false;
                }
                OnDemandNetworkType::WifiSsid(ssid.trim().to_string())
            }
            OnDemandNetDraft::AnyWifi => OnDemandNetworkType::AnyWifi,
            OnDemandNetDraft::Ethernet => OnDemandNetworkType::Ethernet,
        };

        if !self.ensure_writable_db() {
            return false;
        }
        let name = format!("{} → {}", net_type.summary(), self.draft_ondemand_action.summary());
        let rule = OnDemandRule::new(name.clone(), net_type, self.draft_ondemand_action.clone());
        let rule_bg = rule.clone();
        self.bundle.on_demand_rules.push(rule);
        self.enqueue_db_write(move |db| db.upsert_on_demand_rule(&rule_bg));
        self.evaluate_on_demand_rules();
        self.set_notice(
            match lang {
                UiLang::ZhCn => format!("已添加按需连接策略：{name}"),
                UiLang::EnUs => format!("Added On-Demand policy: {name}"),
            },
            false,
        );
        true
    }

    pub fn toggle_on_demand_rule(&mut self, rule_id: Uuid) {
        if !self.ensure_writable_db() {
            return;
        }
        if let Some(r) = self
            .bundle
            .on_demand_rules
            .iter_mut()
            .find(|r| r.id == rule_id)
        {
            r.enabled = !r.enabled;
            let rule_bg = r.clone();
            self.enqueue_db_write(move |db| db.upsert_on_demand_rule(&rule_bg));
        }
        self.evaluate_on_demand_rules();
    }

    pub fn delete_on_demand_rule(&mut self, rule_id: Uuid) {
        if !self.ensure_writable_db() {
            return;
        }
        self.bundle.on_demand_rules.retain(|r| r.id != rule_id);
        self.enqueue_db_write(move |db| db.delete_on_demand_rule(rule_id));
    }

    // ---- Settings, Config Overrides, Backup Restore & WebDAV ----

    pub fn toggle_privacy_mask(&mut self) {
        self.bundle.runtime.privacy_mask_hosts = !self.bundle.runtime.privacy_mask_hosts;
        self.persist_runtime();
    }

    pub fn toggle_whitelist_only(&mut self) {
        self.bundle.runtime.app_whitelist_only = !self.bundle.runtime.app_whitelist_only;
        self.persist_runtime();
        self.reload_if_running();
    }

    pub fn toggle_fake_ip(&mut self) {
        self.bundle.runtime.dns.enable_fake_ip = !self.bundle.runtime.dns.enable_fake_ip;
        self.persist_runtime();
        self.reload_if_running();
    }

    pub fn toggle_bypass_cn(&mut self) {
        self.bundle.runtime.geo_routing.bypass_cn = !self.bundle.runtime.geo_routing.bypass_cn;
        self.persist_runtime();
        self.reload_if_running();
    }

    pub fn toggle_bypass_lan(&mut self) {
        self.bundle.runtime.geo_routing.bypass_lan = !self.bundle.runtime.geo_routing.bypass_lan;
        self.persist_runtime();
        self.reload_if_running();
    }

    pub fn toggle_block_ads(&mut self) {
        self.bundle.runtime.geo_routing.block_ads = !self.bundle.runtime.geo_routing.block_ads;
        self.persist_runtime();
        self.reload_if_running();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_network_settings_full(
        &mut self,
        mixed_port_raw: &str,
        control_port_raw: &str,
        domestic_dns: &str,
        remote_dns: &str,
        fake_ip_v4_raw: &str,
        system_proxy_bypass_raw: &str,
        ntp_server_raw: &str,
    ) {
        let lang = self.ui_lang;
        let Ok(port) = mixed_port_raw.trim().parse::<u16>() else {
            self.set_notice(
                tr(
                    lang,
                    "本地混合端口需为 1024–65535 之间的整数",
                    "Mixed port must be an integer between 1024 and 65535",
                ),
                true,
            );
            return;
        };
        if port < 1024 {
            self.set_notice(
                tr(
                    lang,
                    "本地混合端口建议使用 1024 以上的高位端口",
                    "Mixed port must be >= 1024",
                ),
                true,
            );
            return;
        }
        let ctrl_port = if control_port_raw.trim().is_empty() {
            self.bundle.runtime.control_api_port
        } else {
            let Ok(cp) = control_port_raw.trim().parse::<u16>() else {
                self.set_notice(
                    tr(
                        lang,
                        "控制面 API 端口需为 1024–65535 之间的整数",
                        "Control API port must be between 1024 and 65535",
                    ),
                    true,
                );
                return;
            };
            if cp < 1024 || cp == port {
                self.set_notice(
                    tr(
                        lang,
                        "控制面 API 端口需 >= 1024 且不能与混合代理端口冲突",
                        "Control API port must be >= 1024 and distinct from mixed port",
                    ),
                    true,
                );
                return;
            }
            cp
        };

        let dom = domestic_dns.trim();
        let rem = remote_dns.trim();
        if dom.is_empty() || rem.is_empty() {
            self.set_notice(
                tr(
                    lang,
                    "国内与海外 DNS 地址不能为空",
                    "Domestic and remote DNS addresses cannot be empty",
                ),
                true,
            );
            return;
        }
        if !self.ensure_writable_db() {
            return;
        }

        self.bundle.runtime.mixed_port = port;
        self.bundle.runtime.control_api_port = ctrl_port;
        self.bundle.runtime.dns.domestic_dns = dom.to_string();
        self.bundle.runtime.dns.remote_dns = rem.to_string();
        if !fake_ip_v4_raw.trim().is_empty() {
            self.bundle.runtime.dns.fake_ip_v4_range = fake_ip_v4_raw.trim().to_string();
        }
        if !system_proxy_bypass_raw.trim().is_empty() {
            let bypass: Vec<String> = system_proxy_bypass_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if !bypass.is_empty() {
                self.bundle.runtime.system_proxy_bypass = bypass;
            }
        }
        if !ntp_server_raw.trim().is_empty() {
            self.bundle.runtime.config_override.ntp_server = ntp_server_raw.trim().to_string();
        }

        self.persist_runtime();
        self.reload_if_running();
        self.set_notice(
            tr(
                lang,
                "已保存端口、DNS、绕过列表与 NTP 设置",
                "Saved ports, DNS, bypass list, and NTP settings",
            ),
            false,
        );
    }

    pub fn toggle_config_override_enabled(&mut self) {
        self.bundle.runtime.config_override.enabled = !self.bundle.runtime.config_override.enabled;
        self.persist_runtime();
        self.reload_if_running();
    }

    pub fn toggle_js_override_enabled(&mut self) {
        self.bundle.runtime.config_override.js_enabled =
            !self.bundle.runtime.config_override.js_enabled;
        self.persist_runtime();
        self.reload_if_running();
    }

    pub fn set_tun_stack(&mut self, stack: TunStack) {
        self.bundle.runtime.tun_stack = stack;
        self.persist_runtime();
        self.reload_if_running();
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("已切换 TUN 协议栈为 {}", stack.display_name()),
                UiLang::EnUs => format!("Switched TUN stack to {}", stack.as_str()),
            },
            false,
        );
    }

    pub fn toggle_sniffer(&mut self) {
        self.bundle.runtime.sniffer.enabled = !self.bundle.runtime.sniffer.enabled;
        self.persist_runtime();
        self.reload_if_running();
    }

    pub fn toggle_tray_show_speed(&mut self) {
        self.bundle.runtime.tray_show_speed = !self.bundle.runtime.tray_show_speed;
        self.persist_runtime();
    }

    pub fn save_github_mirror(&mut self, mirror_raw: &str) {
        let lang = self.ui_lang;
        let trimmed = mirror_raw.trim();
        if !trimmed.is_empty() && !trimmed.starts_with("https://") {
            self.set_notice(
                tr(
                    lang,
                    "自定义 GitHub 镜像加速前缀必须以 https:// 开头",
                    "Custom GitHub mirror prefix must start with https://",
                ),
                true,
            );
            return;
        }
        self.bundle.runtime.github_mirror = trimmed.to_string();
        self.persist_runtime();
        self.reload_if_running();
        let cur_mirror = self.bundle.runtime.github_mirror.clone();
        self.set_notice(
            if cur_mirror.is_empty() {
                tr(
                    lang,
                    "已恢复官方直连下载源（不再回退第三方镜像）",
                    "Restored direct GitHub downloads (mirror disabled)",
                )
                .to_string()
            } else {
                match lang {
                    UiLang::ZhCn => format!("已保存自定义 GitHub 镜像加速前缀：{cur_mirror}"),
                    UiLang::EnUs => format!("Saved custom GitHub mirror prefix: {cur_mirror}"),
                }
            },
            false,
        );
    }

    pub fn set_theme_preferences(&mut self, family_id: &str, mode_pref: &str) {
        self.bundle.runtime.config_override.theme_name = family_id.to_string();
        self.bundle.runtime.config_override.theme_mode_pref = mode_pref.to_string();
        self.persist_runtime();
    }

    pub fn download_core(&mut self, kind: CoreKind) {
        let mirror = (!self.bundle.runtime.github_mirror.trim().is_empty())
            .then(|| self.bundle.runtime.github_mirror.clone());
        self.bridge.send(GuiCommand::DownloadCore {
            kind,
            mirror_prefix: mirror,
        });
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("正在下载并校验 {} 官方发布包...", kind.display_name()),
                UiLang::EnUs => {
                    format!("Downloading and verifying official {} release...", kind.display_name())
                }
            },
            false,
        );
    }

    pub fn trigger_privileged_daemon_setup(&mut self, install: bool) {
        self.bridge.send(GuiCommand::SetupPrivilegedDaemon { install });
        let lang = self.ui_lang;
        self.set_notice(
            if install {
                tr(
                    lang,
                    "正在调起系统管理员授权框以安装并启动 TUN 守护服务...",
                    "Requesting administrator privileges to install & start TUN daemon...",
                )
            } else {
                tr(
                    lang,
                    "正在调起系统管理员授权框以卸载系统级守护服务...",
                    "Requesting administrator privileges to uninstall system daemon...",
                )
            },
            false,
        );
    }

    pub fn trigger_check_app_update(&mut self) {
        let mirror = (!self.bundle.runtime.github_mirror.trim().is_empty())
            .then(|| self.bundle.runtime.github_mirror.clone());
        self.bridge.send(GuiCommand::CheckAppUpdate {
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            mirror_prefix: mirror,
        });
        self.set_notice(
            tr(
                self.ui_lang,
                "正在检查 CoreFlow 新版本...",
                "Checking for CoreFlow updates...",
            ),
            false,
        );
    }

    pub fn save_config_override(
        &mut self,
        json_patch: &str,
        yaml_append: &str,
        js_script: &str,
        ntp_server: &str,
    ) -> bool {
        let lang = self.ui_lang;
        let jp = json_patch.trim();
        if !jp.is_empty() {
            match serde_json::from_str::<serde_json::Value>(jp) {
                Ok(serde_json::Value::Object(_)) => {}
                Ok(_) => {
                    self.set_notice(
                        tr(
                            lang,
                            "JSON 覆写片段顶层需为 JSON Object（{ ... }）",
                            "JSON override top-level must be a JSON Object ({ ... })",
                        ),
                        true,
                    );
                    return false;
                }
                Err(err) => {
                    let p = tr(lang, "JSON 覆写片段语法错误", "Invalid JSON override");
                    self.set_notice(format!("{p}：{err}"), true);
                    return false;
                }
            }
        }
        let ym = yaml_append.trim();
        if !ym.is_empty()
            && let Err(err) = coreflow_adapter::validate_yaml_override(ym)
        {
            let p = tr(lang, "YAML 覆写片段语法错误", "Invalid YAML override");
            self.set_notice(format!("{p}：{err}"), true);
            return false;
        }

        if !self.ensure_writable_db() {
            return false;
        }

        self.bundle.runtime.config_override.json_patch = jp.to_string();
        self.bundle.runtime.config_override.yaml_append = ym.to_string();
        self.bundle.runtime.config_override.js_script = js_script.trim().to_string();
        if !ntp_server.trim().is_empty() {
            self.bundle.runtime.config_override.ntp_server = ntp_server.trim().to_string();
        }
        self.persist_runtime();
        self.reload_if_running();
        self.set_notice(
            tr(lang, "已保存配置覆写片段", "Saved configuration overrides"),
            false,
        );
        true
    }

    pub fn request_compiled_config_preview(&mut self) {
        self.bridge.send(GuiCommand::PreviewCompiledConfig {
            bundle: Box::new(self.scrubbed_bundle()),
            target_core: self.bundle.runtime.active_core,
        });
    }

    pub fn export_encrypted_backup(&mut self, password: &str) {
        let lang = self.ui_lang;
        if password.len() < 8 {
            self.set_notice(
                tr(
                    lang,
                    "备份加密密码长度不能少于 8 位",
                    "Backup encryption passphrase must be at least 8 characters",
                ),
                true,
            );
            return;
        }
        self.bridge.send(GuiCommand::ExportLocalBackup {
            bundle: Box::new(self.bundle.clone()),
            password: Zeroizing::new(password.to_string()),
        });
        self.set_notice(
            tr(
                lang,
                "正在后台使用 Argon2id + AES-256-GCM 加密导出备份...",
                "Encrypting backup in background (Argon2id + AES-256-GCM)...",
            ),
            false,
        );
    }

    pub fn restore_local_backup(&mut self, password: &str, custom_path_raw: &str) -> bool {
        let lang = self.ui_lang;
        if password.len() < 8 {
            self.set_notice(
                tr(
                    lang,
                    "请输入至少 8 位备份解密密码",
                    "Backup decryption passphrase must be at least 8 characters",
                ),
                true,
            );
            return false;
        }
        if !self.ensure_writable_db() {
            return false;
        }
        self.bridge.send(GuiCommand::RestoreLocalBackup {
            password: Zeroizing::new(password.to_string()),
            custom_path: custom_path_raw.trim().to_string(),
        });
        self.set_notice(
            tr(
                lang,
                "正在后台解密并恢复本地备份...",
                "Decrypting and restoring local backup in background...",
            ),
            false,
        );
        true
    }

    pub(crate) fn apply_restored_bundle(&mut self, restored: UnifiedIrBundle) -> Result<(), String> {
        if self.db.is_none() {
            return Err(self
                .db_init_error
                .clone()
                .unwrap_or_else(|| "数据库不可用（只读保护模式）".to_string()));
        }
        // Validate chain references before swapping in-memory state; enqueue restore_bundle onto the
        // single FIFO db_writer thread so all prior queued writes drain strictly before restore!
        let node_map: HashMap<NodeId, &coreflow_ir::StandaloneNode> =
            restored.nodes.iter().map(|n| (n.id, n)).collect();
        ProxyChain::validate_all_ref(&restored.chains, &node_map).map_err(|e| e.to_string())?;
        ProxyGroup::validate_dag(&restored.proxy_groups).map_err(|e| e.to_string())?;

        let restored_bg = restored.clone();
        self.bundle = restored;
        self.unprivileged_mode_fallback = false;
        self.desired_privileged_mode = None;
        self.ui_lang = UiLang::from_code(&self.bundle.runtime.config_override.ui_language);
        macos_integration::set_dock_icon_hidden(self.bundle.runtime.hide_dock_icon);
        self.selected_substore_sub_id = self.bundle.subscriptions.first().map(|s| s.id);
        if let Some(first_sub) = self.bundle.subscriptions.first() {
            self.substore_auto_flag = first_sub.pipeline.auto_region_flag;
            self.substore_dedup = first_sub.pipeline.deduplicate;
            self.substore_prefix = first_sub.pipeline.name_prefix.clone();
            self.substore_suffix = first_sub.pipeline.name_suffix.clone();
        }
        self.sync_inputs_pending = true;
        self.enqueue_db_write(move |db| db.restore_bundle(&restored_bg));
        self.cleanup_stale_group_filter();
        self.recompute_compat();
        self.reload_if_running();
        Ok(())
    }

    pub fn save_webdav_settings(
        &mut self,
        url: &str,
        username: &str,
        password: &str,
        remote_path: &str,
    ) -> bool {
        let lang = self.ui_lang;
        let u = url.trim();
        let is_local_http = u.starts_with("http://127.0.0.1")
            || u.starts_with("http://localhost")
            || u.starts_with("http://[::1]");
        if !u.is_empty() && !u.starts_with("https://") && !is_local_http {
            self.set_notice(
                tr(
                    lang,
                    "WebDAV 服务器地址必须使用 https:// 加密传输（本地调试 localhost 除外）",
                    "WebDAV server URL must use https:// (except localhost)",
                ),
                true,
            );
            return false;
        }
        if !self.ensure_writable_db() {
            return false;
        }
        let rp = if remote_path.trim().is_empty() {
            "/coreflow-backup.cfbak".to_string()
        } else {
            remote_path.trim().to_string()
        };
        self.bundle.runtime.webdav = WebDavConfig {
            url: u.to_string(),
            username: username.trim().to_string(),
            password: password.to_string(),
            remote_path: rp,
        };
        self.persist_runtime();
        self.set_notice(
            tr(
                lang,
                "已加密保存 WebDAV 同步凭据",
                "Encrypted and saved WebDAV credentials",
            ),
            false,
        );
        true
    }

    pub fn trigger_webdav_upload(
        &mut self,
        url: &str,
        username: &str,
        password: &str,
        remote_path: &str,
        backup_pw: &str,
    ) {
        let lang = self.ui_lang;
        if url.trim().is_empty() {
            self.set_notice(
                tr(lang, "请先填写 WebDAV 服务器地址", "Please enter WebDAV server URL"),
                true,
            );
            return;
        }
        if backup_pw.len() < 8 {
            self.set_notice(
                tr(
                    lang,
                    "请输入至少 8 位备份加密密码后再上传至云端",
                    "Backup encryption passphrase must be at least 8 characters",
                ),
                true,
            );
            return;
        }
        if !self.save_webdav_settings(url, username, password, remote_path) {
            return;
        }
        self.bridge.send(GuiCommand::WebDavUploadBundle {
            bundle: Box::new(self.bundle.clone()),
            config: self.bundle.runtime.webdav.clone(),
            backup_password: Zeroizing::new(backup_pw.to_string()),
        });
        self.set_notice(
            tr(
                lang,
                "正在后台加密并上传备份至 WebDAV 云端...",
                "Encrypting and uploading backup to WebDAV...",
            ),
            false,
        );
    }

    pub fn trigger_webdav_download(
        &mut self,
        url: &str,
        username: &str,
        password: &str,
        remote_path: &str,
        backup_pw: &str,
    ) {
        let lang = self.ui_lang;
        if url.trim().is_empty() {
            self.set_notice(
                tr(lang, "请先填写 WebDAV 服务器地址", "Please enter WebDAV server URL"),
                true,
            );
            return;
        }
        if backup_pw.len() < 8 {
            self.set_notice(
                tr(
                    lang,
                    "请输入至少 8 位备份解密密码后再从云端恢复",
                    "Backup decryption passphrase must be at least 8 characters",
                ),
                true,
            );
            return;
        }
        if !self.save_webdav_settings(url, username, password, remote_path) {
            return;
        }
        self.pending_webdav_password = Zeroizing::new(backup_pw.to_string());
        self.bridge.send(GuiCommand::WebDavSync {
            direction: WebDavSyncDirection::Download,
            config: self.bundle.runtime.webdav.clone(),
            payload_json: None,
        });
        self.set_notice(
            tr(
                lang,
                "正在从 WebDAV 云端拉取加密备份...",
                "Downloading encrypted backup from WebDAV...",
            ),
            false,
        );
    }

    pub fn export_sanitized_diagnostics(&mut self) {
        let path = CoreFlowStore::default_data_dir()
            .join("diagnostics")
            .join(format!(
                "coreflow-diag-{}.log",
                chrono::Local::now().format("%Y%m%d-%H%M%S")
            ));

        let mut out = String::new();
        out.push_str(&format!(
            "=== CoreFlow Sanitized Diagnostics ===\nversion={} | connected={} | state={:?} | core={:?} | routing={:?} | mode={:?} | port={} | ctrl_port={}\nnodes={} | subs={} | groups={} | chains={} | app_rules={} | traffic_rules={} | providers={}\n",
            env!("CARGO_PKG_VERSION"),
            self.service_connected,
            self.service_status.state,
            self.bundle.runtime.active_core,
            self.bundle.runtime.routing_mode,
            self.bundle.runtime.engine_mode,
            self.bundle.runtime.mixed_port,
            self.bundle.runtime.control_api_port,
            self.bundle.nodes.len(),
            self.bundle.subscriptions.len(),
            self.bundle.proxy_groups.len(),
            self.bundle.chains.len(),
            self.bundle.app_rules.len(),
            self.bundle.traffic_rules.len(),
            self.bundle.rule_providers.len(),
        ));
        if let Some(ref err) = self.service_status.last_error {
            out.push_str(&format!("last_service_error={}\n", sanitize_log_line(err)));
        }
        if let Some(ref ng) = self.network_guard {
            out.push_str(&format!(
                "network_guard: snapshot={} | iface={:?} | utun={:?} | sys_proxy={}\n",
                ng.snapshot_present,
                ng.primary_interface,
                ng.active_utun,
                ng.system_proxy_active,
            ));
        }
        if !self.diagnostics.is_empty() {
            out.push_str("\n--- Compatibility Diagnostics ---\n");
            for d in &self.diagnostics {
                out.push_str(&format!(
                    "[{:?}] {} — {}\n",
                    d.severity,
                    d.code,
                    sanitize_log_line(&d.message)
                ));
            }
        }
        if !self.audit_snapshot.history.is_empty() {
            out.push_str("\n--- Recent Request Audit (Top 30, Sanitized) ---\n");
            for req in self.audit_snapshot.history.iter().take(30) {
                out.push_str(&format!(
                    "[{}] {} {}:{} -> {} ({}) status={}\n",
                    req.started_at.with_timezone(&chrono::Local).format("%H:%M:%S"),
                    req.network,
                    coreflow_ir::mask_host(&req.target_host),
                    req.target_port,
                    sanitize_log_line(&req.outbound_label),
                    sanitize_log_line(&req.matched_rule),
                    sanitize_log_line(&req.status),
                ));
            }
        }
        out.push_str("\n--- Ring Buffer Logs (Sanitized) ---\n");
        for entry in &self.logs {
            out.push_str(&format!(
                "[{}] [{:?}] [{}] {}\n",
                entry.timestamp.with_timezone(&chrono::Local).format("%H:%M:%S"),
                entry.level,
                entry.source,
                sanitize_log_line(&entry.message)
            ));
        }

        let prefix = tr(
            self.ui_lang,
            "已导出脱敏诊断日志（0600）",
            "Exported sanitized diagnostics (mode 0600)",
        )
        .to_string();
        self.bridge.send(GuiCommand::ExportTextFile {
            path,
            content: out,
            private_mode: true,
            success_prefix: prefix,
        });
    }

    pub fn describe_target(&self, target: &OutboundTarget) -> String {
        let lang = self.ui_lang;
        match target {
            OutboundTarget::DefaultOutbound => {
                tr(lang, "默认出口", "Default Outbound").to_string()
            }
            OutboundTarget::Direct => tr(lang, "物理网卡直连", "Direct").to_string(),
            OutboundTarget::Block => tr(lang, "阻断 (Block)", "Block").to_string(),
            OutboundTarget::Node(id) => self
                .bundle
                .nodes
                .iter()
                .find(|n| n.id == *id)
                .map(|n| format!("{} · {}", tr(lang, "单机", "Node"), n.name))
                .unwrap_or_else(|| tr(lang, "未知节点", "Missing Node").to_string()),
            OutboundTarget::Group(gid) => self
                .bundle
                .proxy_groups
                .iter()
                .find(|g| g.id == *gid)
                .map(|g| format!("{} · {}", tr(lang, "策略组", "Group"), g.name))
                .unwrap_or_else(|| tr(lang, "未知策略组", "Missing Group").to_string()),
            OutboundTarget::Chain(id) => self
                .bundle
                .chains
                .iter()
                .find(|c| c.id == *id)
                .map(|c| format!("{} · {}", tr(lang, "链式", "Chain"), c.name))
                .unwrap_or_else(|| tr(lang, "未知链路", "Missing Chain").to_string()),
        }
    }

    pub fn shell_proxy_export_cmd(&self) -> String {
        let socks_p = self.bundle.runtime.mixed_port;
        let http_p = if self.bundle.runtime.active_core == CoreKind::Xray {
            socks_p.saturating_add(1)
        } else {
            socks_p
        };
        format!(
            "export https_proxy=http://127.0.0.1:{http_p} http_proxy=http://127.0.0.1:{http_p} all_proxy=socks5h://127.0.0.1:{socks_p}"
        )
    }
}

fn is_catch_all_traffic_rule(r: &TrafficRule) -> bool {
    let p = r.payload.trim();
    (r.kind == TrafficRuleKind::DomainRegex && (p == ".*" || p == "^.*$"))
        || (r.kind == TrafficRuleKind::DomainWildcard && p == "*")
        || (r.kind == TrafficRuleKind::IpCidr && (p == "0.0.0.0/0" || p == "::/0"))
}

pub fn mask_sensitive_config_preview(raw: &str) -> String {
    raw.lines()
        .map(sanitize_log_line)
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn format_rate(bytes_per_sec: u64) -> String {
    if bytes_per_sec >= 1024 * 1024 {
        format!("{:.2} MB/s", bytes_per_sec as f64 / (1024.0 * 1024.0))
    } else if bytes_per_sec >= 1024 {
        format!("{:.1} KB/s", bytes_per_sec as f64 / 1024.0)
    } else {
        format!("{bytes_per_sec} B/s")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!(
            "{:.2} GB",
            bytes as f64 / (1024.0 * 1024.0 * 1024.0)
        )
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn looks_like_remote_subscription_url(raw: &str) -> bool {
    let without_scheme = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or("");
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let path_and_query = &without_scheme[authority.len()..];
    let lower = path_and_query.to_ascii_lowercase();
    lower.contains("subscribe")
        || lower.contains("/sub")
        || lower.contains("token=")
        || lower.contains("clash")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".txt")
}

fn derive_subscription_name(url: &str, fallback_index: usize) -> String {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or("");
    let host = without_scheme
        .split(['/', '?', '#', ':'])
        .next()
        .unwrap_or("")
        .trim();
    if host.is_empty() {
        format!("远程订阅-{fallback_index}")
    } else {
        format!("订阅 · {host}")
    }
}

pub fn find_latest_cfbak_in_data_dir() -> Option<PathBuf> {
    let dir = CoreFlowStore::default_data_dir();
    let entries = fs::read_dir(&dir).ok()?;
    let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("cfbak"))
        })
        .map(|p| {
            let mtime = fs::metadata(&p)
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            (mtime, p)
        })
        .collect();
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    candidates.into_iter().next().map(|(_, p)| p)
}
