use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use coreflow_adapter::{check_compatibility, is_node_compatible_with_core};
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
    apply_substore_pipeline, disambiguate_subscription_rule_providers, export_vps_server_config,
    extract_subscription_deep_link, parse_share_links_batch, parse_subscription_full,
    sanitize_log_line, sanitize_ruleset_stem, select_first_usable_node, to_share_link,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::bridge::{BridgeMessage, GuiCommand, IpcBridgeHandle};
use crate::i18n::{UiLang, engine_mode_label, import_mode_label, routing_mode_label, tr};
use crate::macos_integration;
use crate::qr;

mod subscriptions;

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
    pub pending_runtime_reload: bool,
    pub reload_in_flight: bool,
    pub bundle_gen: u64,
    pub daemon_acked_gen: Option<u64>,
    pub local_edits_made: bool,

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
        #[cfg_attr(target_os = "windows", allow(unused_mut))]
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
        coreflow_ir::i18n::set_message_lang_code(ui_lang.code());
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
            pending_runtime_reload: false,
            reload_in_flight: false,
            bundle_gen: 1,
            daemon_acked_gen: None,
            local_edits_made: false,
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
            pending_runtime_reload: false,
            reload_in_flight: false,
            bundle_gen: 1,
            daemon_acked_gen: None,
            local_edits_made: false,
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

    pub(crate) fn bump_bundle_gen(&mut self) -> u64 {
        self.bundle_gen = self.bundle_gen.wrapping_add(1);
        self.daemon_has_active_bundle = false;
        self.bundle_gen
    }

    pub fn first_blocking_error(&self) -> Option<String> {
        self.diagnostics
            .iter()
            .find(|d| d.severity == DiagnosticSeverity::Error)
            .map(|d| d.message.clone())
    }

    pub fn outbound_exists_in_bundle(&self, target: &OutboundTarget) -> bool {
        match target {
            OutboundTarget::DefaultOutbound | OutboundTarget::Direct | OutboundTarget::Block => {
                true
            }
            OutboundTarget::Node(nid) => self.bundle.nodes.iter().any(|n| n.id == *nid),
            OutboundTarget::Group(gid) => self.bundle.proxy_groups.iter().any(|g| g.id == *gid),
            OutboundTarget::Chain(cid) => self.bundle.chains.iter().any(|c| c.id == *cid),
        }
    }

    pub fn is_sub_disabled(&self, sub_id: Option<SubId>) -> bool {
        sub_id.is_some_and(|sid| {
            self.bundle
                .subscriptions
                .iter()
                .any(|s| s.id == sid && !s.enabled)
        })
    }

    pub fn is_node_in_disabled_sub(&self, node_id: NodeId) -> bool {
        if let Some(node) = self.bundle.nodes.iter().find(|n| n.id == node_id)
            && self.is_sub_disabled(node.source_sub_id)
        {
            return true;
        }
        self.bundle
            .subscriptions
            .iter()
            .any(|s| !s.enabled && s.node_ids.contains(&node_id))
    }

    pub fn is_group_in_disabled_sub(&self, group_id: GroupId) -> bool {
        if let Some(grp) = self.bundle.proxy_groups.iter().find(|g| g.id == group_id)
            && self.is_sub_disabled(grp.source_sub_id)
        {
            return true;
        }
        self.bundle
            .subscriptions
            .iter()
            .any(|s| !s.enabled && s.group_ids.contains(&group_id))
    }

    pub fn is_chain_disabled(&self, chain_id: ChainId) -> bool {
        let Some(chain) = self.bundle.chains.iter().find(|c| c.id == chain_id) else {
            return false;
        };
        if self.is_sub_disabled(chain.source_sub_id) {
            return true;
        }
        chain.effective_hop_targets().iter().any(|hop| match hop {
            OutboundTarget::Node(nid) => self.is_node_in_disabled_sub(*nid),
            OutboundTarget::Group(gid) => self.is_group_in_disabled_sub(*gid),
            _ => false,
        })
    }

    pub fn target_disabled_sub_error(&self, target: &OutboundTarget) -> Option<String> {
        let lang = self.ui_lang;
        match target {
            OutboundTarget::Node(nid) if self.is_node_in_disabled_sub(*nid) => {
                let name = self
                    .bundle
                    .nodes
                    .iter()
                    .find(|n| n.id == *nid)
                    .map(|n| n.name.as_str())
                    .unwrap_or("?");
                Some(match lang {
                    UiLang::ZhCn => format!(
                        "节点「{name}」所属订阅处于已禁用状态，请先在「机场订阅」开启该订阅后再选用"
                    ),
                    UiLang::EnUs => format!(
                        "Node '{name}' belongs to a disabled subscription; re-enable the subscription first"
                    ),
                })
            }
            OutboundTarget::Group(gid) if self.is_group_in_disabled_sub(*gid) => {
                let name = self
                    .bundle
                    .proxy_groups
                    .iter()
                    .find(|g| g.id == *gid)
                    .map(|g| g.name.as_str())
                    .unwrap_or("?");
                Some(match lang {
                    UiLang::ZhCn => format!(
                        "策略组「{name}」所属订阅处于已禁用状态，请先在「机场订阅」开启该订阅后再选用"
                    ),
                    UiLang::EnUs => format!(
                        "Group '{name}' belongs to a disabled subscription; re-enable the subscription first"
                    ),
                })
            }
            OutboundTarget::Chain(cid) if self.is_chain_disabled(*cid) => {
                let name = self
                    .bundle
                    .chains
                    .iter()
                    .find(|c| c.id == *cid)
                    .map(|c| c.name.as_str())
                    .unwrap_or("?");
                Some(match lang {
                    UiLang::ZhCn => format!(
                        "链式代理「{name}」所属或引用的订阅处于已禁用状态，请先开启对应订阅后再选用"
                    ),
                    UiLang::EnUs => format!(
                        "Chain '{name}' belongs to or references a disabled subscription; re-enable it first"
                    ),
                })
            }
            _ => None,
        }
    }

    pub fn group_active_matching_nodes(&self, grp: &ProxyGroup) -> Vec<NodeId> {
        if self.is_group_in_disabled_sub(grp.id) {
            return grp.resolve_matching_nodes(&self.bundle.nodes);
        }
        let disabled = self.bundle.disabled_subscription_ids();
        if disabled.is_empty() {
            grp.resolve_matching_nodes(&self.bundle.nodes)
        } else {
            let enabled_nodes: Vec<_> = self
                .bundle
                .nodes
                .iter()
                .filter(|n| !self.is_node_in_disabled_sub(n.id))
                .cloned()
                .collect();
            grp.resolve_matching_nodes(&enabled_nodes)
        }
    }

    pub fn effective_active_core(&self) -> CoreKind {
        if self.service_status.state == ProxyRunState::Running {
            self.service_status
                .active_core
                .unwrap_or(self.bundle.runtime.active_core)
        } else {
            self.bundle.runtime.active_core
        }
    }

    pub fn effective_engine_mode(&self) -> EngineMode {
        if self.service_status.state == ProxyRunState::Running {
            self.service_status
                .engine_mode
                .unwrap_or(self.bundle.runtime.engine_mode)
        } else {
            self.bundle.runtime.engine_mode
        }
    }

    pub fn effective_routing_mode(&self) -> RoutingMode {
        if self.service_status.state == ProxyRunState::Running {
            self.service_status
                .routing_mode
                .unwrap_or(self.bundle.runtime.routing_mode)
        } else {
            self.bundle.runtime.routing_mode
        }
    }

    pub fn effective_mixed_port(&self) -> u16 {
        if self.service_status.state == ProxyRunState::Running && self.service_status.mixed_port > 0
        {
            self.service_status.mixed_port
        } else {
            self.bundle.runtime.mixed_port
        }
    }

    pub fn effective_default_outbound(&self) -> OutboundTarget {
        if self.service_status.state == ProxyRunState::Running {
            self.service_status
                .default_outbound
                .clone()
                .unwrap_or_else(|| self.bundle.runtime.default_outbound.clone())
        } else {
            self.bundle.runtime.default_outbound.clone()
        }
    }

    /// Returns all valid selectable entries for `grp` in runtime evaluation order
    /// (`effective_ordered_entries` followed by any remaining regex / `include-all` node matches),
    /// excluding entities belonging to disabled subscriptions when `grp` itself is active.
    pub fn group_effective_candidates(&self, grp: &ProxyGroup) -> Vec<OutboundTarget> {
        let filter_disabled = !self.is_group_in_disabled_sub(grp.id);
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for entry in grp.effective_ordered_entries() {
            if !self.outbound_exists_in_bundle(&entry) {
                continue;
            }
            if filter_disabled && self.target_disabled_sub_error(&entry).is_some() {
                continue;
            }
            if seen.insert(entry.clone()) {
                out.push(entry);
            }
        }
        for nid in self.group_active_matching_nodes(grp) {
            let tgt = OutboundTarget::Node(nid);
            if seen.insert(tgt.clone()) {
                out.push(tgt);
            }
        }
        out
    }

    /// Resolves the immediate active member of a `ProxyGroup` (`selected` if valid, else first effective entry).
    pub fn resolve_group_active_target(&self, group_id: GroupId) -> Option<OutboundTarget> {
        let grp = self.bundle.proxy_groups.iter().find(|g| g.id == group_id)?;
        let cands = self.group_effective_candidates(grp);
        if let Some(sel) = &grp.selected
            && cands.contains(sel)
        {
            return Some(sel.clone());
        }
        cands.into_iter().next()
    }

    /// Follows nested `ProxyGroup` selections up to depth 8 to find the leaf `OutboundTarget` (e.g. `Node`).
    pub fn resolve_group_leaf_target(&self, group_id: GroupId) -> Option<OutboundTarget> {
        let mut cur = OutboundTarget::Group(group_id);
        let mut visited = HashSet::new();
        for _ in 0..8 {
            match cur {
                OutboundTarget::Group(gid) => {
                    if !visited.insert(gid) {
                        return None;
                    }
                    cur = self.resolve_group_active_target(gid)?;
                }
                other => return Some(other),
            }
        }
        Some(cur)
    }

    pub fn describe_target_short(&self, target: &OutboundTarget) -> String {
        let lang = self.ui_lang;
        match target {
            OutboundTarget::DefaultOutbound => tr(lang, "默认出口", "Default").to_string(),
            OutboundTarget::Direct => "DIRECT".to_string(),
            OutboundTarget::Block => "REJECT".to_string(),
            OutboundTarget::Node(id) => self
                .bundle
                .nodes
                .iter()
                .find(|n| n.id == *id)
                .map(|n| n.name.clone())
                .unwrap_or_else(|| tr(lang, "未知节点", "Missing Node").to_string()),
            OutboundTarget::Group(gid) => self
                .bundle
                .proxy_groups
                .iter()
                .find(|g| g.id == *gid)
                .map(|g| g.name.clone())
                .unwrap_or_else(|| tr(lang, "未知策略组", "Missing Group").to_string()),
            OutboundTarget::Chain(id) => self
                .bundle
                .chains
                .iter()
                .find(|c| c.id == *id)
                .map(|c| c.name.clone())
                .unwrap_or_else(|| tr(lang, "未知链路", "Missing Chain").to_string()),
        }
    }

    pub fn describe_target_with_resolution(&self, target: &OutboundTarget) -> String {
        let base = self.describe_target(target);
        if let OutboundTarget::Group(gid) = target
            && let Some(immediate) = self.resolve_group_active_target(*gid)
        {
            let imm_lbl = self.describe_target_short(&immediate);
            if let OutboundTarget::Group(nested_gid) = immediate
                && let Some(leaf) = self.resolve_group_leaf_target(nested_gid)
                && !matches!(leaf, OutboundTarget::Group(_))
            {
                let leaf_lbl = self.describe_target_short(&leaf);
                return format!("{base} → {imm_lbl} ({leaf_lbl})");
            }
            return format!("{base} → {imm_lbl}");
        }
        base
    }

    /// When `Running` and no reload is currently in flight, returns a bilingual warning if the
    /// daemon's actual running target/core/mode differs from `self.bundle.runtime` (e.g. blocked or failed reload).
    pub fn runtime_mismatch_banner(&self) -> Option<String> {
        if self.service_status.state != ProxyRunState::Running || self.reload_in_flight {
            return None;
        }
        let lang = self.ui_lang;
        let mut diffs = Vec::new();
        if let Some(ref actual_out) = self.service_status.default_outbound
            && *actual_out != self.bundle.runtime.default_outbound
        {
            let act_lbl = self.describe_target_short(actual_out);
            let cfg_lbl = self.describe_target_short(&self.bundle.runtime.default_outbound);
            diffs.push(match lang {
                UiLang::ZhCn => format!("出口实际运行「{act_lbl}」（待生效：{cfg_lbl}）"),
                UiLang::EnUs => format!("Exit running '{act_lbl}' (configured: '{cfg_lbl}')"),
            });
        }
        if let Some(actual_core) = self.service_status.active_core
            && actual_core != self.bundle.runtime.active_core
        {
            diffs.push(match lang {
                UiLang::ZhCn => format!(
                    "内核实际运行 {}（待生效：{}）",
                    actual_core.display_name(),
                    self.bundle.runtime.active_core.display_name()
                ),
                UiLang::EnUs => format!(
                    "Core running {} (configured: {})",
                    actual_core.display_name(),
                    self.bundle.runtime.active_core.display_name()
                ),
            });
        }
        if let Some(actual_mode) = self.service_status.routing_mode
            && actual_mode != self.bundle.runtime.routing_mode
        {
            diffs.push(match lang {
                UiLang::ZhCn => format!(
                    "路由模式实际运行「{}」（待生效：{}）",
                    routing_mode_label(lang, actual_mode),
                    routing_mode_label(lang, self.bundle.runtime.routing_mode)
                ),
                UiLang::EnUs => format!(
                    "Routing mode running '{}' (configured: '{}')",
                    routing_mode_label(lang, actual_mode),
                    routing_mode_label(lang, self.bundle.runtime.routing_mode)
                ),
            });
        }
        if let Some(actual_eng) = self.service_status.engine_mode
            && actual_eng != self.bundle.runtime.engine_mode
        {
            diffs.push(match lang {
                UiLang::ZhCn => format!(
                    "分流引擎实际运行「{}」（待生效：{}）",
                    engine_mode_label(lang, actual_eng),
                    engine_mode_label(lang, self.bundle.runtime.engine_mode)
                ),
                UiLang::EnUs => format!(
                    "Engine running '{}' (configured: '{}')",
                    engine_mode_label(lang, actual_eng),
                    engine_mode_label(lang, self.bundle.runtime.engine_mode)
                ),
            });
        }
        if diffs.is_empty() {
            None
        } else {
            Some(match lang {
                UiLang::ZhCn => format!(
                    "运行态未同步提醒：{}。请处理兼容性阻断项或重新应用配置。",
                    diffs.join("；")
                ),
                UiLang::EnUs => format!(
                    "Runtime out-of-sync: {}. Resolve blocking compatibility issues or re-apply config.",
                    diffs.join("; ")
                ),
            })
        }
    }

    fn reconcile_service_status(&mut self, st: ServiceStatus, applied_gen: Option<u64>) {
        let status_changed_for_tray = self.service_status.state != st.state
            || self.service_status.active_core != st.active_core
            || self.service_status.engine_mode != st.engine_mode
            || self.service_status.routing_mode != st.routing_mode
            || self.service_status.default_outbound != st.default_outbound
            || self.service_status.mixed_port != st.mixed_port
            || self.service_status.config_revision != st.config_revision;

        if let Some(bgen) = applied_gen {
            if st.state == ProxyRunState::Running {
                self.daemon_acked_gen = Some(bgen);
                self.daemon_has_active_bundle = self.daemon_acked_gen == Some(self.bundle_gen);
                if bgen == self.bundle_gen {
                    self.reload_in_flight = false;
                }
            } else {
                self.daemon_has_active_bundle = false;
                self.reload_in_flight = false;
            }
        } else if st.state == ProxyRunState::Stopped {
            self.daemon_acked_gen = None;
            self.daemon_has_active_bundle = false;
            self.pending_runtime_reload = false;
            self.reload_in_flight = false;
        }

        // When connecting to an already-running daemon before any local edits in this session,
        // synchronize in-memory runtime fields so UI controls reflect the live daemon immediately.
        if st.state == ProxyRunState::Running
            && !self.local_edits_made
            && self.daemon_acked_gen.is_none()
            && !self.reload_in_flight
        {
            let mut synced = false;
            if let Some(core) = st.active_core
                && self.bundle.runtime.active_core != core
            {
                self.bundle.runtime.active_core = core;
                synced = true;
            }
            if let Some(eng) = st.engine_mode
                && self.bundle.runtime.engine_mode != eng
            {
                self.bundle.runtime.engine_mode = eng;
                self.bundle.runtime.tun_enabled =
                    matches!(eng, EngineMode::UtunSplit | EngineMode::WinDivert);
                if matches!(eng, EngineMode::UtunSplit | EngineMode::WinDivert) {
                    self.unprivileged_mode_fallback = false;
                }
                synced = true;
            }
            if let Some(rm) = st.routing_mode
                && self.bundle.runtime.routing_mode != rm
            {
                self.bundle.runtime.routing_mode = rm;
                synced = true;
            }
            if st.mixed_port > 0 && self.bundle.runtime.mixed_port != st.mixed_port {
                self.bundle.runtime.mixed_port = st.mixed_port;
                synced = true;
            }
            if let Some(ref out) = st.default_outbound
                && self.outbound_exists_in_bundle(out)
                && &self.bundle.runtime.default_outbound != out
            {
                self.bundle.runtime.default_outbound = out.clone();
                synced = true;
            }
            if synced {
                self.recompute_compat();
            }
        }

        self.service_status = st;
        if status_changed_for_tray {
            self.tray_revision = self.tray_revision.wrapping_add(1);
        }

        // Flush any config change that occurred while the proxy was Starting or Reconciling!
        if self.service_status.state == ProxyRunState::Running && self.pending_runtime_reload {
            self.pending_runtime_reload = false;
            self.recompute_compat();
            if let Some(err) = self.first_blocking_error() {
                self.reload_in_flight = false;
                self.daemon_has_active_bundle = false;
                let lang = self.ui_lang;
                self.set_notice(
                    match lang {
                        UiLang::ZhCn => format!(
                            "启动期间排队的切换未能应用至运行中代理（兼容性阻断）：{err}"
                        ),
                        UiLang::EnUs => format!(
                            "Queued change could not be applied to running proxy (compatibility error): {err}"
                        ),
                    },
                    true,
                );
            } else if self.service_connected {
                let bundle_gen = self.bump_bundle_gen();
                self.reload_in_flight = true;
                self.bridge.send(GuiCommand::ReloadProxyImmediate {
                    bundle_gen,
                    bundle: Box::new(self.scrubbed_bundle()),
                });
            }
        }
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
                self.auto_refresh_cooldowns.get(&s.id).is_none_or(|last| {
                    now_inst.duration_since(*last) >= SUB_AUTO_REFRESH_RETRY_COOLDOWN
                })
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
                        tr(lang, "已关闭开机自动启动", "Disabled Launch at Login").to_string()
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
                self.daemon_acked_gen = None;
                self.pending_runtime_reload = false;
                self.reload_in_flight = false;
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
                self.reconcile_service_status(st, None);
            }
            BridgeMessage::ProxyConfigApplied { bundle_gen, status } => {
                self.reconcile_service_status(status, Some(bundle_gen));
            }
            BridgeMessage::ProxyConfigFailed { code, message } => {
                self.daemon_acked_gen = None;
                self.daemon_has_active_bundle = false;
                self.pending_runtime_reload = false;
                self.reload_in_flight = false;
                if self.service_status.state == ProxyRunState::Starting {
                    self.service_status.state = ProxyRunState::Stopped;
                }
                self.tray_revision = self.tray_revision.wrapping_add(1);
                let formatted = if code.is_empty() {
                    message
                } else {
                    format!("[{code}] {message}")
                };
                self.set_notice(formatted, true);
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
                let net_changed = !self.on_demand_initialized
                    || self.last_evaluated_net.as_ref() != Some(&net_key);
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
                            UiLang::ZhCn => {
                                format!("当前已是最新版本（v{}）", status.current_version)
                            }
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
                    self.reconcile_service_status(st, None);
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
        let is_eth = self.audit_snapshot.is_ethernet || (!is_wifi && cur_ssid.is_none() && has_lan);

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
                if self.service_status.state == ProxyRunState::Stopped && self.service_connected {
                    self.recompute_compat();
                    if !coreflow_adapter::has_blocking_errors(&self.diagnostics) {
                        self.service_status.state = ProxyRunState::Starting;
                        self.tray_revision = self.tray_revision.wrapping_add(1);
                        let bundle_gen = self.bump_bundle_gen();
                        self.reload_in_flight = true;
                        self.bridge.send(GuiCommand::StartProxy {
                            bundle_gen,
                            bundle: Box::new(self.scrubbed_bundle()),
                        });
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
                if self.service_status.state == ProxyRunState::Stopped {
                    return;
                }
                if self.service_connected {
                    self.daemon_has_active_bundle = false;
                    self.daemon_acked_gen = None;
                    self.pending_runtime_reload = false;
                    self.reload_in_flight = false;
                    self.service_status.state = ProxyRunState::Stopping;
                    self.tray_revision = self.tray_revision.wrapping_add(1);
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
        coreflow_ir::i18n::set_message_lang_code(lang.code());
        self.bridge
            .send(GuiCommand::SetMessageLanguage(lang.code().to_string()));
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
                tr(lang, "已恢复显示程序坞 Dock 图标", "Dock icon restored")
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
            self.daemon_acked_gen = None;
            self.pending_runtime_reload = false;
            self.reload_in_flight = false;
            self.service_status.state = ProxyRunState::Stopping;
            self.tray_revision = self.tray_revision.wrapping_add(1);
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
            let service_is_privileged = self.capabilities.as_ref().is_some_and(|c| c.is_privileged);
            if matches!(
                self.bundle.runtime.engine_mode,
                EngineMode::UtunSplit | EngineMode::WinDivert
            ) && self.service_connected
                && !service_is_privileged
            {
                self.desired_privileged_mode = Some(self.bundle.runtime.engine_mode);
                self.unprivileged_mode_fallback = true;
                self.set_notice(
                    tr(
                        lang,
                        "当前守护服务未获管理员权限，无法以 TUN 模式启动；请先点击「一键授权启用 TUN 服务」或切换为系统代理。",
                        "Daemon is unprivileged and cannot start TUN mode; authorize the TUN service or switch to System Proxy.",
                    ),
                    true,
                );
                return;
            }
            self.recompute_compat();
            let default_disabled_err = if self.bundle.runtime.routing_mode != RoutingMode::Direct
                && !self.bundle.runtime.app_whitelist_only
            {
                self.target_disabled_sub_error(&self.bundle.runtime.default_outbound)
            } else {
                None
            };
            if let Some(err) = default_disabled_err.or_else(|| self.first_blocking_error()) {
                self.set_notice(
                    match lang {
                        UiLang::ZhCn => {
                            format!("存在阻断级内核或订阅状态告警，无法启动代理：{err}")
                        }
                        UiLang::EnUs => {
                            format!("Cannot start proxy due to blocking error: {err}")
                        }
                    },
                    true,
                );
                return;
            }
            self.pending_runtime_reload = false;
            self.service_status.state = ProxyRunState::Starting;
            self.tray_revision = self.tray_revision.wrapping_add(1);
            let bundle_gen = self.bump_bundle_gen();
            self.reload_in_flight = true;
            self.bridge.send(GuiCommand::StartProxy {
                bundle_gen,
                bundle: Box::new(self.scrubbed_bundle()),
            });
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
        self.local_edits_made = true;
        self.bundle.runtime.routing_mode = mode;
        self.persist_runtime();
        self.recompute_compat();
        let lbl = routing_mode_label(self.ui_lang, mode);
        if self.service_status.state != ProxyRunState::Stopped
            && let Some(err) = self.first_blocking_error()
        {
            self.daemon_has_active_bundle = false;
            self.reload_in_flight = false;
            self.set_notice(
                match self.ui_lang {
                    UiLang::ZhCn => format!(
                        "路由模式「{lbl}」已保存，但运行中代理无法热切换（兼容性阻断）：{err}"
                    ),
                    UiLang::EnUs => format!(
                        "Saved routing mode '{lbl}', but running proxy could not switch (compatibility error): {err}"
                    ),
                },
                true,
            );
            return;
        }
        self.reload_immediately_if_running();
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("已切换路由模式为：{lbl}"),
                UiLang::EnUs => format!("Switched routing mode to: {lbl}"),
            },
            false,
        );
    }

    pub fn set_active_core(&mut self, core: CoreKind) {
        self.local_edits_made = true;
        self.bundle.runtime.active_core = core;
        self.persist_runtime();
        self.recompute_compat();
        if self.service_status.state != ProxyRunState::Stopped
            && let Some(err) = self.first_blocking_error()
        {
            self.daemon_has_active_bundle = false;
            self.reload_in_flight = false;
            self.set_notice(
                match self.ui_lang {
                    UiLang::ZhCn => format!(
                        "目标内核 {} 与当前出站配置不兼容，运行中代理未切换：{err}",
                        core.display_name()
                    ),
                    UiLang::EnUs => format!(
                        "Running proxy could not switch to {} due to compatibility error: {err}",
                        core.display_name()
                    ),
                },
                true,
            );
            return;
        }
        self.reload_if_running();
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("已切换默认内核为 {}。", core.display_name()),
                UiLang::EnUs => format!("Switched active core to {}.", core.display_name()),
            },
            false,
        );
    }

    /// Whether an interception engine can be offered on this platform / daemon. The Network
    /// Extension backend only exists when a signed extension is installed (macOS), and the
    /// Wintun-based `WinDivert` mode only on Windows.
    pub fn engine_mode_available(&self, mode: EngineMode) -> bool {
        match mode {
            EngineMode::SystemProxy | EngineMode::UtunSplit => true,
            EngineMode::WinDivert => cfg!(target_os = "windows"),
            EngineMode::NeAppProxy => {
                cfg!(target_os = "macos")
                    && self
                        .capabilities
                        .as_ref()
                        .is_some_and(|caps| caps.ne_extension_available)
            }
        }
    }

    pub fn set_engine_mode(&mut self, mode: EngineMode) {
        if !self.engine_mode_available(mode) {
            self.set_notice(
                tr(
                    self.ui_lang,
                    "当前平台或守护服务不支持该分流引擎（Network Extension 需要已签名并安装的系统扩展）",
                    "This interception engine is not available here (Network Extension requires a signed, installed system extension)",
                ),
                true,
            );
            return;
        }
        let service_is_privileged = self.capabilities.as_ref().is_some_and(|c| c.is_privileged);
        if matches!(mode, EngineMode::UtunSplit | EngineMode::WinDivert)
            && self.service_connected
            && !service_is_privileged
        {
            // Reject BEFORE mutating engine_mode or stopping an active SystemProxy session!
            self.desired_privileged_mode = Some(mode);
            self.unprivileged_mode_fallback = true;
            self.set_notice(
                tr(
                    self.ui_lang,
                    "当前守护服务运行在免提权用户模式，无法直接启用 TUN 虚拟网卡分流（未中断当前连接）；请先点击「一键授权启用 TUN 服务」完成系统授权。",
                    "Daemon is running without root/admin privileges and cannot enable TUN split routing (kept current proxy active); click 'Authorize TUN Service' first.",
                ),
                true,
            );
            return;
        }
        self.local_edits_made = true;
        self.unprivileged_mode_fallback = false;
        self.desired_privileged_mode = None;
        self.bundle.runtime.engine_mode = mode;
        self.bundle.runtime.tun_enabled =
            matches!(mode, EngineMode::UtunSplit | EngineMode::WinDivert);
        self.persist_runtime();
        self.recompute_compat();
        let lbl = engine_mode_label(self.ui_lang, mode);
        if self.service_status.state != ProxyRunState::Stopped
            && let Some(err) = self.first_blocking_error()
        {
            self.daemon_has_active_bundle = false;
            self.reload_in_flight = false;
            self.set_notice(
                match self.ui_lang {
                    UiLang::ZhCn => format!(
                        "分流引擎已设为「{lbl}」，但运行中代理无法热切换（兼容性阻断）：{err}"
                    ),
                    UiLang::EnUs => format!(
                        "Saved engine mode '{lbl}', but running proxy could not switch (compatibility error): {err}"
                    ),
                },
                true,
            );
            return;
        }
        self.reload_if_running();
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
            self.effective_mixed_port()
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
        self.bridge
            .send(GuiCommand::MitmCaptureToggle { enabled: next });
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

        let was_direct = matches!(self.bundle.runtime.default_outbound, OutboundTarget::Direct);

        if let Ok(mut parsed) = parse_subscription_full(trimmed, "独立节点", None)
            && (!parsed.nodes.is_empty() || !parsed.chains.is_empty())
        {
            let added = parsed.nodes.len();
            let mut runtime_dirty = false;
            if was_direct
                && let Some(def_tgt) = parsed
                    .default_target
                    .clone()
                    .or_else(|| select_first_usable_node(&parsed.nodes))
            {
                self.bundle.runtime.default_outbound = def_tgt;
                runtime_dirty = true;
            }
            disambiguate_subscription_rule_providers(
                Uuid::now_v7(),
                &mut parsed.rule_providers,
                &mut parsed.traffic_rules,
                &self.bundle.rule_providers,
            );

            let nodes_bg = parsed.nodes.clone();
            self.bundle.nodes.extend(parsed.nodes);

            let added_chains = parsed.chains.len();
            let chains_bg = parsed.chains.clone();
            self.bundle.chains.extend(parsed.chains);

            let added_groups = parsed.proxy_groups.len();
            let groups_bg = parsed.proxy_groups.clone();
            self.bundle.proxy_groups.extend(parsed.proxy_groups);

            let new_provs: Vec<_> = parsed
                .rule_providers
                .into_iter()
                .filter(|prov| {
                    !self
                        .bundle
                        .rule_providers
                        .iter()
                        .any(|p| p.name == prov.name)
                })
                .collect();
            let provs_bg = new_provs.clone();
            if !new_provs.is_empty() {
                self.bundle.rule_providers.extend(new_provs);
            }

            let added_rules = parsed.traffic_rules.len();
            let base_prio = self
                .bundle
                .traffic_rules
                .iter()
                .map(|r| r.priority)
                .max()
                .unwrap_or(0)
                + 10;
            for (idx, r) in parsed.traffic_rules.iter_mut().enumerate() {
                r.priority = base_prio + (idx as i32) * 10;
            }
            let rules_bg = parsed.traffic_rules.clone();
            self.bundle.traffic_rules.extend(parsed.traffic_rules);

            let rt_bg = runtime_dirty.then(|| self.bundle.runtime.clone());
            self.enqueue_db_write(move |db| {
                if !nodes_bg.is_empty() {
                    db.upsert_nodes_batch(&nodes_bg)?;
                }
                for ch in &chains_bg {
                    db.upsert_chain(ch)?;
                }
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
            if added_groups > 0 || added_rules > 0 || added_chains > 0 {
                self.set_notice(
                    match lang {
                        UiLang::ZhCn => format!(
                            "成功无损导入 {added} 个节点、{added_groups} 个策略组、{added_chains} 条链路与 {added_rules} 条分流规则。"
                        ),
                        UiLang::EnUs => format!(
                            "Imported {added} nodes, {added_groups} groups, {added_chains} chains, and {added_rules} routing rules."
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
            if was_direct && let Some(def_tgt) = select_first_usable_node(&valid_nodes) {
                self.bundle.runtime.default_outbound = def_tgt;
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

    // ---- Policy Groups ----

    pub fn toggle_group_member_draft(&mut self, node_id: NodeId) {
        if let Some(pos) = self
            .selected_group_members
            .iter()
            .position(|id| *id == node_id)
        {
            self.selected_group_members.remove(pos);
        } else {
            self.selected_group_members.push(node_id);
        }
    }

    pub fn select_all_filtered_group_members(&mut self) {
        self.selected_group_members = self
            .bundle
            .nodes
            .iter()
            .filter(|n| !self.is_node_in_disabled_sub(n.id))
            .map(|n| n.id)
            .collect();
    }

    pub fn select_filtered_group_members(&mut self, filter_re: &str, exclude_re: &str) {
        let f_trim = filter_re.trim();
        let e_trim = exclude_re.trim();
        if f_trim.is_empty() && e_trim.is_empty() {
            self.select_all_filtered_group_members();
            return;
        }
        if let Err(msg) = Self::validate_group_regex_pair(f_trim, e_trim, self.ui_lang) {
            self.set_notice(msg, true);
            return;
        }
        if let Ok(mut preview) = self.draft_group_preview.lock() {
            preview.include_all_nodes = true;
            preview.filter_regex = (!f_trim.is_empty()).then(|| f_trim.to_string());
            preview.exclude_regex = (!e_trim.is_empty()).then(|| e_trim.to_string());
            let active_nodes: Vec<_> = self
                .bundle
                .nodes
                .iter()
                .filter(|n| !self.is_node_in_disabled_sub(n.id))
                .cloned()
                .collect();
            self.selected_group_members = preview.resolve_matching_nodes(&active_nodes);
        }
    }

    /// Evaluates dynamic regex matching using `self.draft_group_preview`'s internal `CachedRegexSlot`
    /// so `RegexBuilder` is compiled only when input strings actually change (never per render frame).
    pub fn preview_group_regex_matches(&self, filter_re: &str, exclude_re: &str) -> Vec<NodeId> {
        let f_trim = filter_re.trim();
        let e_trim = exclude_re.trim();
        let active_nodes: Vec<_> = self
            .bundle
            .nodes
            .iter()
            .filter(|n| !self.is_node_in_disabled_sub(n.id))
            .cloned()
            .collect();
        if f_trim.is_empty() && e_trim.is_empty() {
            return active_nodes.into_iter().map(|n| n.id).collect();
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
        preview.resolve_matching_nodes(&active_nodes)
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

    pub fn validate_group_regex_pair(
        filter_re: &str,
        exclude_re: &str,
        lang: UiLang,
    ) -> Result<(), String> {
        let f_trim = filter_re.trim();
        let e_trim = exclude_re.trim();
        if f_trim.is_empty() && e_trim.is_empty() {
            return Ok(());
        }
        let pipe = SubStorePipeline {
            enabled: true,
            include_regex: f_trim.to_string(),
            exclude_regex: e_trim.to_string(),
            ..SubStorePipeline::default()
        };
        pipe.validate_regexes().map_err(|err| match lang {
            UiLang::ZhCn => format!(
                "策略组正则语法无效（不支持 (?!) / (?=) 环视语法，请改用「排除正则」）：{err}"
            ),
            UiLang::EnUs => format!(
                "Invalid group regex (look-around assertions like (?!) are unsupported; use Exclude Regex): {err}"
            ),
        })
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
        if let Err(msg) = Self::validate_group_regex_pair(filter_clean, exclude_clean, lang) {
            self.set_notice(msg, true);
            return false;
        }
        let existing_chains_nonempty = self
            .editing_group_id
            .and_then(|eid| self.bundle.proxy_groups.iter().find(|g| g.id == eid))
            .is_some_and(|g| !g.chains.is_empty());
        if self.selected_group_members.is_empty()
            && self.selected_group_subgroups.is_empty()
            && !existing_chains_nonempty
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
                group.chains = old.chains.clone();
                group.ordered_entries = old.ordered_entries.clone();
                group.source_sub_id = old.source_sub_id;
                group.smart_collect_data = old.smart_collect_data;
                group.smart_policy_priority = old.smart_policy_priority.clone();
                if group.kind == ProxyGroupKind::Smart && old.kind == ProxyGroupKind::Smart {
                    group.smart_lightgbm = old.smart_lightgbm;
                }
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
        group.ordered_entries = group.effective_ordered_entries();

        // Clear stale `selected` if group kind is no longer `Select` or selected member was removed!
        if group.kind != ProxyGroupKind::Select {
            group.selected = None;
        } else if let Some(ref sel) = group.selected {
            let valid_in_ordered = group.ordered_entries.contains(sel);
            let valid_in_dynamic = match sel {
                OutboundTarget::Node(nid) => group
                    .resolve_matching_nodes(&self.bundle.nodes)
                    .contains(nid),
                _ => false,
            };
            if !valid_in_ordered && !valid_in_dynamic {
                group.selected = None;
            }
        }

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
        if let Some(chain) = self
            .bundle
            .chains
            .iter()
            .find(|c| c.referenced_group_ids().contains(&group_id))
        {
            let cname = chain.name.clone();
            self.set_notice(
                match self.ui_lang {
                    UiLang::ZhCn => {
                        format!("无法删除：策略组正被链式代理「{cname}」引用，请先修改或删除该链路")
                    }
                    UiLang::EnUs => {
                        format!("Cannot delete: group is referenced by chain '{cname}'")
                    }
                },
                true,
            );
            return;
        }
        if self.editing_group_id == Some(group_id) {
            self.cancel_edit_proxy_group();
        }
        self.bundle.proxy_groups.retain(|g| g.id != group_id);
        self.selected_group_subgroups.retain(|id| *id != group_id);
        for grp in &mut self.bundle.proxy_groups {
            grp.sub_groups.retain(|sg| *sg != group_id);
            grp.ordered_entries
                .retain(|e| *e != OutboundTarget::Group(group_id));
            if grp.selected == Some(OutboundTarget::Group(group_id)) {
                grp.selected = None;
            }
        }
        let mut scrubbed_dialer_nodes = Vec::new();
        for node in &mut self.bundle.nodes {
            if node.dial_opts.dialer == Some(OutboundTarget::Group(group_id)) {
                node.dial_opts.dialer = None;
                scrubbed_dialer_nodes.push(node.clone());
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
        self.enqueue_db_write(move |db| {
            if !scrubbed_dialer_nodes.is_empty() {
                db.upsert_nodes_batch(&scrubbed_dialer_nodes)?;
            }
            db.delete_proxy_group(group_id)
        });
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
        if let Some(chain) = self
            .bundle
            .chains
            .iter()
            .find(|c| c.contains_node(&node_id))
        {
            let cname = chain.name.clone();
            self.set_notice(
                match self.ui_lang {
                    UiLang::ZhCn => {
                        format!("无法删除：节点正被链式代理「{cname}」引用，请先修改或删除该链路")
                    }
                    UiLang::EnUs => format!("Cannot delete: node is referenced by chain '{cname}'"),
                },
                true,
            );
            return;
        }

        self.bundle.nodes.retain(|n| n.id != node_id);
        let mut scrubbed_dialer_nodes = Vec::new();
        for n in &mut self.bundle.nodes {
            if n.dial_opts.dialer == Some(OutboundTarget::Node(node_id)) {
                n.dial_opts.dialer = None;
                scrubbed_dialer_nodes.push(n.clone());
            }
        }
        if self.bundle.runtime.default_outbound == OutboundTarget::Node(node_id) {
            self.bundle.runtime.default_outbound = OutboundTarget::Direct;
        }
        for grp in &mut self.bundle.proxy_groups {
            grp.members.retain(|m| *m != node_id);
            grp.ordered_entries
                .retain(|e| *e != OutboundTarget::Node(node_id));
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
        self.enqueue_db_write(move |db| {
            if !scrubbed_dialer_nodes.is_empty() {
                db.upsert_nodes_batch(&scrubbed_dialer_nodes)?;
            }
            db.delete_node(node_id)
        });
        self.cleanup_stale_group_filter();
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(tr(self.ui_lang, "已删除节点。", "Deleted node."), false);
    }

    pub fn set_default_outbound(&mut self, target: OutboundTarget) {
        if let Some(disabled_err) = self.target_disabled_sub_error(&target) {
            self.set_notice(disabled_err, true);
            return;
        }
        if self.bundle.runtime.default_outbound == target {
            return;
        }
        self.local_edits_made = true;
        self.bundle.runtime.default_outbound = target.clone();
        self.persist_runtime();
        self.recompute_compat();
        let target_label = self.describe_target(&target);
        if self.service_status.state != ProxyRunState::Stopped
            && let Some(err) = self
                .check_target_compat_error(&target)
                .or_else(|| self.first_blocking_error())
        {
            self.daemon_has_active_bundle = false;
            self.reload_in_flight = false;
            self.set_notice(
                match self.ui_lang {
                    UiLang::ZhCn => format!(
                        "已选定「{target_label}」，但运行中代理无法切换至该出口（兼容性阻断）：{err}"
                    ),
                    UiLang::EnUs => format!(
                        "Selected '{target_label}', but running proxy could not switch (compatibility error): {err}"
                    ),
                },
                true,
            );
            return;
        }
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

    pub fn check_target_compat_error(&self, target: &OutboundTarget) -> Option<String> {
        if let Some(disabled_err) = self.target_disabled_sub_error(target) {
            return Some(disabled_err);
        }
        let active_core = self.effective_active_core();
        let lang = self.ui_lang;
        match target {
            OutboundTarget::Node(nid) => {
                let node = self.bundle.nodes.iter().find(|n| n.id == *nid)?;
                if !is_node_compatible_with_core(node, active_core) {
                    Some(match lang {
                        UiLang::ZhCn => format!(
                            "节点「{}」({}) 不受当前内核 {} 支持",
                            node.name,
                            node.protocol_kind().display_name(),
                            active_core.display_name()
                        ),
                        UiLang::EnUs => format!(
                            "Node '{}' ({}) is not supported by {}",
                            node.name,
                            node.protocol_kind().display_name(),
                            active_core.display_name()
                        ),
                    })
                } else {
                    None
                }
            }
            OutboundTarget::Chain(cid) => {
                let chain = self.bundle.chains.iter().find(|c| c.id == *cid)?;
                for nid in chain.referenced_node_ids() {
                    if let Some(node) = self.bundle.nodes.iter().find(|n| n.id == nid)
                        && !is_node_compatible_with_core(node, active_core)
                    {
                        return Some(match lang {
                            UiLang::ZhCn => format!(
                                "链式代理「{}」中的节点「{}」({}) 不受当前内核 {} 支持",
                                chain.name,
                                node.name,
                                node.protocol_kind().display_name(),
                                active_core.display_name()
                            ),
                            UiLang::EnUs => format!(
                                "Chain '{}' hop '{}' ({}) is not supported by {}",
                                chain.name,
                                node.name,
                                node.protocol_kind().display_name(),
                                active_core.display_name()
                            ),
                        });
                    }
                }
                None
            }
            _ => None,
        }
    }

    pub fn select_group_member(&mut self, group_id: GroupId, target: OutboundTarget) {
        if let Some(disabled_err) = self.target_disabled_sub_error(&OutboundTarget::Group(group_id))
        {
            self.set_notice(disabled_err, true);
            return;
        }
        if let Some(disabled_err) = self.target_disabled_sub_error(&target) {
            self.set_notice(disabled_err, true);
            return;
        }
        self.local_edits_made = true;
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
        self.recompute_compat();

        let target_label = self.describe_target(&target);
        if let Some(err) = self
            .check_target_compat_error(&target)
            .or_else(|| self.first_blocking_error())
        {
            self.daemon_has_active_bundle = false;
            self.reload_in_flight = false;
            let msg = if self.service_status.state != ProxyRunState::Stopped {
                match self.ui_lang {
                    UiLang::ZhCn => format!(
                        "策略组「{group_name}」无法热切换至「{target_label}」（运行中代理保持原节点）：{err}"
                    ),
                    UiLang::EnUs => format!(
                        "Group '{group_name}' could not switch live to '{target_label}': {err}"
                    ),
                }
            } else {
                match self.ui_lang {
                    UiLang::ZhCn => {
                        format!("已记录选择「{target_label}」，但存在内核兼容性阻断：{err}")
                    }
                    UiLang::EnUs => {
                        format!("Selected '{target_label}', but compatibility check failed: {err}")
                    }
                }
            };
            self.set_notice(msg, true);
            return;
        }

        if matches!(
            self.service_status.state,
            ProxyRunState::Starting | ProxyRunState::Reconciling
        ) {
            self.pending_runtime_reload = true;
            self.daemon_has_active_bundle = false;
        } else if self.service_status.state == ProxyRunState::Running && self.service_connected {
            let fallback = Box::new(self.scrubbed_bundle());
            let opt_bundle = (!self.daemon_has_active_bundle).then(|| fallback.clone());
            let bundle_gen = self.bump_bundle_gen();
            self.reload_in_flight = true;
            self.bridge.send(GuiCommand::SelectProxyGroup {
                bundle_gen,
                group_id,
                target,
                bundle: opt_bundle,
                fallback_bundle: fallback,
            });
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

    fn default_outbound_disabled_block(&self) -> bool {
        self.bundle.runtime.routing_mode != RoutingMode::Direct
            && !self.bundle.runtime.app_whitelist_only
            && self
                .target_disabled_sub_error(&self.bundle.runtime.default_outbound)
                .is_some()
    }

    pub fn reload_if_running(&mut self) {
        if matches!(
            self.service_status.state,
            ProxyRunState::Starting | ProxyRunState::Reconciling
        ) {
            self.pending_runtime_reload = true;
            self.daemon_has_active_bundle = false;
            return;
        }
        if self.service_status.state == ProxyRunState::Running {
            if coreflow_adapter::has_blocking_errors(&self.diagnostics)
                || self.default_outbound_disabled_block()
            {
                self.daemon_has_active_bundle = false;
                self.reload_in_flight = false;
                return;
            }
            let bundle_gen = self.bump_bundle_gen();
            self.reload_in_flight = true;
            self.bridge.send(GuiCommand::ReloadProxy {
                bundle_gen,
                bundle: Box::new(self.scrubbed_bundle()),
            });
        }
    }

    pub fn reload_immediately_if_running(&mut self) {
        if matches!(
            self.service_status.state,
            ProxyRunState::Starting | ProxyRunState::Reconciling
        ) {
            self.pending_runtime_reload = true;
            self.daemon_has_active_bundle = false;
            return;
        }
        if self.service_status.state == ProxyRunState::Running {
            if coreflow_adapter::has_blocking_errors(&self.diagnostics)
                || self.default_outbound_disabled_block()
            {
                self.daemon_has_active_bundle = false;
                self.reload_in_flight = false;
                return;
            }
            let bundle_gen = self.bump_bundle_gen();
            self.reload_in_flight = true;
            self.bridge.send(GuiCommand::ReloadProxyImmediate {
                bundle_gen,
                bundle: Box::new(self.scrubbed_bundle()),
            });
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
                tr(
                    self.ui_lang,
                    "没有可测速的节点",
                    "No nodes selected for probing",
                ),
                true,
            );
            return;
        }
        let count = node_ids.len();
        let wanted: HashSet<NodeId> = node_ids.iter().copied().collect();
        let tcping_targets: Vec<_> = self
            .bundle
            .nodes
            .iter()
            .filter(|n| wanted.contains(&n.id) && coreflow_adapter::node_supports_tcping(n))
            .map(|n| (n.id, n.server.clone(), n.port))
            .collect();
        let opt_bundle = (!self.daemon_has_active_bundle).then(|| Box::new(self.scrubbed_bundle()));
        self.bridge.send(GuiCommand::ProbeUrlTest {
            bundle: opt_bundle,
            node_ids,
            chain_ids: Vec::new(),
            tcping_targets,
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
                tr(
                    self.ui_lang,
                    "暂无可测速的链式代理",
                    "No proxy chains to probe",
                ),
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
            tcping_targets: Vec::new(),
            test_url: "https://www.gstatic.com/generate_204".to_string(),
        });
        self.set_notice(
            match self.ui_lang {
                UiLang::ZhCn => format!("正在对 {count} 条多跳链路执行端到端延迟测速..."),
                UiLang::EnUs => {
                    format!("Probing end-to-end HTTP 204 latency for {count} chains...")
                }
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
        let mut groups_dirty = false;
        for grp in &mut self.bundle.proxy_groups {
            let prev_len = grp.chains.len();
            let prev_ord = grp.ordered_entries.len();
            let prev_sel = grp.selected.clone();
            grp.chains.retain(|cid| *cid != chain_id);
            grp.ordered_entries
                .retain(|e| *e != OutboundTarget::Chain(chain_id));
            if grp.selected == Some(OutboundTarget::Chain(chain_id)) {
                grp.selected = None;
            }
            if grp.chains.len() != prev_len
                || grp.ordered_entries.len() != prev_ord
                || grp.selected != prev_sel
            {
                groups_dirty = true;
            }
        }
        let mut scrubbed_dialer_nodes = Vec::new();
        for node in &mut self.bundle.nodes {
            if node.dial_opts.dialer == Some(OutboundTarget::Chain(chain_id)) {
                node.dial_opts.dialer = None;
                scrubbed_dialer_nodes.push(node.clone());
            }
        }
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
        let groups_bg = groups_dirty.then(|| self.bundle.proxy_groups.clone());
        self.enqueue_db_write(move |db| {
            if !scrubbed_dialer_nodes.is_empty() {
                db.upsert_nodes_batch(&scrubbed_dialer_nodes)?;
            }
            if let Some(grps) = groups_bg {
                db.upsert_proxy_groups_batch(&grps)?;
            }
            db.delete_chain(chain_id)
        });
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
        rule.priority = self
            .bundle
            .app_rules
            .iter()
            .map(|r| r.priority)
            .max()
            .unwrap_or(0)
            + 10;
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
            TrafficRuleKind::IpCidr
                | TrafficRuleKind::IpSuffix
                | TrafficRuleKind::GeoIp
                | TrafficRuleKind::IpAsn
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
            rule.priority = self
                .bundle
                .traffic_rules
                .iter()
                .map(|r| r.priority)
                .max()
                .unwrap_or(0)
                + 10;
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
        let behavior = if name.contains("ip") {
            "ipcidr"
        } else {
            "domain"
        };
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
        if let Some(p) = self
            .bundle
            .rule_providers
            .iter_mut()
            .find(|p| p.name == name)
        {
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
                    self.audit_snapshot.current_ssid.clone().unwrap_or_default()
                } else {
                    typed.to_string()
                };
                if ssid.trim().is_empty() {
                    self.set_notice(
                        tr(
                            lang,
                            "请输入目标 Wi-Fi SSID 名称",
                            "Please enter a target Wi-Fi SSID",
                        ),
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
        let name = format!(
            "{} → {}",
            net_type.summary(),
            self.draft_ondemand_action.summary()
        );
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

    pub fn toggle_fake_ip(&mut self, fake_ip_v4_raw: &str) {
        self.bundle.runtime.dns.enable_fake_ip = !self.bundle.runtime.dns.enable_fake_ip;
        let trimmed = fake_ip_v4_raw.trim();
        if !trimmed.is_empty() {
            self.bundle.runtime.dns.fake_ip_v4_range = trimmed.to_string();
        }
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

        let prev_dom = self.bundle.runtime.dns.domestic_dns.clone();
        self.bundle.runtime.mixed_port = port;
        self.bundle.runtime.control_api_port = ctrl_port;
        self.bundle.runtime.dns.domestic_dns = dom.to_string();
        self.bundle.runtime.dns.remote_dns = rem.to_string();
        let mut updated_cn_policy = false;
        for (expr, dns_srv) in &mut self.bundle.runtime.dns.nameserver_policy {
            if expr.trim().eq_ignore_ascii_case("geosite:cn,private") || *dns_srv == prev_dom {
                *dns_srv = dom.to_string();
                updated_cn_policy = true;
            }
        }
        if !updated_cn_policy {
            self.bundle
                .runtime
                .dns
                .nameserver_policy
                .push(("geosite:cn,private".to_string(), dom.to_string()));
        }
        if !fake_ip_v4_raw.trim().is_empty() {
            self.bundle.runtime.dns.fake_ip_v4_range = fake_ip_v4_raw.trim().to_string();
        }
        let bypass: Vec<String> = system_proxy_bypass_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        self.bundle.runtime.system_proxy_bypass = bypass;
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

    pub fn validate_and_stage_override_inputs(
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
        self.bundle.runtime.config_override.json_patch = jp.to_string();
        self.bundle.runtime.config_override.yaml_append = ym.to_string();
        self.bundle.runtime.config_override.js_script = js_script.trim().to_string();
        if !ntp_server.trim().is_empty() {
            self.bundle.runtime.config_override.ntp_server = ntp_server.trim().to_string();
        }
        true
    }

    pub fn toggle_config_override_enabled(
        &mut self,
        json_patch: &str,
        yaml_append: &str,
        js_script: &str,
        ntp_server: &str,
    ) {
        let next = !self.bundle.runtime.config_override.enabled;
        if next
            && !self.validate_and_stage_override_inputs(
                json_patch,
                yaml_append,
                js_script,
                ntp_server,
            )
        {
            return;
        }
        if !next {
            let _ = self.validate_and_stage_override_inputs(
                json_patch,
                yaml_append,
                js_script,
                ntp_server,
            );
        }
        self.bundle.runtime.config_override.enabled = next;
        self.persist_runtime();
        self.reload_if_running();
    }

    pub fn toggle_js_override_enabled(
        &mut self,
        json_patch: &str,
        yaml_append: &str,
        js_script: &str,
        ntp_server: &str,
    ) {
        let next = !self.bundle.runtime.config_override.js_enabled;
        if next
            && !self.validate_and_stage_override_inputs(
                json_patch,
                yaml_append,
                js_script,
                ntp_server,
            )
        {
            return;
        }
        if !next {
            let _ = self.validate_and_stage_override_inputs(
                json_patch,
                yaml_append,
                js_script,
                ntp_server,
            );
        }
        self.bundle.runtime.config_override.js_enabled = next;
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
                    format!(
                        "Downloading and verifying official {} release...",
                        kind.display_name()
                    )
                }
            },
            false,
        );
    }

    pub fn trigger_privileged_daemon_setup(&mut self, install: bool) {
        self.bridge
            .send(GuiCommand::SetupPrivilegedDaemon { install });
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
        if !self.ensure_writable_db() {
            return false;
        }
        if !self.validate_and_stage_override_inputs(json_patch, yaml_append, js_script, ntp_server)
        {
            return false;
        }
        self.persist_runtime();
        self.reload_if_running();
        let has_struct = (!self.bundle.runtime.config_override.json_patch.is_empty()
            || !self.bundle.runtime.config_override.yaml_append.is_empty())
            && !self.bundle.runtime.config_override.enabled;
        let has_js = !self.bundle.runtime.config_override.js_script.is_empty()
            && !self.bundle.runtime.config_override.js_enabled;
        if has_struct || has_js {
            self.set_notice(
                tr(
                    lang,
                    "已保存配置覆写片段（提示：对应的覆写开关当前处于关闭状态，开启开关后生效）",
                    "Saved configuration overrides (note: enable the corresponding override switch to activate)",
                ),
                false,
            );
        } else {
            self.set_notice(
                tr(lang, "已保存配置覆写片段", "Saved configuration overrides"),
                false,
            );
        }
        true
    }

    pub fn request_compiled_config_preview(
        &mut self,
        json_patch: &str,
        yaml_append: &str,
        js_script: &str,
        ntp_server: &str,
    ) {
        if !self.validate_and_stage_override_inputs(json_patch, yaml_append, js_script, ntp_server)
        {
            return;
        }
        if self.db.is_some() {
            self.persist_runtime();
        }
        let mut preview_bundle = self.scrubbed_bundle();
        let target_core = self.effective_active_core();
        preview_bundle.runtime.engine_mode = self.effective_engine_mode();
        preview_bundle.runtime.tun_enabled = matches!(
            preview_bundle.runtime.engine_mode,
            EngineMode::UtunSplit | EngineMode::WinDivert
        );
        self.bridge.send(GuiCommand::PreviewCompiledConfig {
            bundle: Box::new(preview_bundle),
            target_core,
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

    pub(crate) fn apply_restored_bundle(
        &mut self,
        restored: UnifiedIrBundle,
    ) -> Result<(), String> {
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
        self.local_edits_made = true;
        self.daemon_acked_gen = None;
        self.daemon_has_active_bundle = false;
        self.unprivileged_mode_fallback = false;
        self.desired_privileged_mode = None;
        self.ui_lang = UiLang::from_code(&self.bundle.runtime.config_override.ui_language);
        coreflow_ir::i18n::set_message_lang_code(self.ui_lang.code());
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
                tr(
                    lang,
                    "请先填写 WebDAV 服务器地址",
                    "Please enter WebDAV server URL",
                ),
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
                tr(
                    lang,
                    "请先填写 WebDAV 服务器地址",
                    "Please enter WebDAV server URL",
                ),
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
                ng.snapshot_present, ng.primary_interface, ng.active_utun, ng.system_proxy_active,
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
                    req.started_at
                        .with_timezone(&chrono::Local)
                        .format("%H:%M:%S"),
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
                entry
                    .timestamp
                    .with_timezone(&chrono::Local)
                    .format("%H:%M:%S"),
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
            OutboundTarget::DefaultOutbound => tr(lang, "默认出口", "Default Outbound").to_string(),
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
        let socks_p = self.effective_mixed_port();
        let http_p = if self.effective_active_core() == CoreKind::Xray {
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
    match r.kind {
        TrafficRuleKind::DomainKeyword => p == ".",
        TrafficRuleKind::DomainSuffix => matches!(p, "." | "*" | "*." | "+."),
        TrafficRuleKind::DomainWildcard => matches!(p, "*" | "*.*" | "+.*" | "."),
        TrafficRuleKind::DomainRegex => matches!(
            p,
            ".*" | "^.*$"
                | ".+"
                | "^.+$"
                | "^.*"
                | ".*$"
                | "^.+"
                | ".+$"
                | ".*\\..*"
                | "^.*\\..*$"
                | ".+\\..+"
                | "^.+\\..+$"
        ),
        TrafficRuleKind::IpCidr if !r.source_match => matches!(p, "0.0.0.0/0" | "::/0"),
        _ => false,
    }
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

/// Rate with three significant digits ("8.42 KB/s", "84.2 KB/s", "842 KB/s"): at most nine
/// characters, so fixed-width readouts never change size as the traffic changes.
pub fn format_rate_compact(bytes_per_sec: u64) -> String {
    const UNITS: [&str; 4] = ["B/s", "KB/s", "MB/s", "GB/s"];
    let mut value = bytes_per_sec as f64;
    let mut unit = 0;
    while value >= 999.5 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    match unit {
        0 => format!("{bytes_per_sec} B/s"),
        _ if value < 9.995 => format!("{value:.2} {}", UNITS[unit]),
        _ if value < 99.95 => format!("{value:.1} {}", UNITS[unit]),
        _ => format!("{value:.0} {}", UNITS[unit]),
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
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

#[cfg(test)]
mod tests {
    use super::*;
    use coreflow_ir::{
        Hysteria2Config, MasterKeyProvider, ProtocolConfig, SecretVault, ShadowsocksConfig,
        SsrConfig, StandaloneNode, TlsSettings, VlessConfig,
    };

    struct FixedTestKeyProvider;

    impl MasterKeyProvider for FixedTestKeyProvider {
        fn load_or_create_key(&self) -> coreflow_ir::Result<Zeroizing<[u8; 32]>> {
            Ok(Zeroizing::new([0x42; 32]))
        }
    }

    fn make_test_store() -> (AppStore, flume::Receiver<GuiCommand>) {
        let vault = SecretVault::from_provider(&FixedTestKeyProvider).expect("test vault");
        let db = CoreFlowStore::open_with_vault(":memory:", vault).expect("open in-memory store");
        let (bridge, cmd_rx, _msg_tx) = IpcBridgeHandle::new_for_test();
        let store = AppStore {
            db: Some(Arc::new(db)),
            db_writer: None,
            db_error_rx: None,
            db_init_error: None,
            bridge,
            ui_lang: UiLang::ZhCn,
            active_page: ActivePage::Dashboard,
            nodes_tab: NodesTab::SingleNodes,
            rules_tab: RulesTab::Apps,
            monitor_tab: MonitorTab::Connections,
            bundle: UnifiedIrBundle::default(),
            diagnostics: Vec::new(),
            compat_error_nodes: HashSet::new(),
            tray_revision: 1,
            unprivileged_mode_fallback: false,
            desired_privileged_mode: None,
            daemon_has_active_bundle: false,
            pending_runtime_reload: false,
            reload_in_flight: false,
            bundle_gen: 1,
            daemon_acked_gen: None,
            local_edits_made: false,
            service_connected: true,
            capabilities: Some(ServiceCapabilities {
                service_version: "0.2.0".to_string(),
                platform: "macos".to_string(),
                is_privileged: true,
                ..ServiceCapabilities::default()
            }),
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
            selected_group_kind: ProxyGroupKind::Select,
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
            substore_auto_flag: false,
            substore_dedup: false,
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
        (store, cmd_rx)
    }

    fn ss_node(name: &str, host: &str, port: u16, pw: &str) -> StandaloneNode {
        StandaloneNode::new(
            name,
            host,
            port,
            ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method: "aes-256-gcm".to_string(),
                password: pw.to_string(),
                plugin: None,
                plugin_opts: None,
            }),
        )
    }

    #[test]
    fn compact_rate_keeps_three_significant_digits_within_nine_chars() {
        let cases = [
            (0, "0 B/s"),
            (999, "999 B/s"),
            (1000, "0.98 KB/s"),
            (8_622, "8.42 KB/s"),
            (86_221, "84.2 KB/s"),
            (862_208, "842 KB/s"),
            (1_048_064, "1.00 MB/s"),
            (1_310_720, "1.25 MB/s"),
            (135_266_304, "129 MB/s"),
            (3_221_225_472, "3.00 GB/s"),
        ];
        for (bytes, expected) in cases {
            assert_eq!(format_rate_compact(bytes), expected, "{bytes} B/s");
        }
        let mut bytes = 1u64;
        while bytes < 900 * 1024 * 1024 * 1024 {
            let text = format_rate_compact(bytes);
            assert!(text.chars().count() <= 9, "{bytes} -> {text}");
            bytes = bytes * 3 / 2 + 1;
        }
    }

    #[test]
    fn subscription_refresh_preserves_uuids_selections_rules_and_disambiguates_providers() {
        let (mut store, _cmd_rx) = make_test_store();

        let sub_a = SubscriptionProfile::new("Airport A", "https://a.example.com/sub");
        let sub_a_id = sub_a.id;
        store.bundle.subscriptions.push(sub_a.clone());
        store
            .db
            .as_ref()
            .unwrap()
            .upsert_subscription(&sub_a)
            .unwrap();

        let hk = ss_node("香港 01", "hk1.example.com", 443, "pw-hk");
        let jp = ss_node("日本 01", "jp1.example.com", 443, "pw-jp");
        let hk_orig_id = hk.id;
        let jp_orig_id = jp.id;
        let mut grp = ProxyGroup::new("🚀 节点选择", ProxyGroupKind::Select, vec![hk.id, jp.id]);
        let grp_orig_id = grp.id;
        let chain = ProxyChain::new("链式中转", vec![hk.id, jp.id]);
        let chain_orig_id = chain.id;

        let prov_a = RuleProvider::new(
            "reject",
            "https://a.example.com/reject.yaml",
            "domain",
            "yaml",
        );
        let mut sub_rule =
            TrafficRule::new(TrafficRuleKind::RuleSet, "reject", OutboundTarget::Block);
        sub_rule.priority = 100;

        store.apply_fetched_subscription(
            Some(sub_a_id),
            "Airport A",
            "https://a.example.com/sub",
            FetchedSubscription {
                nodes: vec![hk, jp],
                proxy_groups: vec![grp.clone()],
                traffic_rules: vec![sub_rule],
                rule_providers: vec![prov_a],
                default_target: Some(OutboundTarget::Group(grp_orig_id)),
                chains: vec![chain],
                ..Default::default()
            },
        );

        // User selects JP node inside the subscription group AND binds a manual AppRule + TrafficRule to JP!
        store.select_group_member(grp_orig_id, OutboundTarget::Node(jp_orig_id));
        store.add_app_rule(
            "Telegram".to_string(),
            AppMatcher::ProcessName("Telegram".to_string()),
            OutboundTarget::Node(jp_orig_id),
        );
        store.add_traffic_rule(
            TrafficRuleKind::DomainSuffix,
            "openai.com",
            OutboundTarget::Node(jp_orig_id),
        );

        // Now subscription refreshes with brand-new parsed UUIDs (simulating 30s auto-refresh or manual update)
        let hk_fresh = ss_node("香港 01", "hk1.example.com", 443, "pw-hk");
        let jp_fresh = ss_node("日本 01", "jp1.example.com", 443, "pw-jp");
        assert_ne!(jp_fresh.id, jp_orig_id);
        let fresh_grp = ProxyGroup::new(
            "🚀 节点选择",
            ProxyGroupKind::Select,
            vec![hk_fresh.id, jp_fresh.id],
        );
        let fresh_chain = ProxyChain::new("链式中转", vec![hk_fresh.id, jp_fresh.id]);
        let fresh_prov = RuleProvider::new(
            "reject",
            "https://a.example.com/reject.yaml",
            "domain",
            "yaml",
        );

        store.apply_fetched_subscription(
            Some(sub_a_id),
            "Airport A",
            "https://a.example.com/sub",
            FetchedSubscription {
                nodes: vec![hk_fresh, jp_fresh],
                proxy_groups: vec![fresh_grp.clone()],
                traffic_rules: vec![TrafficRule::new(
                    TrafficRuleKind::RuleSet,
                    "reject",
                    OutboundTarget::Block,
                )],
                rule_providers: vec![fresh_prov],
                default_target: Some(OutboundTarget::Group(fresh_grp.id)),
                chains: vec![fresh_chain],
                ..Default::default()
            },
        );

        // UUIDs, group.selected, default_outbound, chains, and user rules are ALL preserved!
        assert!(store.bundle.nodes.iter().any(|n| n.id == hk_orig_id));
        assert!(store.bundle.nodes.iter().any(|n| n.id == jp_orig_id));
        let refreshed_grp = store
            .bundle
            .proxy_groups
            .iter()
            .find(|g| g.id == grp_orig_id)
            .expect("group UUID preserved");
        assert_eq!(
            refreshed_grp.selected,
            Some(OutboundTarget::Node(jp_orig_id))
        );
        assert_eq!(
            store.bundle.runtime.default_outbound,
            OutboundTarget::Group(grp_orig_id)
        );
        assert!(store.bundle.chains.iter().any(|c| c.id == chain_orig_id));
        assert_eq!(
            store.bundle.app_rules[0].target,
            OutboundTarget::Node(jp_orig_id)
        );
        let user_rule = store
            .bundle
            .traffic_rules
            .iter()
            .find(|r| r.payload == "openai.com")
            .unwrap();
        assert_eq!(user_rule.target, OutboundTarget::Node(jp_orig_id));

        // Verify SQLite matches RAM (no cascade wipe of reused UUIDs!)
        let loaded = store.db.as_ref().unwrap().load_bundle().unwrap();
        assert_eq!(
            loaded
                .proxy_groups
                .iter()
                .find(|g| g.id == grp_orig_id)
                .unwrap()
                .selected,
            Some(OutboundTarget::Node(jp_orig_id))
        );
        assert_eq!(loaded.app_rules[0].target, OutboundTarget::Node(jp_orig_id));

        // Add a second subscription with a colliding `reject` rule-provider pointing to a DIFFERENT URL
        let sub_b = SubscriptionProfile::new("Airport B", "https://b.example.com/sub");
        let sub_b_id = sub_b.id;
        store.bundle.subscriptions.push(sub_b.clone());
        store
            .db
            .as_ref()
            .unwrap()
            .upsert_subscription(&sub_b)
            .unwrap();
        let sg_node = ss_node("新加坡 01", "sg1.example.com", 443, "pw-sg");
        store.apply_fetched_subscription(
            Some(sub_b_id),
            "Airport B",
            "https://b.example.com/sub",
            FetchedSubscription {
                nodes: vec![sg_node],
                rule_providers: vec![RuleProvider::new(
                    "reject",
                    "https://b.example.com/other-reject.yaml",
                    "domain",
                    "yaml",
                )],
                traffic_rules: vec![TrafficRule::new(
                    TrafficRuleKind::RuleSet,
                    "reject",
                    OutboundTarget::Block,
                )],
                ..Default::default()
            },
        );
        assert_eq!(store.bundle.rule_providers.len(), 2);
        assert_ne!(
            store.bundle.rule_providers[0].name,
            store.bundle.rule_providers[1].name
        );

        // Refreshing sub_a when JP node is genuinely removed scrubs user rule to DefaultOutbound in RAM & SQLite!
        let hk_only = ss_node("香港 01", "hk1.example.com", 443, "pw-hk");
        grp.members = vec![hk_only.id];
        store.apply_fetched_subscription(
            Some(sub_a_id),
            "Airport A",
            "https://a.example.com/sub",
            FetchedSubscription {
                nodes: vec![hk_only],
                proxy_groups: vec![grp],
                ..Default::default()
            },
        );
        let user_rule_after = store
            .bundle
            .traffic_rules
            .iter()
            .find(|r| r.payload == "openai.com")
            .unwrap();
        assert_eq!(user_rule_after.target, OutboundTarget::DefaultOutbound);
        let loaded_after = store.db.as_ref().unwrap().load_bundle().unwrap();
        let db_user_rule = loaded_after
            .traffic_rules
            .iter()
            .find(|r| r.payload == "openai.com")
            .unwrap();
        assert_eq!(db_user_rule.target, OutboundTarget::DefaultOutbound);
    }

    #[test]
    fn explicit_direct_is_preserved_across_subscription_refresh_and_removed_node_falls_back_cleanly()
     {
        let (mut store, _cmd_rx) = make_test_store();
        let sub = SubscriptionProfile::new("Sub 1", "https://sub1.example.com/clash");
        let sub_id = sub.id;
        store.bundle.subscriptions.push(sub.clone());
        store
            .db
            .as_ref()
            .unwrap()
            .upsert_subscription(&sub)
            .unwrap();

        // Store starts on explicit Direct (`OutboundTarget::Direct`) with an existing subscription
        let mut existing_node = ss_node("香港 01", "hk.example.com", 443, "pw");
        existing_node.source_sub_id = Some(sub_id);
        let existing_id = existing_node.id;
        store.bundle.subscriptions[0].node_ids = vec![existing_id];
        store.bundle.nodes.push(existing_node.clone());
        store
            .db
            .as_ref()
            .unwrap()
            .upsert_node(&existing_node)
            .unwrap();
        store.bundle.runtime.default_outbound = OutboundTarget::Direct;

        // Refresh arrives with a default_target: must NOT hijack explicit Direct!
        let banner = ss_node("剩余流量：88 GB", "127.0.0.1", 1, "pw");
        let real_us = ss_node("美国 01", "us.example.com", 443, "pw-us");
        let real_us_id = real_us.id;
        let def = select_first_usable_node(&[banner.clone(), real_us.clone()]);
        assert_eq!(def, Some(OutboundTarget::Node(real_us_id)));

        store.apply_fetched_subscription(
            Some(sub_id),
            "Sub 1",
            "https://sub1.example.com/clash",
            FetchedSubscription {
                nodes: vec![banner, real_us],
                default_target: def,
                ..Default::default()
            },
        );
        assert_eq!(
            store.bundle.runtime.default_outbound,
            OutboundTarget::Direct
        );

        // Now user explicitly selects the subscription's US node, and a later refresh removes it in favor of SG:
        let current_us_id = store
            .bundle
            .nodes
            .iter()
            .find(|n| n.name == "美国 01")
            .unwrap()
            .id;
        store.set_default_outbound(OutboundTarget::Node(current_us_id));

        let banner2 = ss_node("套餐到期：2029-01-01", "127.0.0.1", 1, "pw");
        let sg = ss_node("新加坡 01", "sg.example.com", 443, "pw-sg");
        let sg_id = sg.id;
        let def2 = select_first_usable_node(&[banner2.clone(), sg.clone()]);
        assert_eq!(def2, Some(OutboundTarget::Node(sg_id)));

        store.apply_fetched_subscription(
            Some(sub_id),
            "Sub 1",
            "https://sub1.example.com/clash",
            FetchedSubscription {
                nodes: vec![banner2, sg],
                default_target: def2,
                ..Default::default()
            },
        );
        assert_eq!(
            store.bundle.runtime.default_outbound,
            OutboundTarget::Node(sg_id)
        );
    }

    #[test]
    fn substore_dedup_remaps_selected_node_and_rules_to_survivor_instead_of_direct() {
        let (mut store, _cmd_rx) = make_test_store();
        let mut sub = SubscriptionProfile::new("DupSub", "https://dup.example.com/sub");
        let sub_id = sub.id;

        let mut node1 = ss_node("香港 专线 A", "hk-edge.example.com", 8443, "same-secret");
        node1.source_sub_id = Some(sub_id);
        let mut node2 = ss_node(
            "香港 专线 B (同端点)",
            "hk-edge.example.com",
            8443,
            "same-secret",
        );
        node2.source_sub_id = Some(sub_id);
        let surv_id = node1.id;
        let dup_id = node2.id;

        sub.node_ids = vec![surv_id, dup_id];
        store.selected_substore_sub_id = Some(sub_id);
        store.substore_dedup = true;
        store.bundle.subscriptions.push(sub.clone());
        store.bundle.nodes = vec![node1.clone(), node2.clone()];

        let mut grp = ProxyGroup::new("手动组", ProxyGroupKind::Select, vec![surv_id, dup_id]);
        grp.selected = Some(OutboundTarget::Node(dup_id));
        grp.ordered_entries = vec![OutboundTarget::Node(dup_id), OutboundTarget::Node(surv_id)];
        let gid = grp.id;
        store.bundle.proxy_groups.push(grp.clone());

        // User selected the duplicate node (`dup_id`) as global default outbound and in a traffic rule!
        store.bundle.runtime.default_outbound = OutboundTarget::Node(dup_id);
        let mut tr_rule = TrafficRule::new(
            TrafficRuleKind::DomainSuffix,
            "github.com",
            OutboundTarget::Node(dup_id),
        );
        tr_rule.priority = 10;
        store.bundle.traffic_rules.push(tr_rule.clone());

        let db = store.db.as_ref().unwrap();
        db.upsert_subscription(&sub).unwrap();
        db.upsert_nodes_batch(&[node1, node2]).unwrap();
        db.upsert_proxy_group(&grp).unwrap();
        db.upsert_traffic_rule(&tr_rule).unwrap();
        db.save_runtime_config(&store.bundle.runtime).unwrap();

        store.apply_substore_to_pool("", "", "", "", "", "");

        assert_eq!(store.bundle.nodes.len(), 1);
        assert_eq!(store.bundle.nodes[0].id, surv_id);
        assert_eq!(
            store.bundle.runtime.default_outbound,
            OutboundTarget::Node(surv_id)
        );
        let updated_grp = store
            .bundle
            .proxy_groups
            .iter()
            .find(|g| g.id == gid)
            .unwrap();
        assert_eq!(updated_grp.selected, Some(OutboundTarget::Node(surv_id)));
        assert_eq!(updated_grp.members, vec![surv_id]);
        assert_eq!(
            store.bundle.traffic_rules[0].target,
            OutboundTarget::Node(surv_id)
        );
    }

    #[test]
    fn import_links_does_not_clobber_active_outbound_and_persists_relay_chains() {
        let (mut store, _cmd_rx) = make_test_store();
        let existing = ss_node("自建主力机", "my.example.com", 443, "my-pass");
        let existing_id = existing.id;
        store.upsert_node_direct(existing);
        assert_eq!(
            store.bundle.runtime.default_outbound,
            OutboundTarget::Node(existing_id)
        );

        let clash_yaml = r#"
proxies:
  - { name: "入口中转", type: ss, server: relay.example.com, port: 8388, cipher: aes-256-gcm, password: pw1 }
  - { name: "日本落地", type: ss, server: exit.example.com, port: 8388, cipher: aes-256-gcm, password: pw2 }
proxy-groups:
  - name: "🚀 导入选择组"
    type: select
    proxies: ["串联专线", "入口中转"]
  - name: "串联专线"
    type: relay
    proxies: ["入口中转", "日本落地"]
rules:
  - MATCH,🚀 导入选择组
"#;
        assert!(store.import_links(clash_yaml));

        // Existing default_outbound MUST NOT be clobbered by imported YAML's MATCH group!
        assert_eq!(
            store.bundle.runtime.default_outbound,
            OutboundTarget::Node(existing_id)
        );
        // Relay chain from YAML MUST be persisted in both RAM and SQLite!
        assert_eq!(store.bundle.chains.len(), 1);
        assert_eq!(store.bundle.chains[0].name, "串联专线");
        let loaded = store.db.as_ref().unwrap().load_bundle().unwrap();
        assert_eq!(loaded.chains.len(), 1);
        assert_eq!(loaded.chains[0].name, "串联专线");
    }

    #[test]
    fn group_regex_validation_rejects_lookaround_and_edit_preserves_chains_and_cleans_selected() {
        let (mut store, _cmd_rx) = make_test_store();
        let n1 = ss_node("香港 01", "hk1.example.com", 443, "pw1");
        let n2 = ss_node("日本 01", "jp1.example.com", 443, "pw2");
        let n1_id = n1.id;
        let n2_id = n2.id;
        store.upsert_node_direct(n1);
        store.upsert_node_direct(n2);

        // PCRE look-ahead `^(?!.*倍率)` must be rejected with an error notice!
        store.selected_group_include_all = true;
        assert!(!store.save_proxy_group_full("测试组", "^(?!.*倍率)", "", "", "300", "50"));
        assert!(store.bundle.proxy_groups.is_empty());
        assert!(store.notice.as_ref().is_some_and(|(_, is_err)| *is_err));

        // Valid filter + exclude regex succeeds
        assert!(store.save_proxy_group_full("亚洲优选", "香港|日本", "倍率", "", "300", "50"));
        assert_eq!(store.bundle.proxy_groups.len(), 1);
        let gid = store.bundle.proxy_groups[0].id;

        // Attach a chain & selected member, then edit group removing n2 -> selected must clear, chains preserved!
        let ch = ProxyChain::new("专线链", vec![n1_id, n2_id]);
        let cid = ch.id;
        store.bundle.chains.push(ch.clone());
        store.db.as_ref().unwrap().upsert_chain(&ch).unwrap();
        store.bundle.proxy_groups[0].chains = vec![cid];
        store.bundle.proxy_groups[0].include_all_nodes = false;
        store.bundle.proxy_groups[0].filter_regex = None;
        store.bundle.proxy_groups[0].members = vec![n1_id, n2_id];
        store.bundle.proxy_groups[0].selected = Some(OutboundTarget::Node(n2_id));

        let _ = store.start_edit_proxy_group(gid);
        store.selected_group_members = vec![n1_id]; // n2 removed!
        assert!(store.save_proxy_group_full("亚洲优选", "", "", "", "300", "50"));

        let saved = &store.bundle.proxy_groups[0];
        assert_eq!(
            saved.chains,
            vec![cid],
            "group.chains preserved across edit"
        );
        assert_eq!(
            saved.selected, None,
            "removed selected member cleared instead of left dangling"
        );
    }

    #[test]
    fn starting_state_queues_reload_and_blocked_live_switch_emits_error_notice() {
        let (mut store, cmd_rx) = make_test_store();
        let vless = StandaloneNode::new(
            "VLESS 节点",
            "v.example.com",
            443,
            ProtocolConfig::Vless(VlessConfig {
                uuid: Uuid::new_v4().to_string(),
                flow: None,
                tls: TlsSettings {
                    enabled: true,
                    server_name: Some("v.example.com".to_string()),
                    ..Default::default()
                },
                transport: coreflow_ir::TransportSettings::Tcp,
            }),
        );
        let ssr = StandaloneNode::new(
            "SSR 节点",
            "ssr.example.com",
            8388,
            ProtocolConfig::Ssr(SsrConfig {
                method: "aes-256-cfb".to_string(),
                password: "pw".to_string(),
                protocol: "origin".to_string(),
                protocol_param: None,
                obfs: "plain".to_string(),
                obfs_param: None,
            }),
        );
        let hy2 = StandaloneNode::new(
            "HY2 节点",
            "hy2.example.com",
            8443,
            ProtocolConfig::Hysteria2(Hysteria2Config {
                password: "pw".to_string(),
                obfs: None,
                up_mbps: None,
                down_mbps: None,
                port_hopping: None,
                tls: TlsSettings {
                    enabled: true,
                    server_name: Some("hy2.example.com".to_string()),
                    ..Default::default()
                },
            }),
        );
        let vless_id = vless.id;
        let ssr_id = ssr.id;
        let hy2_id = hy2.id;
        store.bundle.runtime.active_core = CoreKind::SingBox;
        store.upsert_node_direct(vless);
        store.upsert_node_direct(ssr);
        store.upsert_node_direct(hy2);

        // Start proxy on VLESS: local state transitions immediately to Starting, daemon_has_active_bundle stays false!
        store.set_default_outbound(OutboundTarget::Node(vless_id));
        while cmd_rx.try_recv().is_ok() {}
        store.toggle_proxy();
        assert_eq!(store.service_status.state, ProxyRunState::Starting);
        assert!(!store.daemon_has_active_bundle);
        let start_cmd = cmd_rx.try_recv().expect("StartProxy dispatched");
        let start_gen = match start_cmd {
            GuiCommand::StartProxy { bundle_gen, .. } => bundle_gen,
            other => panic!("expected StartProxy, got {other:?}"),
        };

        // User switches node to HY2 while proxy is still Starting -> queued via pending_runtime_reload!
        store.set_default_outbound(OutboundTarget::Node(hy2_id));
        assert!(store.pending_runtime_reload);

        // Daemon finishes initial start (still reporting VLESS) -> store immediately dispatches ReloadProxyImmediate for HY2!
        store.apply_bridge_message(BridgeMessage::ProxyConfigApplied {
            bundle_gen: start_gen,
            status: ServiceStatus {
                state: ProxyRunState::Running,
                active_core: Some(CoreKind::SingBox),
                engine_mode: Some(EngineMode::UtunSplit),
                routing_mode: Some(RoutingMode::Rule),
                default_outbound: Some(OutboundTarget::Node(vless_id)),
                mixed_port: 7897,
                config_revision: 1,
                ..Default::default()
            },
        });
        assert!(!store.pending_runtime_reload);
        let queued_cmd = cmd_rx
            .try_recv()
            .expect("ReloadProxyImmediate auto-flushed on Running");
        let reload_gen = match queued_cmd {
            GuiCommand::ReloadProxyImmediate { bundle_gen, bundle } => {
                assert_eq!(
                    bundle.runtime.default_outbound,
                    OutboundTarget::Node(hy2_id)
                );
                bundle_gen
            }
            other => panic!("expected ReloadProxyImmediate, got {other:?}"),
        };

        // Daemon confirms reload to HY2 -> daemon_has_active_bundle becomes true!
        store.apply_bridge_message(BridgeMessage::ProxyConfigApplied {
            bundle_gen: reload_gen,
            status: ServiceStatus {
                state: ProxyRunState::Running,
                active_core: Some(CoreKind::SingBox),
                engine_mode: Some(EngineMode::UtunSplit),
                routing_mode: Some(RoutingMode::Rule),
                default_outbound: Some(OutboundTarget::Node(hy2_id)),
                mixed_port: 7897,
                config_revision: 2,
                ..Default::default()
            },
        });
        assert!(store.daemon_has_active_bundle);

        // Now user clicks SSR while running sing-box (incompatible!): MUST emit error notice and keep effective_default_outbound on HY2!
        store.set_default_outbound(OutboundTarget::Node(ssr_id));
        assert!(
            store.notice.as_ref().is_some_and(|(_, is_err)| *is_err),
            "blocked live switch must emit error notice instead of green success toast"
        );
        assert!(cmd_rx.try_recv().is_err(), "no reload sent when blocked");
        assert_eq!(
            store.effective_default_outbound(),
            OutboundTarget::Node(hy2_id)
        );
        assert!(store.runtime_mismatch_banner().is_some());
    }

    #[test]
    fn toggle_subscription_enabled_reloads_when_safe_and_blocks_disabled_targets_and_import_links_priorities()
     {
        let (mut store, cmd_rx) = make_test_store();

        // Setup Sub 1 and Sub 2
        let sub1 = SubscriptionProfile::new("Sub 1", "https://sub1.example.com/yaml");
        let sub1_id = sub1.id;
        let sub2 = SubscriptionProfile::new("Sub 2", "https://sub2.example.com/yaml");
        let sub2_id = sub2.id;
        store.bundle.subscriptions.push(sub1.clone());
        store.bundle.subscriptions.push(sub2.clone());
        store
            .db
            .as_ref()
            .unwrap()
            .upsert_subscription(&sub1)
            .unwrap();
        store
            .db
            .as_ref()
            .unwrap()
            .upsert_subscription(&sub2)
            .unwrap();

        let n1 = ss_node("Sub1-HK", "hk1.example.com", 443, "pw1");
        let n1_id = n1.id;
        let g1 = ProxyGroup::new("Sub1-Group", ProxyGroupKind::Select, vec![n1_id]);
        let g1_id = g1.id;
        store.apply_fetched_subscription(
            Some(sub1_id),
            "Sub 1",
            "https://sub1.example.com/yaml",
            FetchedSubscription {
                nodes: vec![n1],
                proxy_groups: vec![g1],
                default_target: Some(OutboundTarget::Group(g1_id)),
                ..Default::default()
            },
        );

        let n2 = ss_node("Sub2-JP", "jp2.example.com", 443, "pw2");
        let n2_id = n2.id;
        let g2 = ProxyGroup::new("Sub2-Group", ProxyGroupKind::Select, vec![n2_id]);
        let g2_id = g2.id;
        store.apply_fetched_subscription(
            Some(sub2_id),
            "Sub 2",
            "https://sub2.example.com/yaml",
            FetchedSubscription {
                nodes: vec![n2],
                proxy_groups: vec![g2],
                default_target: Some(OutboundTarget::Group(g2_id)),
                ..Default::default()
            },
        );

        // Select Sub 2's group and transition daemon to Running
        store.set_default_outbound(OutboundTarget::Group(g2_id));
        store.apply_bridge_message(BridgeMessage::ProxyConfigApplied {
            bundle_gen: store.bundle_gen,
            status: ServiceStatus {
                state: ProxyRunState::Running,
                active_core: Some(CoreKind::SingBox),
                engine_mode: Some(EngineMode::UtunSplit),
                routing_mode: Some(RoutingMode::Rule),
                default_outbound: Some(OutboundTarget::Group(g2_id)),
                mixed_port: 7897,
                config_revision: 1,
                ..Default::default()
            },
        });
        assert!(store.daemon_has_active_bundle);
        while cmd_rx.try_recv().is_ok() {}

        // Disabling Sub 1 (not the active exit) MUST mark local_edits_made, invalidate daemon_has_active_bundle, and dispatch ReloadProxy!
        store.toggle_subscription_enabled(sub1_id);
        assert!(store.local_edits_made);
        assert!(!store.daemon_has_active_bundle);
        assert!(matches!(
            cmd_rx.try_recv(),
            Ok(GuiCommand::ReloadProxy { .. })
        ));
        assert!(store.notice.as_ref().is_some_and(|(_, is_err)| !*is_err));

        // Tray snapshot must exclude disabled Sub 1's nodes/groups!
        let snap = crate::tray::MacTrayController::capture_snapshot(&store);
        assert!(snap.nodes.iter().all(|(id, _, _, _)| *id != n1_id));
        assert!(snap.groups.iter().all(|(id, _)| *id != g1_id));

        // Disabled Sub 1 targets MUST be rejected by check_target_compat_error, set_default_outbound, and select_group_member!
        assert!(
            store
                .check_target_compat_error(&OutboundTarget::Node(n1_id))
                .is_some()
        );
        assert!(
            store
                .check_target_compat_error(&OutboundTarget::Group(g1_id))
                .is_some()
        );
        store.set_default_outbound(OutboundTarget::Node(n1_id));
        assert_eq!(
            store.bundle.runtime.default_outbound,
            OutboundTarget::Group(g2_id),
            "set_default_outbound must reject disabled subscription node"
        );
        assert!(store.notice.as_ref().is_some_and(|(_, is_err)| *is_err));

        // Disabling Sub 2 (which IS the active default_outbound) while Running MUST block reload (no DIRECT leak) and emit error notice!
        while cmd_rx.try_recv().is_ok() {}
        store.toggle_subscription_enabled(sub2_id);
        assert!(
            cmd_rx.try_recv().is_err(),
            "must NOT reload daemon into silent DIRECT fallback when active sub is disabled"
        );
        assert!(store.notice.as_ref().is_some_and(|(_, is_err)| *is_err));

        // Also verify import_links uses max(priority) + 10 instead of len * 10!
        let mut high_prio_rule = TrafficRule::new(
            TrafficRuleKind::DomainSuffix,
            "existing.example.com",
            OutboundTarget::Direct,
        );
        high_prio_rule.priority = 500;
        store.bundle.traffic_rules.push(high_prio_rule.clone());
        store
            .db
            .as_ref()
            .unwrap()
            .upsert_traffic_rule(&high_prio_rule)
            .unwrap();

        let yaml = r#"
proxies:
  - { name: "导入节点", type: ss, server: imp.example.com, port: 8388, cipher: aes-256-gcm, password: pw }
rules:
  - DOMAIN-SUFFIX,imported1.example.com,导入节点
  - DOMAIN-SUFFIX,imported2.example.com,DIRECT
"#;
        assert!(store.import_links(yaml));
        let r1 = store
            .bundle
            .traffic_rules
            .iter()
            .find(|r| r.payload == "imported1.example.com")
            .unwrap();
        let r2 = store
            .bundle
            .traffic_rules
            .iter()
            .find(|r| r.payload == "imported2.example.com")
            .unwrap();
        assert_eq!(r1.priority, 510);
        assert_eq!(r2.priority, 520);
    }

    #[test]
    fn node_dial_opts_udp_is_preserved_across_clash_import_editor_merge_and_sqlite_save() {
        let (mut store, _cmd_rx) = make_test_store();

        let clash_yaml = r#"
proxies:
  - { name: "TCP-Only 节点", type: ss, server: tcp.example.com, port: 8388, cipher: aes-256-gcm, password: pw1, udp: false }
  - { name: "UDP 双通节点", type: ss, server: udp.example.com, port: 8388, cipher: aes-256-gcm, password: pw2, udp: true }
"#;
        assert!(store.import_links(clash_yaml));
        assert_eq!(store.bundle.nodes.len(), 2);

        let tcp_only = store
            .bundle
            .nodes
            .iter()
            .find(|n| n.name == "TCP-Only 节点")
            .unwrap()
            .clone();
        let udp_ok = store
            .bundle
            .nodes
            .iter()
            .find(|n| n.name == "UDP 双通节点")
            .unwrap()
            .clone();
        assert!(!tcp_only.dial_opts.udp);
        assert!(udp_ok.dial_opts.udp);

        // Editing name/port/TFO in NodeEditor while keeping `dial_udp = tcp_only.dial_opts.udp` (`false`)
        // MUST preserve `udp: false` in RAM, SQLite, and share-link export!
        let mut edited = tcp_only.clone();
        edited.name = "TCP-Only 已编辑".to_string();
        edited.port = 9443;
        edited.dial_opts = crate::views::node_editor::merge_editor_dial_opts(
            Some(&tcp_only.dial_opts),
            tcp_only.dial_opts.udp,
            false,
            true,
            false,
            None,
        );
        assert!(store.upsert_node_direct(edited));

        let in_ram = store
            .bundle
            .nodes
            .iter()
            .find(|n| n.id == tcp_only.id)
            .unwrap();
        assert!(!in_ram.dial_opts.udp);
        assert!(in_ram.dial_opts.tfo);

        let loaded = store.db.as_ref().unwrap().load_bundle().unwrap();
        let in_db = loaded.nodes.iter().find(|n| n.id == tcp_only.id).unwrap();
        assert!(!in_db.dial_opts.udp);
        assert!(in_db.dial_opts.tfo);

        let share_uri = store.export_node_share_link(tcp_only.id).unwrap();
        assert!(share_uri.contains("udp=0"));

        // Toggling `dial_udp` ON (`true`) in NodeEditor and saving updates both RAM and SQLite!
        let mut reenabled = in_db.clone();
        reenabled.dial_opts = crate::views::node_editor::merge_editor_dial_opts(
            Some(&in_db.dial_opts),
            true,
            in_db.dial_opts.mux_enabled,
            in_db.dial_opts.tfo,
            in_db.dial_opts.udp_over_tcp,
            in_db.dial_opts.dialer.clone(),
        );
        assert!(store.upsert_node_direct(reenabled));
        let loaded2 = store.db.as_ref().unwrap().load_bundle().unwrap();
        let in_db2 = loaded2.nodes.iter().find(|n| n.id == tcp_only.id).unwrap();
        assert!(in_db2.dial_opts.udp);
    }
}
