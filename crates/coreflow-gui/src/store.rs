use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use coreflow_adapter::check_compatibility;
use coreflow_ir::{
    AppMatcher, AppRule, AppUpdateStatus, AuditSnapshot, ChainId, CompatDiagnostic,
    CompiledConfigPreview, ConnectionSnapshot, CoreBinary, CoreFlowStore, CoreKind,
    DiagnosticSeverity, EngineMode, FetchedSubscription, GroupId, InstalledAppInfo, IpIntelReport,
    IpcEvent, LogEntry, LogLevel, MitmCaInfo, NetworkGuardStatus, NodeId, OnDemandAction,
    OnDemandNetworkType, OnDemandRule, OutboundTarget, ProxyChain, ProxyGroup, ProxyGroupKind,
    ProxyRunState, RoutingMode, RuleId, RuleProvider, ServerExportBundle, ServerExportTarget,
    ServiceCapabilities, ServiceStatus, SubId, SubStorePipeline, SubscriptionImportMode,
    SubscriptionProfile, TrafficRule, TrafficRuleId, TrafficRuleKind, TrafficTick, TunStack,
    UnifiedIrBundle, WebDavConfig, WebDavSyncDirection, apply_substore_pipeline,
    export_vps_server_config, extract_subscription_deep_link, parse_share_links_batch,
    parse_subscription_full, sanitize_log_line, to_share_link,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::bridge::{BridgeMessage, GuiCommand, IpcBridgeHandle, write_private_file};
use crate::i18n::{UiLang, tr};
use crate::macos_integration;
use crate::qr;

const TRAFFIC_HISTORY_LEN: usize = 60;
const GUI_LOG_RING_LEN: usize = 1000;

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
pub enum OnDemandNetDraft {
    WifiSsid,
    AnyWifi,
    Ethernet,
}

impl OnDemandNetDraft {
    pub fn label(self) -> &'static str {
        match self {
            Self::WifiSsid => "匹配当前 / 指定 SSID",
            Self::AnyWifi => "任意 Wi-Fi 网络",
            Self::Ethernet => "有线以太网连接",
        }
    }
}

pub struct AppStore {
    pub db: Option<Arc<CoreFlowStore>>,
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

    // Live daemon & telemetry state
    pub service_connected: bool,
    pub capabilities: Option<ServiceCapabilities>,
    pub service_status: ServiceStatus,
    pub network_guard: Option<NetworkGuardStatus>,
    pub cores: Vec<CoreBinary>,
    pub installed_apps: Vec<InstalledAppInfo>,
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

    // Interactive view state
    pub node_group_filter: Option<String>,
    pub qr_preview: Option<(NodeId, String, String, Vec<u8>)>,
    pub selected_group_kind: ProxyGroupKind,
    pub selected_group_members: Vec<NodeId>,
    pub selected_group_subgroups: Vec<GroupId>,
    pub selected_group_include_direct: bool,
    pub substore_auto_flag: bool,
    pub substore_dedup: bool,
    pub draft_traffic_rule_kind: TrafficRuleKind,
    pub draft_traffic_rule_target: OutboundTarget,
    pub draft_ondemand_net: OnDemandNetDraft,
    pub draft_ondemand_action: OnDemandAction,
    pub selected_audit_req_id: Option<String>,
    pub selected_mitm_req_id: Option<String>,
    pub pending_webdav_password: Zeroizing<String>,
    pub pending_deep_link: Option<String>,
    pub sync_inputs_pending: bool,
    pub selected_chain_draft: Vec<NodeId>,
    pub vps_preview: Option<(NodeId, ServerExportBundle)>,
    pub notice: Option<(String, bool)>,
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

        if macos_integration::is_launch_at_login_enabled() != bundle.runtime.launch_at_login {
            bundle.runtime.launch_at_login = macos_integration::is_launch_at_login_enabled();
        }
        let ui_lang = UiLang::from_code(&bundle.runtime.config_override.ui_language);
        let diagnostics = check_compatibility(&bundle, bundle.runtime.active_core);
        let compat_error_nodes: HashSet<NodeId> = diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .filter_map(|d| d.node_id)
            .collect();

        // Spawn IPC bridge and offload heavy startup scans (apps / cores / Wi-Fi env) off UI thread!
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

        let initial_notice = db_init_error.clone().map(|e| (e, true));

        Self {
            db,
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
            service_connected: false,
            capabilities: None,
            service_status: ServiceStatus::default(),
            network_guard: None,
            cores: Vec::new(),
            installed_apps: Vec::new(),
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
            node_group_filter: None,
            qr_preview: None,
            selected_group_kind: ProxyGroupKind::UrlTest,
            selected_group_members: Vec::new(),
            selected_group_subgroups: Vec::new(),
            selected_group_include_direct: false,
            substore_auto_flag: true,
            substore_dedup: true,
            draft_traffic_rule_kind: TrafficRuleKind::DomainSuffix,
            draft_traffic_rule_target: OutboundTarget::DefaultOutbound,
            draft_ondemand_net: OnDemandNetDraft::WifiSsid,
            draft_ondemand_action: OnDemandAction::Connect,
            selected_audit_req_id: None,
            selected_mitm_req_id: None,
            pending_webdav_password: Zeroizing::new(String::new()),
            pending_deep_link: None,
            sync_inputs_pending: false,
            selected_chain_draft: Vec::new(),
            vps_preview: None,
            notice: initial_notice,
        }
    }

    /// Swaps this live `AppStore` out into an App-scoped parking slot when the window closes,
    /// leaving an inert lightweight tombstone behind on the closing view.
    pub fn take_into_parked(&mut self) -> Self {
        let tombstone = Self {
            db: None,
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
            service_connected: false,
            capabilities: None,
            service_status: ServiceStatus::default(),
            network_guard: None,
            cores: Vec::new(),
            installed_apps: Vec::new(),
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
            node_group_filter: None,
            qr_preview: None,
            selected_group_kind: ProxyGroupKind::UrlTest,
            selected_group_members: Vec::new(),
            selected_group_subgroups: Vec::new(),
            selected_group_include_direct: false,
            substore_auto_flag: true,
            substore_dedup: true,
            draft_traffic_rule_kind: TrafficRuleKind::DomainSuffix,
            draft_traffic_rule_target: OutboundTarget::DefaultOutbound,
            draft_ondemand_net: OnDemandNetDraft::WifiSsid,
            draft_ondemand_action: OnDemandAction::Connect,
            selected_audit_req_id: None,
            selected_mitm_req_id: None,
            pending_webdav_password: Zeroizing::new(String::new()),
            pending_deep_link: None,
            sync_inputs_pending: false,
            selected_chain_draft: Vec::new(),
            vps_preview: None,
            notice: None,
        };
        std::mem::replace(self, tombstone)
    }

    fn require_db_or_notice(&mut self) -> Option<Arc<CoreFlowStore>> {
        if let Some(db) = self.db.clone() {
            Some(db)
        } else {
            let msg = self
                .db_init_error
                .clone()
                .unwrap_or_else(|| "数据库不可用（只读保护模式）".to_string());
            self.set_notice(msg, true);
            None
        }
    }

    fn persist_runtime(&self) {
        if let Some(db) = self.db.as_deref() {
            let _ = db.save_runtime_config(&self.bundle.runtime);
        }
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
    }

    pub fn queue_deep_link(&mut self, raw: &str) -> bool {
        if let Some(sub_url) = extract_any_subscription_deep_link(raw) {
            self.pending_deep_link = Some(sub_url);
            self.active_page = ActivePage::Nodes;
            self.nodes_tab = NodesTab::Subscriptions;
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

    pub fn apply_bridge_message(&mut self, msg: BridgeMessage) {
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
                self.set_notice(format!("已扫描到 {count} 个本地应用"), false);
            }
            BridgeMessage::BundleRestored { bundle, notice } => {
                match self.apply_restored_bundle(*bundle) {
                    Ok(()) => self.set_notice(notice, false),
                    Err(err) => self.set_notice(format!("数据库恢复失败：{err}"), true),
                }
            }
            BridgeMessage::Connected(caps) => {
                self.service_connected = true;
                let is_privileged = caps.is_privileged;
                self.capabilities = Some(caps);
                if !is_privileged
                    && self.bundle.runtime.engine_mode == EngineMode::UtunSplit
                    && self.service_status.state != ProxyRunState::Running
                {
                    self.bundle.runtime.engine_mode = EngineMode::SystemProxy;
                    self.bundle.runtime.tun_enabled = false;
                    self.persist_runtime();
                    self.set_notice(
                        "守护服务当前以普通用户权限运行，已自动切换为「轻量模式 · 系统代理」；如需方案 A (utun) 请安装 root LaunchDaemon。",
                        false,
                    );
                }
                self.tray_revision = self.tray_revision.wrapping_add(1);
            }
            BridgeMessage::Disconnected(_reason) => {
                self.service_connected = false;
                self.capabilities = None;
                self.service_status.state = ProxyRunState::Stopped;
                self.ip_intel_loading = false;
                self.pending_webdav_password = Zeroizing::new(String::new());
                self.tray_revision = self.tray_revision.wrapping_add(1);
            }
            BridgeMessage::StatusUpdated(st) => {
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
                    format!(
                        "已安装 {} ({})，SHA-256 校验通过。",
                        bin.kind.display_name(),
                        bin.version
                    ),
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
                for res in results {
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
                    if let Some(db) = self.db.as_deref() {
                        let batch_refs: Vec<(&coreflow_ir::StandaloneNode, chrono::DateTime<Utc>)> =
                            updated_indices
                                .into_iter()
                                .map(|(idx, ts)| (&self.bundle.nodes[idx], ts))
                                .collect();
                        let _ = db.record_probe_results_batch(&batch_refs);
                    }
                    self.tray_revision = self.tray_revision.wrapping_add(1);
                }
                self.set_notice(format!("测速完成，{ok_count} 个目标可达"), false);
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
                    .unwrap_or("未知");
                self.set_notice(
                    format!(
                        "出口检测完成：{}（{}/{} 项服务已解锁）",
                        exit_str,
                        unlocked,
                        report.services.len()
                    ),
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
            BridgeMessage::WebDavSynced { direction, result } => match direction {
                WebDavSyncDirection::Upload => {
                    let detail = if result.message.is_empty() {
                        "加密备份已上传至远端 WebDAV".to_string()
                    } else {
                        result.message
                    };
                    self.set_notice(format!("WebDAV 云同步成功：{detail}"), false);
                }
                WebDavSyncDirection::Download => {
                    let pw = std::mem::replace(
                        &mut self.pending_webdav_password,
                        Zeroizing::new(String::new()),
                    );
                    let Some(payload) = result.payload_json else {
                        self.set_notice("WebDAV 远端未返回有效备份内容", true);
                        return;
                    };
                    self.bridge.send(GuiCommand::WebDavDecryptDownloaded {
                        payload_json: payload,
                        backup_password: pw,
                    });
                    self.set_notice("正在后台解密 WebDAV 云端备份...", false);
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
                let net_sig = (snap.current_ssid.clone(), snap.is_wifi, snap.is_ethernet);
                let net_changed =
                    !self.on_demand_initialized || self.last_evaluated_net.as_ref() != Some(&net_sig);
                self.audit_snapshot = snap;
                if net_changed {
                    self.evaluate_on_demand_rules();
                }
            }
            BridgeMessage::MitmCaUpdated(info) => {
                self.mitm_ca = Some(info);
            }
            BridgeMessage::ProvidersUpdated(providers) => {
                let count = providers.len();
                if let Some(db) = self.db.as_deref() {
                    let _ = db.upsert_rule_providers_batch(&providers);
                }
                for p in providers {
                    if let Some(existing) = self
                        .bundle
                        .rule_providers
                        .iter_mut()
                        .find(|item| item.name == p.name)
                    {
                        *existing = p;
                    } else {
                        self.bundle.rule_providers.push(p);
                    }
                }
                self.reload_if_running();
                self.set_notice(format!("已同步更新 {count} 个远程规则集"), false);
            }
            BridgeMessage::AppUpdateChecked(status) => {
                if status.update_available {
                    self.set_notice(
                        format!(
                            "检测到新版本 v{}（当前 v{}）：{}",
                            status.latest_version, status.current_version, status.release_url
                        ),
                        false,
                    );
                } else {
                    self.set_notice(
                        format!("当前已是最新版本（v{}）", status.current_version),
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
                    if self.service_status.state != st.state {
                        self.tray_revision = self.tray_revision.wrapping_add(1);
                    }
                    self.service_status = st;
                }
                IpcEvent::Alert {
                    severity,
                    title,
                    message,
                    ..
                } => {
                    self.set_notice(
                        format!("{title}: {message}"),
                        severity == coreflow_ir::DiagnosticSeverity::Error,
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

        // Match specific WifiSsid rules first, then general AnyWifi / Ethernet rules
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

        let env_label = cur_ssid
            .map(|s| format!("Wi-Fi {s}"))
            .unwrap_or_else(|| {
                if is_wifi {
                    "Wi-Fi（SSID 已隐藏）".to_string()
                } else if is_eth {
                    "有线以太网".to_string()
                } else {
                    "当前网络".to_string()
                }
            });

        match rule.action {
            OnDemandAction::Connect => {
                if self.service_status.state != ProxyRunState::Running && self.service_connected {
                    self.recompute_compat();
                    if !coreflow_adapter::has_blocking_errors(&self.diagnostics) {
                        self.bridge.send(GuiCommand::StartProxy(self.scrubbed_bundle()));
                        self.set_notice(
                            format!("按需策略「{}」命中（{env_label}），已自动启动代理", rule.name),
                            false,
                        );
                    }
                }
            }
            OnDemandAction::Disconnect => {
                if self.service_status.state == ProxyRunState::Running && self.service_connected {
                    self.bridge.send(GuiCommand::StopProxy);
                    self.set_notice(
                        format!("按需策略「{}」命中（{env_label}），已自动停止代理", rule.name),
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
                    self.set_notice(
                        format!(
                            "按需策略「{}」命中（{env_label}），已切换为{}",
                            rule.name,
                            mode.display_name()
                        ),
                        false,
                    );
                }
            }
        }
    }

    // ---- Language & Desktop Preferences ----

    pub fn toggle_ui_language(&mut self) {
        self.ui_lang = self.ui_lang.toggle();
        self.bundle.runtime.config_override.ui_language = self.ui_lang.code().to_string();
        self.persist_runtime();
    }

    pub fn toggle_launch_at_login(&mut self) {
        let next = !self.bundle.runtime.launch_at_login;
        match macos_integration::set_launch_at_login(next) {
            Ok(plist) => {
                self.bundle.runtime.launch_at_login = next;
                self.persist_runtime();
                if next {
                    self.set_notice(
                        format!("已启用开机自动启动（{}）", plist.display()),
                        false,
                    );
                } else {
                    self.set_notice("已关闭开机自动启动并移除 LaunchAgent", false);
                }
            }
            Err(err) => self.set_notice(format!("设置开机自启失败：{err}"), true),
        }
    }

    pub fn toggle_hide_dock_icon(&mut self) {
        let next = !self.bundle.runtime.hide_dock_icon;
        macos_integration::set_dock_icon_hidden(next);
        self.bundle.runtime.hide_dock_icon = next;
        self.persist_runtime();
        self.set_notice(
            if next {
                "已隐藏程序坞 Dock 图标（可通过右上角菜单栏图标控制）"
            } else {
                "已恢复显示程序坞 Dock 图标"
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
        self.set_notice(
            if next {
                format!(
                    "已开启内核 NTP 时间同步（{}）",
                    self.bundle.runtime.config_override.ntp_server
                )
            } else {
                "已关闭内核 NTP 时间同步".to_string()
            },
            false,
        );
    }

    // ---- Proxy Control & Routing Mode ----

    pub fn toggle_proxy(&mut self) {
        if self.service_status.state == ProxyRunState::Running {
            self.bridge.send(GuiCommand::StopProxy);
            self.set_notice("已请求停止代理并还原宿主机网络。", false);
        } else {
            self.recompute_compat();
            if coreflow_adapter::has_blocking_errors(&self.diagnostics) {
                self.set_notice(
                    "存在阻断级内核兼容性告警，请先修复或一键切换至推荐内核。",
                    true,
                );
                return;
            }
            self.bridge.send(GuiCommand::StartProxy(self.scrubbed_bundle()));
            self.set_notice(
                format!(
                    "正在通过 {} 启动代理（{}）...",
                    self.bundle.runtime.active_core.display_name(),
                    self.bundle.runtime.engine_mode.display_name()
                ),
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
        self.reload_if_running();
        self.set_notice(format!("已切换路由模式为：{}", mode.display_name()), false);
    }

    pub fn set_active_core(&mut self, core: CoreKind) {
        self.bundle.runtime.active_core = core;
        self.persist_runtime();
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(format!("已切换默认内核为 {}。", core.display_name()), false);
    }

    pub fn set_engine_mode(&mut self, mode: EngineMode) {
        self.bundle.runtime.engine_mode = mode;
        self.bundle.runtime.tun_enabled = mode == EngineMode::UtunSplit;
        self.persist_runtime();
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(format!("已切换分流引擎为：{}。", mode.display_name()), false);
    }

    pub fn trigger_ip_intel_check(&mut self) {
        self.ip_intel_loading = true;
        let mixed_port = if self.service_status.state == ProxyRunState::Running {
            self.bundle.runtime.mixed_port
        } else {
            0
        };
        self.bridge.send(GuiCommand::IpIntelCheck { mixed_port });
        self.set_notice("正在检测出口 IP 质量与 7 项 AI / 流媒体解锁状态...", false);
    }

    // ---- Nodes, QR Share, Subscriptions & Policy Groups ----

    pub fn import_links(&mut self, raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            self.set_notice("请输入有效的分享链接、订阅链接或配置内容。", true);
            return false;
        }

        // Auto-detect clash:// / flclash:// / clashmeta:// / coreflow:// deep links
        if let Some(sub_url) = extract_any_subscription_deep_link(trimmed) {
            self.nodes_tab = NodesTab::Subscriptions;
            return self.create_and_fetch_subscription("", &sub_url);
        }

        // Auto-detect obvious remote subscription URLs (single-line https:// URL with path/query and no userinfo)
        if !trimmed.contains('\n')
            && (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
            && looks_like_remote_subscription_url(trimmed)
        {
            self.nodes_tab = NodesTab::Subscriptions;
            return self.create_and_fetch_subscription("", trimmed);
        }

        let Some(db) = self.require_db_or_notice() else {
            return false;
        };

        // Support Clash YAML (full topology with proxy-groups & rules!), sing-box JSON, WireGuard `.conf`, Base64, and share links
        if let Ok(parsed) = parse_subscription_full(trimmed, "独立节点", None)
            && !parsed.nodes.is_empty()
            && db.upsert_nodes_batch(&parsed.nodes).is_ok() {
                let added = parsed.nodes.len();
                if matches!(self.bundle.runtime.default_outbound, OutboundTarget::Direct)
                    && let Some(first) = parsed.nodes.first()
                {
                    self.bundle.runtime.default_outbound = OutboundTarget::Node(first.id);
                    let _ = db.save_runtime_config(&self.bundle.runtime);
                }
                self.bundle.nodes.extend(parsed.nodes);

                let mut added_groups = 0usize;
                if db.upsert_proxy_groups_batch(&parsed.proxy_groups).is_ok() {
                    added_groups = parsed.proxy_groups.len();
                    self.bundle.proxy_groups.extend(parsed.proxy_groups);
                }

                let new_provs: Vec<_> = parsed
                    .rule_providers
                    .into_iter()
                    .filter(|prov| !self.bundle.rule_providers.iter().any(|p| p.name == prov.name))
                    .collect();
                if !new_provs.is_empty() && db.upsert_rule_providers_batch(&new_provs).is_ok() {
                    self.bundle.rule_providers.extend(new_provs);
                }

                let mut added_rules = 0usize;
                if db.upsert_traffic_rules_batch(&parsed.traffic_rules).is_ok() {
                    added_rules = parsed.traffic_rules.len();
                    self.bundle.traffic_rules.extend(parsed.traffic_rules);
                }

                if let Some(def_tgt) = parsed.default_target
                    && matches!(def_tgt, OutboundTarget::Group(_))
                {
                    self.bundle.runtime.default_outbound = def_tgt;
                    let _ = db.save_runtime_config(&self.bundle.runtime);
                }
                self.recompute_compat();
                self.reload_if_running();
                if added_groups > 0 || added_rules > 0 {
                    self.set_notice(
                        format!(
                            "成功无损导入 {added} 个节点、{added_groups} 个策略组与 {added_rules} 条分流规则。"
                        ),
                        false,
                    );
                } else {
                    self.set_notice(format!("成功加密导入 {added} 个节点。"), false);
                }
                return true;
            }

        let parsed = parse_share_links_batch(trimmed);
        if parsed.is_empty() {
            self.set_notice("请输入有效的分享链接或 WireGuard .conf 配置。", true);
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
            match db.upsert_nodes_batch(&valid_nodes) {
                Ok(()) => {
                    added = valid_nodes.len();
                    if matches!(self.bundle.runtime.default_outbound, OutboundTarget::Direct)
                        && let Some(first) = valid_nodes.first()
                    {
                        self.bundle.runtime.default_outbound = OutboundTarget::Node(first.id);
                        let _ = db.save_runtime_config(&self.bundle.runtime);
                    }
                    self.bundle.nodes.extend(valid_nodes);
                }
                Err(err) => last_err = Some(err.to_string()),
            }
        }
        self.recompute_compat();
        self.reload_if_running();
        if added > 0 {
            self.set_notice(format!("成功加密导入 {added} 个自建节点。"), false);
            true
        } else {
            if let Some(err) = last_err {
                self.set_notice(format!("导入失败：{err}"), true);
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
                self.set_notice(format!("无法导出分享链接：{err}"), true);
                return;
            }
        };
        match qr::encode_qr_svg(&link, "#111111", "none") {
            Ok(svg_bytes) => {
                self.qr_preview = Some((node_id, node.name.clone(), link, svg_bytes));
            }
            Err(err) => self.set_notice(format!("生成二维码失败：{err}"), true),
        }
    }

    pub fn create_and_fetch_subscription(&mut self, name_raw: &str, url_raw: &str) -> bool {
        let resolved_url = extract_any_subscription_deep_link(url_raw)
            .unwrap_or_else(|| url_raw.trim().to_string());
        if !(resolved_url.starts_with("http://") || resolved_url.starts_with("https://")) {
            self.set_notice("订阅地址需以 https:// 或 http:// 开头（或 clash:// 链接）", true);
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

        let Some(db) = self.require_db_or_notice() else {
            return false;
        };

        let name = if name_raw.trim().is_empty() {
            derive_subscription_name(&resolved_url, self.bundle.subscriptions.len() + 1)
        } else {
            name_raw.trim().to_string()
        };

        let sub = SubscriptionProfile::new(name.clone(), resolved_url.clone());
        if let Err(err) = db.upsert_subscription(&sub) {
            self.set_notice(format!("保存订阅失败：{err}"), true);
            return false;
        }
        let sub_id = sub.id;
        let ua = sub.user_agent.clone();
        let import_mode = sub.import_mode;
        let pipeline = sub.pipeline.clone();
        self.bundle.subscriptions.push(sub);

        self.bridge.send(GuiCommand::SubscriptionFetch {
            sub_id: Some(sub_id),
            url: resolved_url,
            user_agent: ua,
            group_name: name.clone(),
            import_mode,
            pipeline,
        });
        self.set_notice(format!("正在拉取远程订阅「{name}」..."), false);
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
        self.bridge.send(GuiCommand::SubscriptionFetch {
            sub_id: Some(sub.id),
            url: sub.url,
            user_agent: sub.user_agent,
            group_name: sub.name.clone(),
            import_mode: sub.import_mode,
            pipeline: sub.pipeline,
        });
        self.set_notice(format!("正在更新订阅「{}」...", sub.name), false);
    }

    pub fn toggle_subscription_import_mode(&mut self, sub_id: SubId) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        let Some(sub) = self.bundle.subscriptions.iter_mut().find(|s| s.id == sub_id) else {
            return;
        };
        sub.import_mode = match sub.import_mode {
            SubscriptionImportMode::FullTopology => SubscriptionImportMode::NodesOnly,
            SubscriptionImportMode::NodesOnly => SubscriptionImportMode::FullTopology,
        };
        let mode_label = sub.import_mode.display_name();
        let _ = db.upsert_subscription(sub);
        self.refresh_subscription(sub_id);
        self.set_notice(format!("已切换订阅导入模式为「{mode_label}」并触发重新同步"), false);
    }

    pub fn apply_substore_to_pool(
        &mut self,
        inc_re: &str,
        exc_re: &str,
        ren_from: &str,
        ren_to: &str,
    ) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        let pipe = SubStorePipeline {
            enabled: true,
            include_regex: inc_re.trim().to_string(),
            exclude_regex: exc_re.trim().to_string(),
            rename_pattern: ren_from.trim().to_string(),
            rename_replacement: ren_to.to_string(),
            auto_region_flag: self.substore_auto_flag,
            name_prefix: String::new(),
            name_suffix: String::new(),
            deduplicate: self.substore_dedup,
        };

        // Persist pipeline onto all active subscriptions for future refreshes
        for sub in &mut self.bundle.subscriptions {
            sub.pipeline = pipe.clone();
            let _ = db.upsert_subscription(sub);
        }

        let before = self.bundle.nodes.len();
        let chain_hops: HashSet<NodeId> = self
            .bundle
            .chains
            .iter()
            .flat_map(|c| c.hops.iter().copied())
            .collect();

        let mut transformed = apply_substore_pipeline(self.bundle.nodes.clone(), &pipe);
        let mut kept_ids: HashSet<NodeId> = transformed.iter().map(|n| n.id).collect();
        // Always retain chain-hop nodes in both memory and SQLite so chains remain intact!
        for orig in &self.bundle.nodes {
            if chain_hops.contains(&orig.id) && kept_ids.insert(orig.id) {
                transformed.push(orig.clone());
            }
        }

        let to_delete: Vec<NodeId> = self
            .bundle
            .nodes
            .iter()
            .map(|n| n.id)
            .filter(|oid| !kept_ids.contains(oid))
            .collect();
        if !to_delete.is_empty() {
            let _ = db.delete_nodes_batch(&to_delete);
        }

        self.bundle.nodes = transformed;
        let _ = db.upsert_nodes_batch(&self.bundle.nodes);
        if let OutboundTarget::Node(nid) = self.bundle.runtime.default_outbound
            && !kept_ids.contains(&nid)
        {
            self.bundle.runtime.default_outbound = OutboundTarget::Direct;
            let _ = db.save_runtime_config(&self.bundle.runtime);
        }
        for grp in &mut self.bundle.proxy_groups {
            grp.members.retain(|id| kept_ids.contains(id));
            if let Some(OutboundTarget::Node(nid)) = grp.selected
                && !kept_ids.contains(&nid)
            {
                grp.selected = None;
            }
        }
        let _ = db.upsert_proxy_groups_batch(&self.bundle.proxy_groups);
        for sub in &mut self.bundle.subscriptions {
            sub.node_ids.retain(|id| kept_ids.contains(id));
            let _ = db.upsert_subscription(sub);
        }
        self.cleanup_stale_group_filter();

        let after = self.bundle.nodes.len();
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            format!(
                "Sub-Store 清洗完成：保留并规范化 {after} 个节点（过滤/去重 {} 个）",
                before.saturating_sub(after)
            ),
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
            self.set_notice("暂无启用的远程订阅", false);
            return;
        }
        for sid in subs {
            self.refresh_subscription(sid);
        }
    }

    fn apply_fetched_subscription(
        &mut self,
        sub_id: Option<SubId>,
        group_name: &str,
        url: &str,
        fetched: FetchedSubscription,
    ) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        let sub_idx = sub_id
            .and_then(|id| self.bundle.subscriptions.iter().position(|s| s.id == id))
            .or_else(|| self.bundle.subscriptions.iter().position(|s| s.url == url));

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
        let resolved_sub_id = sub_idx.map(|idx| self.bundle.subscriptions[idx].id);

        if !old_group_ids.is_empty() {
            let old_group_set: HashSet<GroupId> = old_group_ids.iter().copied().collect();
            let _ = db.delete_proxy_groups_batch(&old_group_ids);
            self.bundle
                .proxy_groups
                .retain(|g| !old_group_set.contains(&g.id));
            if let OutboundTarget::Group(gid) = self.bundle.runtime.default_outbound
                && old_group_set.contains(&gid)
            {
                self.bundle.runtime.default_outbound = OutboundTarget::Direct;
            }
        }
        if !old_rule_ids.is_empty() {
            let old_rule_set: HashSet<TrafficRuleId> = old_rule_ids.iter().copied().collect();
            let _ = db.delete_traffic_rules_batch(&old_rule_ids);
            self.bundle
                .traffic_rules
                .retain(|r| !old_rule_set.contains(&r.id));
        }
        if !old_providers.is_empty() {
            let old_prov_set: HashSet<&str> = old_providers.iter().map(String::as_str).collect();
            let _ = db.delete_rule_providers_batch(&old_providers);
            self.bundle
                .rule_providers
                .retain(|p| !old_prov_set.contains(p.name.as_str()));
        }

        if !old_node_ids.is_empty() {
            let chain_hops: HashSet<NodeId> = self
                .bundle
                .chains
                .iter()
                .flat_map(|c| c.hops.iter().copied())
                .collect();
            let deletable_nodes: Vec<NodeId> = old_node_ids
                .into_iter()
                .filter(|nid| !chain_hops.contains(nid))
                .collect();
            if !deletable_nodes.is_empty() {
                let del_set: HashSet<NodeId> = deletable_nodes.iter().copied().collect();
                let _ = db.delete_nodes_batch(&deletable_nodes);
                self.bundle.nodes.retain(|n| !del_set.contains(&n.id));
                if let OutboundTarget::Node(nid) = self.bundle.runtime.default_outbound
                    && del_set.contains(&nid)
                {
                    self.bundle.runtime.default_outbound = OutboundTarget::Direct;
                }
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
                    let _ = db.upsert_proxy_groups_batch(&self.bundle.proxy_groups);
                }
            }
        }

        let target_group = sub_idx
            .map(|idx| self.bundle.subscriptions[idx].name.clone())
            .unwrap_or_else(|| group_name.to_string());

        let mut prepared_nodes = Vec::with_capacity(fetched.nodes.len());
        let mut new_node_ids = Vec::with_capacity(fetched.nodes.len());
        let mut usable_node_ids = Vec::with_capacity(fetched.nodes.len());
        for mut node in fetched.nodes {
            if !coreflow_ir::is_informational_placeholder_node(&node) {
                usable_node_ids.push(node.id);
            }
            node.group = target_group.clone();
            node.source_sub_id = resolved_sub_id;
            prepared_nodes.push(node);
        }
        if db.upsert_nodes_batch(&prepared_nodes).is_ok() {
            for node in &prepared_nodes {
                new_node_ids.push(node.id);
            }
            self.bundle.nodes.extend(prepared_nodes);
        }

        let mut prepared_groups = Vec::with_capacity(fetched.proxy_groups.len() + 1);
        for mut grp in fetched.proxy_groups {
            grp.source_sub_id = resolved_sub_id;
            prepared_groups.push(grp);
        }

        // Auto-synthesize a resilient `UrlTest` failover group when a FullTopology subscription
        // returns raw share links without embedded `proxy-groups`, avoiding brittle single-node pinning!
        let sub_import_mode = sub_idx
            .map(|idx| self.bundle.subscriptions[idx].import_mode)
            .unwrap_or(SubscriptionImportMode::FullTopology);
        if sub_import_mode == SubscriptionImportMode::FullTopology
            && prepared_groups.is_empty()
            && usable_node_ids.len() >= 2
        {
            let mut auto_grp = ProxyGroup::new(
                format!("⚡ {target_group} · 自动优选"),
                ProxyGroupKind::UrlTest,
                usable_node_ids.clone(),
            );
            auto_grp.interval_secs = 180;
            auto_grp.tolerance_ms = 50;
            auto_grp.source_sub_id = resolved_sub_id;
            prepared_groups.push(auto_grp);
        }

        let mut new_group_ids = Vec::with_capacity(prepared_groups.len());
        if db.upsert_proxy_groups_batch(&prepared_groups).is_ok() {
            for grp in &prepared_groups {
                new_group_ids.push(grp.id);
            }
            self.bundle.proxy_groups.extend(prepared_groups);
        }

        let mut prepared_providers = Vec::with_capacity(fetched.rule_providers.len());
        for mut prov in fetched.rule_providers {
            prov.source_sub_id = resolved_sub_id;
            prepared_providers.push(prov);
        }
        let mut new_provider_names = Vec::with_capacity(prepared_providers.len());
        if db.upsert_rule_providers_batch(&prepared_providers).is_ok() {
            let incoming_names: HashSet<&str> =
                prepared_providers.iter().map(|p| p.name.as_str()).collect();
            self.bundle
                .rule_providers
                .retain(|p| !incoming_names.contains(p.name.as_str()));
            for prov in &prepared_providers {
                new_provider_names.push(prov.name.clone());
            }
            self.bundle.rule_providers.extend(prepared_providers);
        }

        let mut prepared_rules = Vec::with_capacity(fetched.traffic_rules.len());
        for mut tr in fetched.traffic_rules {
            tr.source_sub_id = resolved_sub_id;
            prepared_rules.push(tr);
        }
        let mut new_rule_ids = Vec::with_capacity(prepared_rules.len());
        if db.upsert_traffic_rules_batch(&prepared_rules).is_ok() {
            for tr in &prepared_rules {
                new_rule_ids.push(tr.id);
            }
            self.bundle.traffic_rules.extend(prepared_rules);
        }

        if matches!(self.bundle.runtime.default_outbound, OutboundTarget::Direct) {
            if let Some(&first_gid) = new_group_ids.first() {
                self.bundle.runtime.default_outbound = OutboundTarget::Group(first_gid);
                let _ = db.save_runtime_config(&self.bundle.runtime);
            } else if let Some(def_target) = fetched.default_target {
                self.bundle.runtime.default_outbound = def_target;
                let _ = db.save_runtime_config(&self.bundle.runtime);
            } else if let Some(&first_id) = usable_node_ids.first().or_else(|| new_node_ids.first()) {
                self.bundle.runtime.default_outbound = OutboundTarget::Node(first_id);
                let _ = db.save_runtime_config(&self.bundle.runtime);
            }
        }

        if let Some(idx) = sub_idx {
            let sub = &mut self.bundle.subscriptions[idx];
            sub.upload_bytes = fetched.upload_bytes;
            sub.download_bytes = fetched.download_bytes;
            sub.total_bytes = fetched.total_bytes;
            sub.expire_unix = fetched.expire_unix;
            sub.node_ids = new_node_ids.clone();
            sub.group_ids = new_group_ids.clone();
            sub.rule_ids = new_rule_ids.clone();
            sub.provider_names = new_provider_names;
            sub.updated_at = Some(Utc::now());
            let _ = db.upsert_subscription(sub);
        }

        self.cleanup_stale_group_filter();
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            if !new_group_ids.is_empty() || !new_rule_ids.is_empty() {
                format!(
                    "订阅「{}」完整拓扑同步完成：{} 个节点 · {} 个策略组 · {} 条规则",
                    target_group,
                    new_node_ids.len(),
                    new_group_ids.len(),
                    new_rule_ids.len()
                )
            } else {
                format!(
                    "订阅「{}」同步完成，共载入 {} 个节点",
                    target_group,
                    new_node_ids.len()
                )
            },
            false,
        );
    }

    pub fn delete_subscription(&mut self, sub_id: SubId, remove_nodes: bool) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        let Some(pos) = self.bundle.subscriptions.iter().position(|s| s.id == sub_id) else {
            return;
        };
        let sub = self.bundle.subscriptions.remove(pos);
        let _ = db.delete_subscription(sub_id);

        if remove_nodes {
            let mut runtime_dirty = false;
            if !sub.group_ids.is_empty() {
                let grp_set: HashSet<GroupId> = sub.group_ids.iter().copied().collect();
                let _ = db.delete_proxy_groups_batch(&sub.group_ids);
                self.bundle.proxy_groups.retain(|g| !grp_set.contains(&g.id));
                let mut groups_dirty = false;
                for grp in &mut self.bundle.proxy_groups {
                    let prev_sub = grp.sub_groups.len();
                    grp.sub_groups.retain(|sg| !grp_set.contains(sg));
                    if let Some(OutboundTarget::Group(gid)) = grp.selected
                        && grp_set.contains(&gid)
                    {
                        grp.selected = None;
                        groups_dirty = true;
                    }
                    if grp.sub_groups.len() != prev_sub {
                        groups_dirty = true;
                    }
                }
                if groups_dirty {
                    let _ = db.upsert_proxy_groups_batch(&self.bundle.proxy_groups);
                }
                if let OutboundTarget::Group(gid) = self.bundle.runtime.default_outbound
                    && grp_set.contains(&gid)
                {
                    self.bundle.runtime.default_outbound = OutboundTarget::Direct;
                    runtime_dirty = true;
                }
            }
            if !sub.rule_ids.is_empty() {
                let rule_set: HashSet<TrafficRuleId> = sub.rule_ids.iter().copied().collect();
                let _ = db.delete_traffic_rules_batch(&sub.rule_ids);
                self.bundle
                    .traffic_rules
                    .retain(|r| !rule_set.contains(&r.id));
            }
            if !sub.provider_names.is_empty() {
                let prov_set: HashSet<&str> =
                    sub.provider_names.iter().map(String::as_str).collect();
                let _ = db.delete_rule_providers_batch(&sub.provider_names);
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
                let deletable_nodes: Vec<NodeId> = sub
                    .node_ids
                    .iter()
                    .copied()
                    .filter(|nid| !chain_hops.contains(nid))
                    .collect();
                if !deletable_nodes.is_empty() {
                    let del_set: HashSet<NodeId> = deletable_nodes.iter().copied().collect();
                    let _ = db.delete_nodes_batch(&deletable_nodes);
                    self.bundle.nodes.retain(|n| !del_set.contains(&n.id));
                    if let OutboundTarget::Node(nid) = self.bundle.runtime.default_outbound
                        && del_set.contains(&nid)
                    {
                        self.bundle.runtime.default_outbound = OutboundTarget::Direct;
                        runtime_dirty = true;
                    }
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
                        let _ = db.upsert_proxy_groups_batch(&self.bundle.proxy_groups);
                    }
                    for rule in &mut self.bundle.app_rules {
                        if let OutboundTarget::Node(nid) = rule.target
                            && del_set.contains(&nid)
                        {
                            rule.target = OutboundTarget::DefaultOutbound;
                            let _ = db.upsert_app_rule(rule);
                        }
                    }
                    let mut touched_traffic = Vec::new();
                    for rule in &mut self.bundle.traffic_rules {
                        if let OutboundTarget::Node(nid) = rule.target
                            && del_set.contains(&nid)
                        {
                            rule.target = OutboundTarget::DefaultOutbound;
                            touched_traffic.push(rule.clone());
                        }
                    }
                    if !touched_traffic.is_empty() {
                        let _ = db.upsert_traffic_rules_batch(&touched_traffic);
                    }
                }
            }
            if runtime_dirty {
                let _ = db.save_runtime_config(&self.bundle.runtime);
            }
        }

        self.cleanup_stale_group_filter();
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(format!("已删除订阅「{}」", sub.name), false);
    }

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

    pub fn select_filtered_group_members(&mut self, filter_re: &str) {
        let trimmed = filter_re.trim();
        if trimmed.is_empty() {
            self.select_all_filtered_group_members();
            return;
        }
        let mut temp_group = ProxyGroup::new("_filter", ProxyGroupKind::Select, Vec::new());
        temp_group.filter_regex = Some(trimmed.to_string());
        self.selected_group_members = temp_group.resolve_matching_nodes(&self.bundle.nodes);
    }

    pub fn toggle_group_subgroup_draft(&mut self, group_id: GroupId) {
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

    pub fn create_proxy_group(&mut self, name_raw: &str, filter_regex_raw: &str) -> bool {
        let filter_clean = filter_regex_raw.trim();
        if self.selected_group_members.is_empty()
            && self.selected_group_subgroups.is_empty()
            && filter_clean.is_empty()
            && !self.selected_group_include_direct
        {
            self.set_notice(
                "请至少点选 1 个节点/嵌套子策略组，或填写节点名称正则筛选器",
                true,
            );
            return false;
        }
        let Some(db) = self.require_db_or_notice() else {
            return false;
        };
        let label = if name_raw.trim().is_empty() {
            format!("策略组-{}", self.bundle.proxy_groups.len() + 1)
        } else {
            name_raw.trim().to_string()
        };
        let mut group = ProxyGroup::new(
            label.clone(),
            self.selected_group_kind,
            self.selected_group_members.clone(),
        );
        group.sub_groups = self.selected_group_subgroups.clone();
        group.include_direct = self.selected_group_include_direct;
        if !filter_clean.is_empty() {
            group.filter_regex = Some(filter_clean.to_string());
        }
        if let Err(err) = db.upsert_proxy_group(&group) {
            self.set_notice(format!("保存策略组失败：{err}"), true);
            return false;
        }
        self.bundle.proxy_groups.push(group);
        self.selected_group_members.clear();
        self.selected_group_subgroups.clear();
        self.selected_group_include_direct = false;
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(format!("已创建策略组「{label}」"), false);
        true
    }

    pub fn delete_proxy_group(&mut self, group_id: GroupId) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        if let Err(err) = db.delete_proxy_group(group_id) {
            self.set_notice(err.to_string(), true);
            return;
        }
        self.bundle.proxy_groups.retain(|g| g.id != group_id);
        self.selected_group_subgroups.retain(|id| *id != group_id);
        let mut groups_dirty = false;
        for grp in &mut self.bundle.proxy_groups {
            let prev = grp.sub_groups.len();
            grp.sub_groups.retain(|sg| *sg != group_id);
            if grp.selected == Some(OutboundTarget::Group(group_id)) {
                grp.selected = None;
                groups_dirty = true;
            }
            if grp.sub_groups.len() != prev {
                groups_dirty = true;
            }
        }
        if groups_dirty {
            let _ = db.upsert_proxy_groups_batch(&self.bundle.proxy_groups);
        }
        if self.bundle.runtime.default_outbound == OutboundTarget::Group(group_id) {
            self.bundle.runtime.default_outbound = OutboundTarget::Direct;
            let _ = db.save_runtime_config(&self.bundle.runtime);
        }
        for rule in &mut self.bundle.app_rules {
            if rule.target == OutboundTarget::Group(group_id) {
                rule.target = OutboundTarget::DefaultOutbound;
                let _ = db.upsert_app_rule(rule);
            }
        }
        let mut touched_traffic_rules = Vec::new();
        for rule in &mut self.bundle.traffic_rules {
            if rule.target == OutboundTarget::Group(group_id) {
                rule.target = OutboundTarget::DefaultOutbound;
                touched_traffic_rules.push(rule.clone());
            }
        }
        if !touched_traffic_rules.is_empty() {
            let _ = db.upsert_traffic_rules_batch(&touched_traffic_rules);
        }
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice("已删除策略组", false);
    }

    pub fn upsert_node_direct(&mut self, node: coreflow_ir::StandaloneNode) -> bool {
        let Some(db) = self.require_db_or_notice() else {
            return false;
        };
        if let Err(err) = db.upsert_node(&node) {
            self.set_notice(format!("保存节点失败：{err}"), true);
            return false;
        }
        let is_new = !self.bundle.nodes.iter().any(|n| n.id == node.id);
        if let Some(existing) = self.bundle.nodes.iter_mut().find(|n| n.id == node.id) {
            *existing = node.clone();
        } else {
            if matches!(self.bundle.runtime.default_outbound, OutboundTarget::Direct) {
                self.bundle.runtime.default_outbound = OutboundTarget::Node(node.id);
                let _ = db.save_runtime_config(&self.bundle.runtime);
            }
            self.bundle.nodes.push(node.clone());
        }
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            if is_new {
                format!("已新建并加密保存节点「{}」。", node.name)
            } else {
                format!("已更新并加密保存节点「{}」。", node.name)
            },
            false,
        );
        true
    }

    pub fn delete_node(&mut self, node_id: NodeId) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        match db.delete_node(node_id) {
            Ok(()) => {
                self.bundle.nodes.retain(|n| n.id != node_id);
                if self.bundle.runtime.default_outbound == OutboundTarget::Node(node_id) {
                    self.bundle.runtime.default_outbound = OutboundTarget::Direct;
                    let _ = db.save_runtime_config(&self.bundle.runtime);
                }
                for grp in &mut self.bundle.proxy_groups {
                    let mut changed = false;
                    if grp.members.contains(&node_id) {
                        grp.members.retain(|m| *m != node_id);
                        changed = true;
                    }
                    if grp.selected == Some(OutboundTarget::Node(node_id)) {
                        grp.selected = None;
                        changed = true;
                    }
                    if changed {
                        let _ = db.upsert_proxy_group(grp);
                    }
                }
                for sub in &mut self.bundle.subscriptions {
                    if sub.node_ids.contains(&node_id) {
                        sub.node_ids.retain(|id| *id != node_id);
                        let _ = db.upsert_subscription(sub);
                    }
                }
                for rule in &mut self.bundle.app_rules {
                    if rule.target == OutboundTarget::Node(node_id) {
                        rule.target = OutboundTarget::DefaultOutbound;
                        let _ = db.upsert_app_rule(rule);
                    }
                }
                let mut touched_traffic = Vec::new();
                for rule in &mut self.bundle.traffic_rules {
                    if rule.target == OutboundTarget::Node(node_id) {
                        rule.target = OutboundTarget::DefaultOutbound;
                        touched_traffic.push(rule.clone());
                    }
                }
                if !touched_traffic.is_empty() {
                    let _ = db.upsert_traffic_rules_batch(&touched_traffic);
                }
                self.selected_group_members.retain(|id| *id != node_id);
                self.selected_chain_draft.retain(|id| *id != node_id);
                if self.vps_preview.as_ref().map(|(id, _)| *id) == Some(node_id) {
                    self.vps_preview = None;
                }
                if self.qr_preview.as_ref().map(|(id, _, _, _)| *id) == Some(node_id) {
                    self.qr_preview = None;
                }
                self.cleanup_stale_group_filter();
                self.recompute_compat();
                self.reload_if_running();
                self.set_notice("已删除节点。", false);
            }
            Err(err) => self.set_notice(err.to_string(), true),
        }
    }

    pub fn set_default_outbound(&mut self, target: OutboundTarget) {
        self.bundle.runtime.default_outbound = target;
        self.persist_runtime();
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice("已平滑切换默认出口目标。", false);
    }

    pub fn select_group_member(&mut self, group_id: GroupId, target: OutboundTarget) {
        let mut group_name = String::new();
        let mut found = false;
        let db = self.db.clone();
        if let Some(grp) = self
            .bundle
            .proxy_groups
            .iter_mut()
            .find(|g| g.id == group_id)
        {
            grp.selected = Some(target.clone());
            group_name = grp.name.clone();
            found = true;
            if let Some(db) = db.as_deref() {
                let _ = db.upsert_proxy_group(grp);
            }
        }
        if !found {
            return;
        }
        let target_label = self.describe_target(&target);
        if self.service_status.state == ProxyRunState::Running && self.service_connected {
            self.bridge.send(GuiCommand::SelectProxyGroup {
                group_id,
                target,
                bundle: self.scrubbed_bundle(),
            });
        }
        self.set_notice(
            format!("策略组「{group_name}」已无损切换至：{target_label}"),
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
                self.vps_preview = Some((node_id, exported));
            }
            Err(err) => self.set_notice(err.to_string(), true),
        }
    }

    pub fn reload_if_running(&self) {
        if self.service_status.state == ProxyRunState::Running
            && !coreflow_adapter::has_blocking_errors(&self.diagnostics)
        {
            self.bridge
                .send(GuiCommand::ReloadProxy(self.scrubbed_bundle()));
        }
    }

    pub fn trigger_tcping_all(&mut self) {
        if self.bundle.nodes.is_empty() {
            self.set_notice("当前节点池为空", true);
            return;
        }
        let targets = self
            .bundle
            .nodes
            .iter()
            .map(|n| (n.id, n.server.clone(), n.port))
            .collect();
        self.bridge.send(GuiCommand::ProbeTcping(targets));
        self.set_notice(
            format!(
                "正在并发探测 {} 个节点的 TCP 延迟...",
                self.bundle.nodes.len()
            ),
            false,
        );
    }

    pub fn trigger_tcping_single(&mut self, node_id: NodeId) {
        if let Some(node) = self.bundle.nodes.iter().find(|n| n.id == node_id) {
            let name = node.name.clone();
            let target = vec![(node.id, node.server.clone(), node.port)];
            self.bridge.send(GuiCommand::ProbeTcping(target));
            self.set_notice(format!("正在探测节点「{name}」TCP 延迟..."), false);
        }
    }

    pub fn trigger_url_test(&mut self, node_ids: Vec<NodeId>) {
        if self.service_status.state != ProxyRunState::Running {
            self.set_notice("HTTP 204 真连接测速需要先启动代理", true);
            return;
        }
        if node_ids.is_empty() {
            self.set_notice("没有可测速的节点", true);
            return;
        }
        let count = node_ids.len();
        self.bridge.send(GuiCommand::ProbeUrlTest {
            bundle: self.scrubbed_bundle(),
            node_ids,
        });
        self.set_notice(
            format!("正在对 {count} 个目标执行 HTTP 204 真连接测速..."),
            false,
        );
    }

    pub fn trigger_url_test_all(&mut self) {
        let ids: Vec<NodeId> = self.bundle.nodes.iter().map(|n| n.id).collect();
        self.trigger_url_test(ids);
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

    pub fn create_chain_from_draft(&mut self, name: &str) -> bool {
        if self.selected_chain_draft.len() < 2 {
            self.set_notice("链式代理至少需要依次选择 2 个节点（入口中转 → 出口落地）", true);
            return false;
        }
        let Some(db) = self.require_db_or_notice() else {
            return false;
        };
        let label = if name.trim().is_empty() {
            format!("中转落地链-{}", self.bundle.chains.len() + 1)
        } else {
            name.trim().to_string()
        };
        let chain = ProxyChain::new(label, self.selected_chain_draft.clone());
        match db.upsert_chain(&chain) {
            Ok(()) => {
                self.bundle.chains.push(chain);
                self.selected_chain_draft.clear();
                self.recompute_compat();
                self.set_notice("已保存链式代理", false);
                true
            }
            Err(err) => {
                self.set_notice(err.to_string(), true);
                false
            }
        }
    }

    pub fn delete_chain(&mut self, chain_id: ChainId) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        if let Err(err) = db.delete_chain(chain_id) {
            self.set_notice(err.to_string(), true);
            return;
        }
        self.bundle.chains.retain(|c| c.id != chain_id);
        if self.bundle.runtime.default_outbound == OutboundTarget::Chain(chain_id) {
            self.bundle.runtime.default_outbound = OutboundTarget::Direct;
            let _ = db.save_runtime_config(&self.bundle.runtime);
        }
        for rule in &mut self.bundle.app_rules {
            if rule.target == OutboundTarget::Chain(chain_id) {
                rule.target = OutboundTarget::DefaultOutbound;
                let _ = db.upsert_app_rule(rule);
            }
        }
        let mut touched_traffic = Vec::new();
        for rule in &mut self.bundle.traffic_rules {
            if rule.target == OutboundTarget::Chain(chain_id) {
                rule.target = OutboundTarget::DefaultOutbound;
                touched_traffic.push(rule.clone());
            }
        }
        if !touched_traffic.is_empty() {
            let _ = db.upsert_traffic_rules_batch(&touched_traffic);
        }
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice("已删除链式代理", false);
    }

    // ---- App Rules, Traffic/Geo Rules, Rule-Set Providers & On-Demand ----

    pub fn add_app_rule(
        &mut self,
        display_name: String,
        matcher: AppMatcher,
        target: OutboundTarget,
    ) -> bool {
        if self.bundle.app_rules.iter().any(|r| r.matcher == matcher) {
            self.set_notice(format!("「{display_name}」已在分流规则列表中"), false);
            return false;
        }
        let Some(db) = self.require_db_or_notice() else {
            return false;
        };
        let mut rule = AppRule::new(display_name, matcher, target);
        rule.priority = (self.bundle.app_rules.len() as i32 + 1) * 10;
        if let Err(err) = db.upsert_app_rule(&rule) {
            self.set_notice(err.to_string(), true);
            return false;
        }
        self.bundle.app_rules.push(rule);
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice("已添加应用分流规则", false);
        true
    }

    pub fn toggle_app_rule_enabled(&mut self, rule_id: RuleId) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        if let Some(rule) = self.bundle.app_rules.iter_mut().find(|r| r.id == rule_id) {
            rule.enabled = !rule.enabled;
            let _ = db.upsert_app_rule(rule);
        }
        self.recompute_compat();
        self.reload_if_running();
    }

    pub fn toggle_app_rule_dns(&mut self, rule_id: RuleId) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        if let Some(rule) = self.bundle.app_rules.iter_mut().find(|r| r.id == rule_id) {
            rule.force_dns_hijack = !rule.force_dns_hijack;
            let _ = db.upsert_app_rule(rule);
        }
        self.reload_if_running();
    }

    pub fn set_app_rule_target(&mut self, rule_id: RuleId, target: OutboundTarget) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        if let Some(rule) = self.bundle.app_rules.iter_mut().find(|r| r.id == rule_id) {
            rule.target = target;
            let _ = db.upsert_app_rule(rule);
        }
        self.recompute_compat();
        self.reload_if_running();
    }

    pub fn delete_app_rule(&mut self, rule_id: RuleId) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        let _ = db.delete_app_rule(rule_id);
        self.bundle.app_rules.retain(|r| r.id != rule_id);
        self.recompute_compat();
        self.reload_if_running();
    }

    pub fn add_traffic_rule(
        &mut self,
        kind: TrafficRuleKind,
        payload_raw: &str,
        target: OutboundTarget,
    ) -> bool {
        let payload = payload_raw.trim();
        if payload.is_empty() {
            self.set_notice("请输入匹配域名、IP 网段、端口或 Geo 标签", true);
            return false;
        }
        let Some(db) = self.require_db_or_notice() else {
            return false;
        };
        let mut rule = TrafficRule::new(kind, payload, target);
        rule.priority = (self.bundle.traffic_rules.len() as i32 + 1) * 10;
        if matches!(kind, TrafficRuleKind::IpCidr | TrafficRuleKind::GeoIp) {
            rule.no_resolve = true;
        }
        if let Err(err) = db.upsert_traffic_rule(&rule) {
            self.set_notice(err.to_string(), true);
            return false;
        }
        self.bundle.traffic_rules.push(rule);
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(
            format!("已添加 {} 规则：{payload}", kind.clash_type_name()),
            false,
        );
        true
    }

    pub fn toggle_traffic_rule(&mut self, rule_id: TrafficRuleId) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        if let Some(rule) = self
            .bundle
            .traffic_rules
            .iter_mut()
            .find(|r| r.id == rule_id)
        {
            rule.enabled = !rule.enabled;
            let _ = db.upsert_traffic_rule(rule);
        }
        self.recompute_compat();
        self.reload_if_running();
    }

    pub fn set_traffic_rule_target(&mut self, rule_id: TrafficRuleId, target: OutboundTarget) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        if let Some(rule) = self
            .bundle
            .traffic_rules
            .iter_mut()
            .find(|r| r.id == rule_id)
        {
            rule.target = target;
            let _ = db.upsert_traffic_rule(rule);
        }
        self.recompute_compat();
        self.reload_if_running();
    }

    pub fn delete_traffic_rule(&mut self, rule_id: TrafficRuleId) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        let _ = db.delete_traffic_rule(rule_id);
        self.bundle.traffic_rules.retain(|r| r.id != rule_id);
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

        let Some(db) = self.require_db_or_notice() else {
            return;
        };

        if !self.bundle.rule_providers.iter().any(|p| p.name == name) {
            let provider = RuleProvider::new(name, url, behavior, "srs");
            let _ = db.upsert_rule_provider(&provider);
            self.bundle.rule_providers.push(provider);
        }

        let has_rule = self
            .bundle
            .traffic_rules
            .iter()
            .any(|r| r.kind == TrafficRuleKind::RuleSet && r.payload == name);
        if !has_rule {
            let mut rule = TrafficRule::new(TrafficRuleKind::RuleSet, name, target);
            rule.priority = (self.bundle.traffic_rules.len() as i32 + 1) * 10;
            let _ = db.upsert_traffic_rule(&rule);
            self.bundle.traffic_rules.push(rule);
        }

        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(format!("已启用规则集预设「{name}」并关联分流规则"), false);
    }

    pub fn add_custom_rule_provider(&mut self, name_raw: &str, url_raw: &str) -> bool {
        let url = url_raw.trim();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            self.set_notice("规则集地址需以 https:// 或 http:// 开头", true);
            return false;
        }
        let Some(db) = self.require_db_or_notice() else {
            return false;
        };
        let name = if name_raw.trim().is_empty() {
            url.rsplit('/')
                .next()
                .unwrap_or("custom-ruleset")
                .trim_end_matches(".srs")
                .trim_end_matches(".yaml")
                .trim_end_matches(".yml")
                .to_string()
        } else {
            name_raw.trim().to_string()
        };
        let format = if url.ends_with(".srs") { "srs" } else { "yaml" };
        let behavior = if name.contains("ip") { "ipcidr" } else { "domain" };
        let provider = RuleProvider::new(name.clone(), url, behavior, format);
        if let Err(err) = db.upsert_rule_provider(&provider) {
            self.set_notice(err.to_string(), true);
            return false;
        }
        self.bundle.rule_providers.retain(|p| p.name != name);
        self.bundle.rule_providers.push(provider);
        self.reload_if_running();
        self.set_notice(format!("已添加自定义规则集「{name}」"), false);
        true
    }

    pub fn toggle_rule_provider(&mut self, name: &str) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        if let Some(p) = self.bundle.rule_providers.iter_mut().find(|p| p.name == name) {
            p.enabled = !p.enabled;
            let _ = db.upsert_rule_provider(p);
        }
        self.reload_if_running();
    }

    pub fn delete_rule_provider(&mut self, name: &str) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        let _ = db.delete_rule_provider(name);
        self.bundle.rule_providers.retain(|p| p.name != name);
        let orphan_rules: Vec<TrafficRuleId> = self
            .bundle
            .traffic_rules
            .iter()
            .filter(|r| r.kind == TrafficRuleKind::RuleSet && r.payload == name)
            .map(|r| r.id)
            .collect();
        if !orphan_rules.is_empty() {
            let _ = db.delete_traffic_rules_batch(&orphan_rules);
            let del_set: HashSet<TrafficRuleId> = orphan_rules.into_iter().collect();
            self.bundle
                .traffic_rules
                .retain(|r| !del_set.contains(&r.id));
        }
        self.recompute_compat();
        self.reload_if_running();
        self.set_notice(format!("已移除规则集「{name}」及其关联规则"), false);
    }

    pub fn refresh_all_rule_providers(&mut self) {
        if self.bundle.rule_providers.is_empty() {
            self.set_notice("当前未配置任何远程规则集", false);
            return;
        }
        self.bridge.send(GuiCommand::RefreshRuleProviders {
            providers: self.bundle.rule_providers.clone(),
            mirror_prefix: (!self.bundle.runtime.github_mirror.trim().is_empty())
                .then(|| self.bundle.runtime.github_mirror.clone()),
        });
        self.set_notice("正在后台同步更新全部规则集...", false);
    }

    pub fn add_on_demand_rule(&mut self, ssid_input_raw: &str) -> bool {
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
                    self.set_notice("请输入目标 Wi-Fi SSID 名称", true);
                    return false;
                }
                OnDemandNetworkType::WifiSsid(ssid.trim().to_string())
            }
            OnDemandNetDraft::AnyWifi => OnDemandNetworkType::AnyWifi,
            OnDemandNetDraft::Ethernet => OnDemandNetworkType::Ethernet,
        };

        let Some(db) = self.require_db_or_notice() else {
            return false;
        };
        let name = format!("{} → {}", net_type.summary(), self.draft_ondemand_action.summary());
        let rule = OnDemandRule::new(name.clone(), net_type, self.draft_ondemand_action.clone());
        if let Err(err) = db.upsert_on_demand_rule(&rule) {
            self.set_notice(err.to_string(), true);
            return false;
        }
        self.bundle.on_demand_rules.push(rule);
        self.evaluate_on_demand_rules();
        self.set_notice(format!("已添加按需连接策略：{name}"), false);
        true
    }

    pub fn toggle_on_demand_rule(&mut self, rule_id: Uuid) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        if let Some(r) = self
            .bundle
            .on_demand_rules
            .iter_mut()
            .find(|r| r.id == rule_id)
        {
            r.enabled = !r.enabled;
            let _ = db.upsert_on_demand_rule(r);
        }
        self.evaluate_on_demand_rules();
    }

    pub fn delete_on_demand_rule(&mut self, rule_id: Uuid) {
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        let _ = db.delete_on_demand_rule(rule_id);
        self.bundle.on_demand_rules.retain(|r| r.id != rule_id);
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

    pub fn update_network_settings(
        &mut self,
        mixed_port_raw: &str,
        domestic_dns: &str,
        remote_dns: &str,
    ) {
        let Ok(port) = mixed_port_raw.trim().parse::<u16>() else {
            self.set_notice("本地混合端口需为 1024–65535 之间的整数", true);
            return;
        };
        if port < 1024 {
            self.set_notice("本地混合端口建议使用 1024 以上的高位端口", true);
            return;
        }
        let dom = domestic_dns.trim();
        let rem = remote_dns.trim();
        if dom.is_empty() || rem.is_empty() {
            self.set_notice("国内与海外 DNS 地址不能为空", true);
            return;
        }
        let Some(db) = self.require_db_or_notice() else {
            return;
        };
        self.bundle.runtime.mixed_port = port;
        self.bundle.runtime.dns.domestic_dns = dom.to_string();
        self.bundle.runtime.dns.remote_dns = rem.to_string();
        if let Err(err) = db.save_runtime_config(&self.bundle.runtime) {
            self.set_notice(format!("保存网络配置失败：{err}"), true);
            return;
        }
        self.reload_if_running();
        self.set_notice("已保存端口与 DNS 设置", false);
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
        self.set_notice(format!("已切换 TUN 协议栈为 {}", stack.display_name()), false);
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
        let trimmed = mirror_raw.trim();
        if !trimmed.is_empty() && !trimmed.starts_with("https://") {
            self.set_notice("自定义 GitHub 镜像加速前缀必须以 https:// 开头", true);
            return;
        }
        self.bundle.runtime.github_mirror = trimmed.to_string();
        self.persist_runtime();
        self.reload_if_running();
        self.set_notice(
            if self.bundle.runtime.github_mirror.is_empty() {
                "已恢复官方直连下载源（不再回退第三方镜像）".to_string()
            } else {
                format!(
                    "已保存自定义 GitHub 镜像加速前缀：{}",
                    self.bundle.runtime.github_mirror
                )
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
            format!("正在下载并校验 {} 官方发布包...", kind.display_name()),
            false,
        );
    }

    pub fn trigger_privileged_daemon_setup(&mut self, install: bool) {
        self.bridge.send(GuiCommand::SetupPrivilegedDaemon { install });
        self.set_notice(
            if install {
                "正在调起系统管理员授权框以安装并启动 TUN 守护服务..."
            } else {
                "正在调起系统管理员授权框以卸载系统级守护服务..."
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
        self.set_notice("正在检查 CoreFlow 新版本...", false);
    }

    pub fn save_config_override(
        &mut self,
        json_patch: &str,
        yaml_append: &str,
        js_script: &str,
        ntp_server: &str,
    ) -> bool {
        let jp = json_patch.trim();
        if !jp.is_empty() {
            match serde_json::from_str::<serde_json::Value>(jp) {
                Ok(serde_json::Value::Object(_)) => {}
                Ok(_) => {
                    self.set_notice("JSON 覆写片段顶层需为 JSON Object（{ ... }）", true);
                    return false;
                }
                Err(err) => {
                    self.set_notice(format!("JSON 覆写片段语法错误：{err}"), true);
                    return false;
                }
            }
        }
        let ym = yaml_append.trim();
        if !ym.is_empty()
            && let Err(err) = coreflow_adapter::validate_yaml_override(ym)
        {
            self.set_notice(format!("YAML 覆写片段语法错误：{err}"), true);
            return false;
        }

        let Some(db) = self.require_db_or_notice() else {
            return false;
        };

        self.bundle.runtime.config_override.json_patch = jp.to_string();
        self.bundle.runtime.config_override.yaml_append = ym.to_string();
        self.bundle.runtime.config_override.js_script = js_script.trim().to_string();
        if !ntp_server.trim().is_empty() {
            self.bundle.runtime.config_override.ntp_server = ntp_server.trim().to_string();
        }
        if let Err(err) = db.save_runtime_config(&self.bundle.runtime) {
            self.set_notice(format!("保存覆写配置失败：{err}"), true);
            return false;
        }
        self.reload_if_running();
        self.set_notice("已保存配置覆写片段", false);
        true
    }

    pub fn request_compiled_config_preview(&mut self) {
        self.bridge.send(GuiCommand::PreviewCompiledConfig {
            bundle: self.scrubbed_bundle(),
            target_core: self.bundle.runtime.active_core,
        });
    }

    pub fn export_encrypted_backup(&mut self, password: &str) {
        if password.len() < 6 {
            self.set_notice("备份加密密码长度不能少于 6 位", true);
            return;
        }
        self.bridge.send(GuiCommand::ExportLocalBackup {
            bundle: self.bundle.clone(),
            password: Zeroizing::new(password.to_string()),
        });
        self.set_notice("正在后台使用 Argon2id + AES-256-GCM 加密导出备份...", false);
    }

    pub fn restore_local_backup(&mut self, password: &str, custom_path_raw: &str) -> bool {
        if password.len() < 6 {
            self.set_notice("请输入至少 6 位备份解密密码", true);
            return false;
        }
        if self.require_db_or_notice().is_none() {
            return false;
        }
        self.bridge.send(GuiCommand::RestoreLocalBackup {
            password: Zeroizing::new(password.to_string()),
            custom_path: custom_path_raw.trim().to_string(),
        });
        self.set_notice("正在后台解密并恢复本地备份...", false);
        true
    }

    pub(crate) fn apply_restored_bundle(&mut self, restored: UnifiedIrBundle) -> Result<(), String> {
        let db = self.db.clone().ok_or_else(|| {
            self.db_init_error
                .clone()
                .unwrap_or_else(|| "数据库不可用（只读保护模式）".to_string())
        })?;
        db.restore_bundle(&restored).map_err(|e| e.to_string())?;
        self.bundle = db.load_bundle().unwrap_or(restored);
        self.ui_lang = UiLang::from_code(&self.bundle.runtime.config_override.ui_language);
        macos_integration::set_dock_icon_hidden(self.bundle.runtime.hide_dock_icon);
        self.sync_inputs_pending = true;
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
        let u = url.trim();
        let is_local_http = u.starts_with("http://127.0.0.1")
            || u.starts_with("http://localhost")
            || u.starts_with("http://[::1]");
        if !u.is_empty() && !u.starts_with("https://") && !is_local_http {
            self.set_notice(
                "WebDAV 服务器地址必须使用 https:// 加密传输（本地调试 localhost 除外）",
                true,
            );
            return false;
        }
        let Some(db) = self.require_db_or_notice() else {
            return false;
        };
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
        if let Err(err) = db.save_runtime_config(&self.bundle.runtime) {
            self.set_notice(format!("保存 WebDAV 配置失败：{err}"), true);
            return false;
        }
        self.set_notice("已加密保存 WebDAV 同步凭据", false);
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
        if url.trim().is_empty() {
            self.set_notice("请先填写 WebDAV 服务器地址", true);
            return;
        }
        if backup_pw.len() < 6 {
            self.set_notice("请输入至少 6 位备份加密密码后再上传至云端", true);
            return;
        }
        if !self.save_webdav_settings(url, username, password, remote_path) {
            return;
        }
        self.bridge.send(GuiCommand::WebDavUploadBundle {
            bundle: self.bundle.clone(),
            config: self.bundle.runtime.webdav.clone(),
            backup_password: Zeroizing::new(backup_pw.to_string()),
        });
        self.set_notice("正在后台加密并上传备份至 WebDAV 云端...", false);
    }

    pub fn trigger_webdav_download(
        &mut self,
        url: &str,
        username: &str,
        password: &str,
        remote_path: &str,
        backup_pw: &str,
    ) {
        if url.trim().is_empty() {
            self.set_notice("请先填写 WebDAV 服务器地址", true);
            return;
        }
        if backup_pw.len() < 6 {
            self.set_notice("请输入至少 6 位备份解密密码后再从云端恢复", true);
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
        self.set_notice("正在从 WebDAV 云端拉取加密备份...", false);
    }

    pub fn export_sanitized_diagnostics(&mut self) {
        let dir = CoreFlowStore::default_data_dir().join("diagnostics");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join(format!(
            "coreflow-diag-{}.log",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        ));
        let mut out = String::new();
        out.push_str(&format!(
            "CoreFlow Diagnostics | core={:?} | routing={:?} | mode={:?} | nodes={} | subs={} | groups={} | chains={} | app_rules={} | traffic_rules={}\n",
            self.bundle.runtime.active_core,
            self.bundle.runtime.routing_mode,
            self.bundle.runtime.engine_mode,
            self.bundle.nodes.len(),
            self.bundle.subscriptions.len(),
            self.bundle.proxy_groups.len(),
            self.bundle.chains.len(),
            self.bundle.app_rules.len(),
            self.bundle.traffic_rules.len(),
        ));
        for entry in &self.logs {
            out.push_str(&format!(
                "[{}] [{:?}] [{}] {}\n",
                entry.timestamp.with_timezone(&chrono::Local).format("%H:%M:%S"),
                entry.level,
                entry.source,
                sanitize_log_line(&entry.message)
            ));
        }
        match write_private_file(&path, out.as_bytes()) {
            Ok(()) => self.set_notice(format!("已导出脱敏诊断日志（0600）：{}", path.display()), false),
            Err(err) => self.set_notice(format!("导出诊断日志失败：{err}"), true),
        }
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
