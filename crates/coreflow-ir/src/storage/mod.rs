use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use regex::Regex;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use uuid::Uuid;

use crate::{
    AppRule, ChainId, CoreBinary, GroupId, IrError, NodeId, NodeSecretPayload, OnDemandRule,
    OutboundTarget, ProxyChain, ProxyGroup, Result, RuleId, RuleProvider, RuntimeConfig,
    SecretVault, StandaloneNode, SubId, SubscriptionProfile, TrafficRule, TrafficRuleId,
    UnifiedIrBundle, disambiguate_subscription_rule_providers, rewrite_traffic_rule_provider_refs,
    scoped_rule_provider_name,
};

pub struct CoreFlowStore {
    conn: Mutex<Connection>,
    read_conn: Option<Mutex<Connection>>,
    vault: SecretVault,
    db_path: PathBuf,
}

const CURRENT_SCHEMA_VERSION: u32 = 3;
const MAX_LATENCY_HISTORY_ROWS: i64 = 5_000;

fn harden_unix_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path
            .symlink_metadata()
            .is_ok_and(|m| !m.file_type().is_symlink())
        {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        }
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

fn target_is_deleted(
    target: &OutboundTarget,
    deleted_nodes: &HashSet<NodeId>,
    deleted_groups: &HashSet<GroupId>,
    deleted_chains: &HashSet<ChainId>,
) -> bool {
    match target {
        OutboundTarget::Node(nid) => deleted_nodes.contains(nid),
        OutboundTarget::Group(gid) => deleted_groups.contains(gid),
        OutboundTarget::Chain(cid) => deleted_chains.contains(cid),
        _ => false,
    }
}

impl CoreFlowStore {
    pub fn default_data_dir() -> PathBuf {
        dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("CoreFlow")
    }

    pub fn open_default() -> Result<Self> {
        let dir = Self::default_data_dir();
        fs::create_dir_all(&dir).map_err(|e| {
            IrError::Storage(crate::trf!(
                "创建数据目录失败: {e}",
                "Failed to create the data directory: {e}"
            ))
        })?;
        harden_unix_mode(&dir, 0o700);
        let vault = SecretVault::open_default(&dir)?;
        Self::open_with_vault(dir.join("coreflow.db"), vault)
    }

    pub fn open_with_vault(db_path: impl Into<PathBuf>, vault: SecretVault) -> Result<Self> {
        let db_path = db_path.into();
        let is_memory = db_path.as_os_str() == ":memory:";
        if !is_memory
            && let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                IrError::Storage(crate::trf!(
                    "创建数据库目录失败: {e}",
                    "Failed to create the database directory: {e}"
                ))
            })?;
            harden_unix_mode(parent, 0o700);
        }
        let conn = Connection::open(&db_path).map_err(|e| {
            IrError::Storage(crate::trf!(
                "打开 SQLite 数据库失败: {e}",
                "Failed to open the SQLite database: {e}"
            ))
        })?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|e| {
            IrError::Storage(crate::trf!(
                "配置 SQLite WAL 失败: {e}",
                "Failed to configure SQLite WAL: {e}"
            ))
        })?;
        if !is_memory {
            harden_unix_mode(&db_path, 0o600);
            if let Some(name) = db_path.file_name().and_then(|s| s.to_str()) {
                harden_unix_mode(&db_path.with_file_name(format!("{name}-wal")), 0o600);
                harden_unix_mode(&db_path.with_file_name(format!("{name}-shm")), 0o600);
            }
        }

        let mut store = Self {
            conn: Mutex::new(conn),
            read_conn: None,
            vault,
            db_path: db_path.clone(),
        };
        store.migrate()?;

        if !is_memory
            && let Ok(rconn) = Connection::open_with_flags(
                &db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            && rconn
                .execute_batch(
                    "PRAGMA busy_timeout = 5000;
                     PRAGMA query_only = ON;",
                )
                .is_ok()
        {
            store.read_conn = Some(Mutex::new(rconn));
        }

        Ok(store)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn with_read_conn<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&mut Connection) -> Result<T>,
    {
        if let Some(rmux) = &self.read_conn {
            let mut rconn = rmux.lock();
            f(&mut rconn)
        } else {
            let mut wconn = self.conn.lock();
            f(&mut wconn)
        }
    }

    fn migrate(&self) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启迁移事务失败: {e}",
                "Failed to begin the migration transaction: {e}"
            ))
        })?;

        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );",
        )
        .map_err(|e| {
            IrError::Storage(crate::trf!(
                "初始化 schema_meta 失败: {e}",
                "Failed to initialize schema_meta: {e}"
            ))
        })?;

        let existing_ver: Option<u32> = tx
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'version'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| {
                IrError::Storage(crate::trf!(
                    "读取数据库版本失败: {e}",
                    "Failed to read the database version: {e}"
                ))
            })?
            .and_then(|v| v.trim().parse::<u32>().ok());

        if let Some(ver) = existing_ver
            && ver > CURRENT_SCHEMA_VERSION
        {
            return Err(IrError::Storage(crate::trf!(
                "数据库架构版本 v{ver} 高于当前程序支持的版本 v{CURRENT_SCHEMA_VERSION}，请升级 CoreFlow",
                "Database schema v{ver} is newer than the supported v{CURRENT_SCHEMA_VERSION}; upgrade CoreFlow"
            )));
        }

        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                grp TEXT NOT NULL,
                protocol TEXT NOT NULL,
                public_json TEXT NOT NULL,
                secret_blob BLOB NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS proxy_chains (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                chain_json TEXT NOT NULL,
                hop_targets_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS app_rules (
                id TEXT PRIMARY KEY,
                priority INTEGER NOT NULL,
                enabled INTEGER NOT NULL,
                rule_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS core_binaries (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                version TEXT NOT NULL,
                binary_json TEXT NOT NULL,
                is_active INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS runtime_settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS latency_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                tcping_ms INTEGER,
                http204_ms INTEGER,
                checked_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_latency_history_node_time
                ON latency_history (node_id, checked_at DESC);
            CREATE TABLE IF NOT EXISTS secret_kv (
                key TEXT PRIMARY KEY,
                secret_blob BLOB NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS subscriptions (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                sub_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS proxy_groups (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                group_json TEXT NOT NULL,
                ordered_entries_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS traffic_rules (
                id TEXT PRIMARY KEY,
                priority INTEGER NOT NULL,
                enabled INTEGER NOT NULL,
                rule_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS rule_providers (
                name TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL,
                provider_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS on_demand_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                rule_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );",
        )
        .map_err(|e| {
            IrError::Storage(crate::trf!(
                "执行数据库迁移失败: {e}",
                "Database migration failed: {e}"
            ))
        })?;

        Self::ensure_column_exists(
            &tx,
            "proxy_groups",
            "ordered_entries_json",
            "TEXT NOT NULL DEFAULT '[]'",
        )?;
        Self::ensure_column_exists(
            &tx,
            "proxy_chains",
            "hop_targets_json",
            "TEXT NOT NULL DEFAULT '[]'",
        )?;

        tx.execute(
            "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('version', ?1)",
            params![CURRENT_SCHEMA_VERSION.to_string()],
        )
        .map_err(|e| {
            IrError::Storage(crate::trf!(
                "更新数据库版本号失败: {e}",
                "Failed to update the database version: {e}"
            ))
        })?;

        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交数据库迁移事务失败: {e}",
                "Failed to commit the migration transaction: {e}"
            ))
        })?;
        Ok(())
    }

    fn ensure_column_exists(
        tx: &Connection,
        table: &str,
        column: &str,
        col_def: &str,
    ) -> Result<()> {
        let mut stmt = tx
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let exists = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| IrError::Storage(e.to_string()))?
            .any(|name_res| name_res.is_ok_and(|nm| nm.eq_ignore_ascii_case(column)));
        drop(stmt);
        if !exists {
            tx.execute_batch(&format!(
                "ALTER TABLE {table} ADD COLUMN {column} {col_def};"
            ))
            .map_err(|e| {
                IrError::Storage(crate::trf!(
                    "迁移列 {table}.{column} 失败: {e}",
                    "Failed to migrate column {table}.{column}: {e}"
                ))
            })?;
        }
        Ok(())
    }

    /// Cascades cleanup of deleted `NodeId`, `GroupId`, and `ChainId` references across
    /// `proxy_groups`, `nodes` (`dial_opts.dialer`), `app_rules`, `traffic_rules`, `subscriptions`,
    /// and `runtime_settings`.
    fn cascade_cleanup_deleted_targets_in_tx(
        &self,
        tx: &Connection,
        deleted_nodes: &HashSet<NodeId>,
        deleted_groups: &HashSet<GroupId>,
        deleted_chains: &HashSet<ChainId>,
    ) -> Result<()> {
        if deleted_nodes.is_empty() && deleted_groups.is_empty() && deleted_chains.is_empty() {
            return Ok(());
        }
        let now = Utc::now().to_rfc3339();

        // 1. Clean `proxy_groups` (`members`, `sub_groups`, `chains`, `ordered_entries`, `selected`)
        let groups = Self::read_proxy_groups_with_conn(tx)?;
        {
            let mut upd = tx
                .prepare_cached(
                    "UPDATE proxy_groups SET group_json = ?1, ordered_entries_json = ?2, updated_at = ?3 WHERE id = ?4",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for mut g in groups {
                let mut changed = false;
                if !deleted_nodes.is_empty() {
                    let before = g.members.len();
                    g.members.retain(|nid| !deleted_nodes.contains(nid));
                    changed |= g.members.len() != before;
                }
                if !deleted_groups.is_empty() {
                    let before = g.sub_groups.len();
                    g.sub_groups.retain(|gid| !deleted_groups.contains(gid));
                    changed |= g.sub_groups.len() != before;
                }
                if !deleted_chains.is_empty() {
                    let before = g.chains.len();
                    g.chains.retain(|cid| !deleted_chains.contains(cid));
                    changed |= g.chains.len() != before;
                }
                if !g.ordered_entries.is_empty() {
                    let before = g.ordered_entries.len();
                    g.ordered_entries.retain(|t| {
                        !target_is_deleted(t, deleted_nodes, deleted_groups, deleted_chains)
                    });
                    changed |= g.ordered_entries.len() != before;
                }
                if let Some(sel) = &g.selected
                    && target_is_deleted(sel, deleted_nodes, deleted_groups, deleted_chains)
                {
                    g.selected = None;
                    changed = true;
                }
                if changed {
                    let json = serde_json::to_string(&g)
                        .map_err(|e| IrError::Serialization(e.to_string()))?;
                    let ord_json = serde_json::to_string(&g.ordered_entries)
                        .map_err(|e| IrError::Serialization(e.to_string()))?;
                    upd.execute(params![json, ord_json, &now, g.id.to_string()])
                        .map_err(|e| IrError::Storage(e.to_string()))?;
                }
            }
        }

        // 1b. Scrub dangling `node.dial_opts.dialer = None` on surviving nodes without re-encrypting secrets.
        {
            let node_rows: Vec<(String, String)> = {
                let mut stmt = tx
                    .prepare("SELECT id, public_json FROM nodes")
                    .map_err(|e| IrError::Storage(e.to_string()))?;
                let mapped = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(|e| IrError::Storage(e.to_string()))?;
                mapped
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| IrError::Storage(e.to_string()))?
            };
            let mut upd_node = tx
                .prepare_cached("UPDATE nodes SET public_json = ?1, updated_at = ?2 WHERE id = ?3")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (id_str, pub_json) in node_rows {
                let mut node: StandaloneNode = serde_json::from_str(&pub_json)
                    .map_err(|e| IrError::Serialization(e.to_string()))?;
                if let Some(dialer) = &node.dial_opts.dialer
                    && target_is_deleted(dialer, deleted_nodes, deleted_groups, deleted_chains)
                {
                    node.dial_opts.dialer = None;
                    let new_json = serde_json::to_string(&node)
                        .map_err(|e| IrError::Serialization(e.to_string()))?;
                    upd_node
                        .execute(params![new_json, &now, id_str])
                        .map_err(|e| IrError::Storage(e.to_string()))?;
                }
            }
        }

        // 2. Clean `app_rules` (reset dangling target to `DefaultOutbound` so user app rules stay intact)
        let app_rules = Self::read_app_rules_with_conn(tx)?;
        {
            let mut upd = tx
                .prepare_cached(
                    "UPDATE app_rules SET rule_json = ?1, updated_at = ?2 WHERE id = ?3",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for mut r in app_rules {
                if target_is_deleted(&r.target, deleted_nodes, deleted_groups, deleted_chains) {
                    r.target = OutboundTarget::DefaultOutbound;
                    let json = serde_json::to_string(&r)
                        .map_err(|e| IrError::Serialization(e.to_string()))?;
                    upd.execute(params![json, &now, r.id.to_string()])
                        .map_err(|e| IrError::Storage(e.to_string()))?;
                }
            }
        }

        // 3. Clean `traffic_rules`:
        // - User custom rules (`source_sub_id.is_none()`) are NEVER deleted; rewrite dangling target to `DefaultOutbound`.
        // - Subscription rules (`source_sub_id.is_some()`) targeting deleted entities are removed.
        let mut deleted_rule_ids: HashSet<Uuid> = HashSet::new();
        let traffic_rules = Self::read_traffic_rules_with_conn(tx)?;
        {
            let mut del = tx
                .prepare_cached("DELETE FROM traffic_rules WHERE id = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut upd = tx
                .prepare_cached(
                    "UPDATE traffic_rules SET rule_json = ?1, updated_at = ?2 WHERE id = ?3",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for mut tr in traffic_rules {
                if target_is_deleted(&tr.target, deleted_nodes, deleted_groups, deleted_chains) {
                    if tr.source_sub_id.is_none() {
                        tr.target = OutboundTarget::DefaultOutbound;
                        let json = serde_json::to_string(&tr)
                            .map_err(|e| IrError::Serialization(e.to_string()))?;
                        upd.execute(params![json, &now, tr.id.to_string()])
                            .map_err(|e| IrError::Storage(e.to_string()))?;
                    } else {
                        deleted_rule_ids.insert(tr.id);
                        del.execute(params![tr.id.to_string()])
                            .map_err(|e| IrError::Storage(e.to_string()))?;
                    }
                }
            }
        }

        // 4. Clean `subscriptions` (`node_ids`, `group_ids`, `rule_ids`)
        if !deleted_nodes.is_empty() || !deleted_groups.is_empty() || !deleted_rule_ids.is_empty() {
            let mut stmt = tx
                .prepare("SELECT id, sub_json FROM subscriptions")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|e| IrError::Storage(e.to_string()))?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut upd = tx
                .prepare_cached(
                    "UPDATE subscriptions SET sub_json = ?1, updated_at = ?2 WHERE id = ?3",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (id_str, raw_json) in rows {
                let mut sub: SubscriptionProfile = serde_json::from_str(&raw_json)
                    .map_err(|e| IrError::Serialization(e.to_string()))?;
                let b_n = sub.node_ids.len();
                let b_g = sub.group_ids.len();
                let b_r = sub.rule_ids.len();
                sub.node_ids.retain(|id| !deleted_nodes.contains(id));
                sub.group_ids.retain(|id| !deleted_groups.contains(id));
                sub.rule_ids.retain(|id| !deleted_rule_ids.contains(id));
                if sub.node_ids.len() != b_n
                    || sub.group_ids.len() != b_g
                    || sub.rule_ids.len() != b_r
                {
                    let new_json = serde_json::to_string(&sub)
                        .map_err(|e| IrError::Serialization(e.to_string()))?;
                    upd.execute(params![new_json, &now, id_str])
                        .map_err(|e| IrError::Storage(e.to_string()))?;
                }
            }
        }

        // 5. Clean `runtime_settings.default_outbound` if it pointed to a deleted entity
        let val: Option<String> = tx
            .query_row(
                "SELECT value_json FROM runtime_settings WHERE key = 'runtime_config'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IrError::Storage(e.to_string()))?;
        if let Some(raw_json) = val {
            let mut rt: RuntimeConfig = serde_json::from_str(&raw_json)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            if target_is_deleted(
                &rt.default_outbound,
                deleted_nodes,
                deleted_groups,
                deleted_chains,
            ) {
                rt.default_outbound = OutboundTarget::Direct;
                let updated_json = serde_json::to_string(&rt)
                    .map_err(|e| IrError::Serialization(e.to_string()))?;
                tx.execute(
                    "UPDATE runtime_settings SET value_json = ?1, updated_at = ?2 WHERE key = 'runtime_config'",
                    params![updated_json, &now],
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            }
        }

        Ok(())
    }

    // ---- Nodes ----

    pub fn upsert_node(&self, node: &StandaloneNode) -> Result<()> {
        let (scrubbed, secrets) = node.split_for_storage();
        let public_json =
            serde_json::to_string(&scrubbed).map_err(|e| IrError::Serialization(e.to_string()))?;
        let aad = format!("node:{}:v1", node.id);
        let secret_blob = self.vault.encrypt_json(&aad, &secrets)?;

        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO nodes (id, name, grp, protocol, public_json, secret_blob, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                grp = excluded.grp,
                protocol = excluded.protocol,
                public_json = excluded.public_json,
                secret_blob = excluded.secret_blob,
                updated_at = excluded.updated_at",
            params![
                node.id.to_string(),
                node.name,
                node.group,
                node.protocol_kind().short_badge(),
                public_json,
                secret_blob,
                node.created_at.to_rfc3339(),
                Utc::now().to_rfc3339(),
            ],
        )
        .map_err(|e| IrError::Storage(crate::trf!("保存节点失败: {e}",
"Failed to save the node: {e}")))?;
        Ok(())
    }

    pub fn list_nodes(&self) -> Result<Vec<StandaloneNode>> {
        self.with_read_conn(|conn| self.read_nodes_with_conn(conn))
    }

    pub fn delete_node(&self, node_id: NodeId) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启删除节点事务失败: {e}",
                "Failed to begin the node deletion transaction: {e}"
            ))
        })?;
        let chains = Self::read_chains_with_conn(&tx)?;
        if let Some(used) = chains.iter().find(|c| c.contains_node(&node_id)) {
            return Err(IrError::InvalidChain(crate::trf!(
                "节点正被链式代理「{}」引用，请先调整或删除对应链路",
                "The node is used by proxy chain \"{}\"; edit or delete that chain first",
                used.name
            )));
        }
        tx.execute(
            "DELETE FROM nodes WHERE id = ?1",
            params![node_id.to_string()],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;
        tx.execute(
            "DELETE FROM latency_history WHERE node_id = ?1",
            params![node_id.to_string()],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;

        let mut deleted_nodes = HashSet::with_capacity(1);
        deleted_nodes.insert(node_id);
        self.cascade_cleanup_deleted_targets_in_tx(
            &tx,
            &deleted_nodes,
            &HashSet::new(),
            &HashSet::new(),
        )?;

        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交删除节点事务失败: {e}",
                "Failed to commit the node deletion: {e}"
            ))
        })?;
        Ok(())
    }

    pub fn upsert_nodes_batch(&self, nodes: &[StandaloneNode]) -> Result<()> {
        if nodes.is_empty() {
            return Ok(());
        }
        let now = Utc::now().to_rfc3339();
        let mut prepared = Vec::with_capacity(nodes.len());
        for node in nodes {
            let (scrubbed, secrets) = node.split_for_storage();
            let public_json = serde_json::to_string(&scrubbed)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            let aad = format!("node:{}:v1", node.id);
            let secret_blob = self.vault.encrypt_json(&aad, &secrets)?;
            prepared.push((node, public_json, secret_blob));
        }

        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启节点批量事务失败: {e}",
                "Failed to begin the node batch transaction: {e}"
            ))
        })?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO nodes (id, name, grp, protocol, public_json, secret_blob, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        grp = excluded.grp,
                        protocol = excluded.protocol,
                        public_json = excluded.public_json,
                        secret_blob = excluded.secret_blob,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (node, public_json, secret_blob) in prepared {
                stmt.execute(params![
                    node.id.to_string(),
                    node.name,
                    node.group,
                    node.protocol_kind().short_badge(),
                    public_json,
                    secret_blob,
                    node.created_at.to_rfc3339(),
                    &now,
                ])
                .map_err(|e| {
                    IrError::Storage(crate::trf!(
                        "批量保存节点失败: {e}",
                        "Failed to save nodes: {e}"
                    ))
                })?;
            }
        }
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交节点批量事务失败: {e}",
                "Failed to commit the node batch: {e}"
            ))
        })?;
        Ok(())
    }

    /// Deletes all requested nodes not currently referenced by an active `ProxyChain`, cascading
    /// cleanup across groups/rules/subscriptions/runtime, and returns any skipped chain-referenced `NodeId`s.
    pub fn delete_nodes_batch(&self, node_ids: &[NodeId]) -> Result<Vec<NodeId>> {
        if node_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启节点批量删除事务失败: {e}",
                "Failed to begin the node batch deletion: {e}"
            ))
        })?;
        let chains = Self::read_chains_with_conn(&tx)?;
        let chain_hops: HashSet<NodeId> = chains
            .iter()
            .flat_map(|c| c.referenced_node_ids())
            .collect();
        let mut deleted_nodes: HashSet<NodeId> = HashSet::with_capacity(node_ids.len());
        let mut skipped_chain_nodes: Vec<NodeId> = Vec::new();
        {
            let mut stmt = tx
                .prepare_cached("DELETE FROM nodes WHERE id = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut hist_stmt = tx
                .prepare_cached("DELETE FROM latency_history WHERE node_id = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for &nid in node_ids {
                if chain_hops.contains(&nid) {
                    skipped_chain_nodes.push(nid);
                } else {
                    let id_str = nid.to_string();
                    stmt.execute(params![&id_str])
                        .map_err(|e| IrError::Storage(e.to_string()))?;
                    hist_stmt
                        .execute(params![&id_str])
                        .map_err(|e| IrError::Storage(e.to_string()))?;
                    deleted_nodes.insert(nid);
                }
            }
        }
        self.cascade_cleanup_deleted_targets_in_tx(
            &tx,
            &deleted_nodes,
            &HashSet::new(),
            &HashSet::new(),
        )?;
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交节点批量删除事务失败: {e}",
                "Failed to commit the node batch deletion: {e}"
            ))
        })?;
        Ok(skipped_chain_nodes)
    }

    /// Updates `public_json` probe cache and appends `latency_history` rows in a single SQLite
    /// transaction without re-encrypting unchanged node secrets.
    pub fn record_probe_results_batch(
        &self,
        updates: &[(&StandaloneNode, DateTime<Utc>)],
    ) -> Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        let now = Utc::now().to_rfc3339();
        let mut serialized = Vec::with_capacity(updates.len());
        for (node, checked_at) in updates {
            let (scrubbed, _) = node.split_for_storage();
            let public_json = serde_json::to_string(&scrubbed)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            serialized.push((*node, public_json, checked_at.to_rfc3339()));
        }

        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启测速回写事务失败: {e}",
                "Failed to begin the latency write-back transaction: {e}"
            ))
        })?;
        {
            let mut upd_stmt = tx
                .prepare_cached("UPDATE nodes SET public_json = ?1, updated_at = ?2 WHERE id = ?3")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut hist_stmt = tx
                .prepare_cached(
                    "INSERT INTO latency_history (node_id, tcping_ms, http204_ms, checked_at)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;

            for (node, public_json, checked_str) in serialized {
                let id_str = node.id.to_string();
                upd_stmt
                    .execute(params![public_json, &now, &id_str])
                    .map_err(|e| IrError::Storage(e.to_string()))?;
                hist_stmt
                    .execute(params![
                        &id_str,
                        node.probe_cache.tcping_ms.map(i64::from),
                        node.probe_cache.http204_ms.map(i64::from),
                        checked_str,
                    ])
                    .map_err(|e| IrError::Storage(e.to_string()))?;
            }
            Self::prune_latency_history_in_tx(&tx)?;
        }
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交测速回写事务失败: {e}",
                "Failed to commit the latency write-back: {e}"
            ))
        })?;
        Ok(())
    }

    fn prune_latency_history_in_tx(tx: &Connection) -> Result<()> {
        tx.execute(
            "DELETE FROM latency_history
             WHERE id <= COALESCE(
                 (SELECT id FROM latency_history ORDER BY id DESC LIMIT 1 OFFSET ?1),
                 0
             )",
            params![MAX_LATENCY_HISTORY_ROWS],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;
        Ok(())
    }

    // ---- Chains ----

    fn read_nodes_with_conn(&self, conn: &Connection) -> Result<Vec<StandaloneNode>> {
        let mut stmt = conn
            .prepare("SELECT id, public_json, secret_blob FROM nodes ORDER BY created_at ASC")
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                let id: String = row.get(0)?;
                let public_json: String = row.get(1)?;
                let secret_blob: Vec<u8> = row.get(2)?;
                Ok((id, public_json, secret_blob))
            })
            .map_err(|e| IrError::Storage(e.to_string()))?;

        let mut nodes = Vec::new();
        for row in rows {
            let (id, public_json, secret_blob) =
                row.map_err(|e| IrError::Storage(e.to_string()))?;
            let mut node: StandaloneNode = serde_json::from_str(&public_json)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            let aad = format!("node:{id}:v1");
            let secrets: NodeSecretPayload = self.vault.decrypt_json(&aad, &secret_blob)?;
            node.rehydrate_secrets(secrets);
            nodes.push(node);
        }
        Ok(nodes)
    }

    /// Reads only `public_json` for specific `NodeId`s (zero full-table scan, zero AES-256-GCM decryption).
    fn read_public_nodes_by_ids_with_conn(
        conn: &Connection,
        ids: &HashSet<NodeId>,
    ) -> Result<HashMap<NodeId, StandaloneNode>> {
        let mut out = HashMap::with_capacity(ids.len());
        if ids.is_empty() {
            return Ok(out);
        }
        let mut stmt = conn
            .prepare_cached("SELECT public_json FROM nodes WHERE id = ?1")
            .map_err(|e| IrError::Storage(e.to_string()))?;
        for &id in ids {
            let raw_opt: Option<String> = stmt
                .query_row(params![id.to_string()], |row| row.get(0))
                .optional()
                .map_err(|e| IrError::Storage(e.to_string()))?;
            if let Some(public_json) = raw_opt {
                let node: StandaloneNode = serde_json::from_str(&public_json)
                    .map_err(|e| IrError::Serialization(e.to_string()))?;
                out.insert(id, node);
            }
        }
        Ok(out)
    }

    fn read_chains_with_conn(conn: &Connection) -> Result<Vec<ProxyChain>> {
        let mut stmt = conn
            .prepare(
                "SELECT chain_json, hop_targets_json FROM proxy_chains ORDER BY created_at ASC",
            )
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let mut chains = Vec::new();
        for row in rows {
            let (json, hop_targets_json) = row.map_err(|e| IrError::Storage(e.to_string()))?;
            let mut chain: ProxyChain =
                serde_json::from_str(&json).map_err(|e| IrError::Serialization(e.to_string()))?;
            if chain.hop_targets.is_empty()
                && !hop_targets_json.trim().is_empty()
                && let Ok(ht) = serde_json::from_str::<Vec<OutboundTarget>>(&hop_targets_json)
                && !ht.is_empty()
            {
                chain.hop_targets = ht;
            }
            chains.push(chain);
        }
        Ok(chains)
    }

    pub fn upsert_chain(&self, chain: &ProxyChain) -> Result<()> {
        let json =
            serde_json::to_string(chain).map_err(|e| IrError::Serialization(e.to_string()))?;
        let hop_targets_json = serde_json::to_string(&chain.hop_targets)
            .map_err(|e| IrError::Serialization(e.to_string()))?;
        let hop_ids: HashSet<NodeId> = chain.referenced_node_ids().into_iter().collect();
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启链式代理事务失败: {e}",
                "Failed to begin the proxy chain transaction: {e}"
            ))
        })?;
        let hop_nodes = Self::read_public_nodes_by_ids_with_conn(&tx, &hop_ids)?;
        chain.validate(&hop_nodes)?;
        tx.execute(
            "INSERT INTO proxy_chains (id, name, chain_json, hop_targets_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                chain_json = excluded.chain_json,
                hop_targets_json = excluded.hop_targets_json,
                updated_at = excluded.updated_at",
            params![
                chain.id.to_string(),
                chain.name,
                json,
                hop_targets_json,
                chain.created_at.to_rfc3339(),
                Utc::now().to_rfc3339(),
            ],
        )
        .map_err(|e| {
            IrError::Storage(crate::trf!(
                "保存链式代理失败: {e}",
                "Failed to save the proxy chain: {e}"
            ))
        })?;
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交链式代理事务失败: {e}",
                "Failed to commit the proxy chain: {e}"
            ))
        })?;
        Ok(())
    }

    pub fn list_chains(&self) -> Result<Vec<ProxyChain>> {
        self.with_read_conn(|conn| Self::read_chains_with_conn(conn))
    }

    pub fn delete_chain(&self, chain_id: ChainId) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启删除链路事务失败: {e}",
                "Failed to begin the chain deletion transaction: {e}"
            ))
        })?;
        tx.execute(
            "DELETE FROM proxy_chains WHERE id = ?1",
            params![chain_id.to_string()],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;
        let mut deleted_chains = HashSet::with_capacity(1);
        deleted_chains.insert(chain_id);
        self.cascade_cleanup_deleted_targets_in_tx(
            &tx,
            &HashSet::new(),
            &HashSet::new(),
            &deleted_chains,
        )?;
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交删除链路事务失败: {e}",
                "Failed to commit the chain deletion: {e}"
            ))
        })?;
        Ok(())
    }

    // ---- App Rules ----

    fn read_app_rules_with_conn(conn: &Connection) -> Result<Vec<AppRule>> {
        let mut stmt = conn
            .prepare("SELECT rule_json FROM app_rules ORDER BY priority ASC, created_at ASC")
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let mut rules = Vec::new();
        for row in rows {
            let json = row.map_err(|e| IrError::Storage(e.to_string()))?;
            let rule: AppRule =
                serde_json::from_str(&json).map_err(|e| IrError::Serialization(e.to_string()))?;
            rules.push(rule);
        }
        Ok(rules)
    }

    pub fn upsert_app_rule(&self, rule: &AppRule) -> Result<()> {
        let json =
            serde_json::to_string(rule).map_err(|e| IrError::Serialization(e.to_string()))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO app_rules (id, priority, enabled, rule_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                priority = excluded.priority,
                enabled = excluded.enabled,
                rule_json = excluded.rule_json,
                updated_at = excluded.updated_at",
            params![
                rule.id.to_string(),
                rule.priority,
                i32::from(rule.enabled),
                json,
                rule.created_at.to_rfc3339(),
                Utc::now().to_rfc3339(),
            ],
        )
        .map_err(|e| {
            IrError::Storage(crate::trf!(
                "保存应用分流规则失败: {e}",
                "Failed to save the app rule: {e}"
            ))
        })?;
        Ok(())
    }

    pub fn list_app_rules(&self) -> Result<Vec<AppRule>> {
        self.with_read_conn(|conn| Self::read_app_rules_with_conn(conn))
    }

    pub fn delete_app_rule(&self, rule_id: RuleId) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM app_rules WHERE id = ?1",
            params![rule_id.to_string()],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;
        Ok(())
    }

    // ---- Core Binaries ----

    pub fn upsert_core_binary(&self, binary: &CoreBinary) -> Result<()> {
        let json =
            serde_json::to_string(binary).map_err(|e| IrError::Serialization(e.to_string()))?;
        let kind_str = binary.kind.binary_name();
        let id_str = binary.id.to_string();
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启内核资产事务失败: {e}",
                "Failed to begin the core asset transaction: {e}"
            ))
        })?;

        if binary.is_active {
            let siblings: Vec<(String, String)> = {
                let mut stmt = tx
                    .prepare("SELECT id, binary_json FROM core_binaries WHERE kind = ?1 AND id != ?2 AND is_active != 0")
                    .map_err(|e| IrError::Storage(e.to_string()))?;
                let rows = stmt
                    .query_map(params![kind_str, &id_str], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(|e| IrError::Storage(e.to_string()))?;
                rows.collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| IrError::Storage(e.to_string()))?
            };
            for (sib_id, sib_json) in siblings {
                let mut sib: CoreBinary = serde_json::from_str(&sib_json)
                    .map_err(|e| IrError::Serialization(e.to_string()))?;
                sib.is_active = false;
                let updated = serde_json::to_string(&sib)
                    .map_err(|e| IrError::Serialization(e.to_string()))?;
                tx.execute(
                    "UPDATE core_binaries SET is_active = 0, binary_json = ?1 WHERE id = ?2",
                    params![updated, sib_id],
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            }
        }

        tx.execute(
            "INSERT INTO core_binaries (id, kind, version, binary_json, is_active)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                version = excluded.version,
                binary_json = excluded.binary_json,
                is_active = excluded.is_active",
            params![
                id_str,
                kind_str,
                binary.version,
                json,
                i32::from(binary.is_active),
            ],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交内核资产事务失败: {e}",
                "Failed to commit the core assets: {e}"
            ))
        })?;
        Ok(())
    }

    pub fn list_core_binaries(&self) -> Result<Vec<CoreBinary>> {
        self.with_read_conn(|conn| {
            let mut stmt = conn
                .prepare("SELECT binary_json FROM core_binaries ORDER BY kind ASC, version DESC")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut out = Vec::new();
            for row in rows {
                let json = row.map_err(|e| IrError::Storage(e.to_string()))?;
                out.push(
                    serde_json::from_str(&json)
                        .map_err(|e| IrError::Serialization(e.to_string()))?,
                );
            }
            Ok(out)
        })
    }

    pub fn delete_core_binary(&self, id: Uuid) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM core_binaries WHERE id = ?1",
            params![id.to_string()],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;
        Ok(())
    }

    // ---- Subscriptions ----

    pub fn upsert_subscription(&self, sub: &SubscriptionProfile) -> Result<()> {
        let mut scrubbed = sub.clone();
        let url_secret = std::mem::take(&mut scrubbed.url);
        let secret_key = format!("sub_url:{}", sub.id);
        let url_blob = if url_secret.is_empty() {
            None
        } else {
            let aad = format!("sub:url:{}:v1", sub.id);
            Some(self.vault.encrypt_json(&aad, &url_secret)?)
        };
        let now = Utc::now().to_rfc3339();

        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启订阅保存事务失败: {e}",
                "Failed to begin the subscription save transaction: {e}"
            ))
        })?;
        let sub_prov_remap = Self::existing_sub_provider_remap_in_tx(&tx, sub.id)?;
        if !sub_prov_remap.is_empty() {
            for name in &mut scrubbed.provider_names {
                if let Some(scoped) = sub_prov_remap.get(name.trim()) {
                    *name = scoped.clone();
                }
            }
        }
        let json =
            serde_json::to_string(&scrubbed).map_err(|e| IrError::Serialization(e.to_string()))?;
        tx.execute(
            "INSERT INTO subscriptions (id, name, enabled, sub_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                enabled = excluded.enabled,
                sub_json = excluded.sub_json,
                updated_at = excluded.updated_at",
            params![
                sub.id.to_string(),
                sub.name,
                i32::from(sub.enabled),
                json,
                &now
            ],
        )
        .map_err(|e| {
            IrError::Storage(crate::trf!(
                "保存机场订阅失败: {e}",
                "Failed to save the subscription: {e}"
            ))
        })?;
        if let Some(blob) = url_blob {
            tx.execute(
                "INSERT INTO secret_kv (key, secret_blob, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                    secret_blob = excluded.secret_blob,
                    updated_at = excluded.updated_at",
                params![secret_key, blob, &now],
            )
            .map_err(|e| {
                IrError::Storage(crate::trf!(
                    "保存订阅加密地址失败: {e}",
                    "Failed to save the encrypted subscription URL: {e}"
                ))
            })?;
        } else {
            tx.execute("DELETE FROM secret_kv WHERE key = ?1", params![secret_key])
                .map_err(|e| IrError::Storage(e.to_string()))?;
        }
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交订阅保存事务失败: {e}",
                "Failed to commit the subscription: {e}"
            ))
        })?;
        Ok(())
    }

    fn read_subscriptions_with_conn(&self, conn: &Connection) -> Result<Vec<SubscriptionProfile>> {
        let mut stmt = conn
            .prepare(
                "SELECT s.sub_json, kv.secret_blob
                 FROM subscriptions s
                 LEFT JOIN secret_kv kv ON kv.key = ('sub_url:' || s.id)
                 ORDER BY s.rowid ASC",
            )
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                let json: String = row.get(0)?;
                let secret_blob: Option<Vec<u8>> = row.get(1)?;
                Ok((json, secret_blob))
            })
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (json, secret_blob) = row.map_err(|e| IrError::Storage(e.to_string()))?;
            let mut sub: SubscriptionProfile =
                serde_json::from_str(&json).map_err(|e| IrError::Serialization(e.to_string()))?;
            if let Some(blob) = secret_blob {
                let aad = format!("sub:url:{}:v1", sub.id);
                sub.url = self.vault.decrypt_json(&aad, &blob)?;
            }
            out.push(sub);
        }
        Ok(out)
    }

    pub fn list_subscriptions(&self) -> Result<Vec<SubscriptionProfile>> {
        self.with_read_conn(|conn| self.read_subscriptions_with_conn(conn))
    }

    pub fn delete_subscription(&self, sub_id: SubId) -> Result<()> {
        let _ = self.delete_subscription_with_children(sub_id, false)?;
        Ok(())
    }

    /// Atomically deletes a subscription profile; when `remove_children` is true, also cascades
    /// deletion of its owned `proxy_groups`, `traffic_rules`, `rule_providers`, and non-chain `nodes`
    /// (returning any chain-referenced `NodeId`s that were detached rather than deleted).
    /// When `remove_children` is false, detaches child entities (`source_sub_id = None`) so no dangling
    /// `SubId` references remain in SQLite.
    pub fn delete_subscription_with_children(
        &self,
        sub_id: SubId,
        remove_children: bool,
    ) -> Result<Vec<NodeId>> {
        let now = Utc::now().to_rfc3339();
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启订阅删除事务失败: {e}",
                "Failed to begin the subscription deletion: {e}"
            ))
        })?;

        let sub_opt: Option<SubscriptionProfile> = tx
            .query_row(
                "SELECT sub_json FROM subscriptions WHERE id = ?1",
                params![sub_id.to_string()],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| IrError::Storage(e.to_string()))?
            .map(|j| serde_json::from_str(&j).map_err(|e| IrError::Serialization(e.to_string())))
            .transpose()?;

        tx.execute(
            "DELETE FROM subscriptions WHERE id = ?1",
            params![sub_id.to_string()],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;
        tx.execute(
            "DELETE FROM secret_kv WHERE key = ?1",
            params![format!("sub_url:{sub_id}")],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;

        let mut skipped_chain_nodes = Vec::new();
        let mut deleted_nodes = HashSet::new();
        let mut deleted_groups = HashSet::new();
        let mut deleted_chains = HashSet::new();

        // Proxy Chains (`source_sub_id == Some(sub_id)`) MUST be processed before Nodes so nodes
        // referenced only by this subscription's own deleted relay chains are removed cleanly.
        let mut chain_hops: HashSet<NodeId> = HashSet::new();
        {
            let chains = Self::read_chains_with_conn(&tx)?;
            let mut del_chain = tx
                .prepare_cached("DELETE FROM proxy_chains WHERE id = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut upd_chain = tx
                .prepare_cached(
                    "UPDATE proxy_chains SET chain_json = ?1, hop_targets_json = ?2, updated_at = ?3 WHERE id = ?4",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for mut chain in chains {
                if chain.source_sub_id == Some(sub_id) {
                    if remove_children {
                        del_chain
                            .execute(params![chain.id.to_string()])
                            .map_err(|e| IrError::Storage(e.to_string()))?;
                        deleted_chains.insert(chain.id);
                    } else {
                        chain.source_sub_id = None;
                        let new_json = serde_json::to_string(&chain)
                            .map_err(|e| IrError::Serialization(e.to_string()))?;
                        let ht_json = serde_json::to_string(&chain.hop_targets)
                            .map_err(|e| IrError::Serialization(e.to_string()))?;
                        upd_chain
                            .execute(params![new_json, ht_json, &now, chain.id.to_string()])
                            .map_err(|e| IrError::Storage(e.to_string()))?;
                        chain_hops.extend(chain.referenced_node_ids());
                    }
                } else {
                    chain_hops.extend(chain.referenced_node_ids());
                }
            }
        }

        // Nodes
        {
            let sub_node_ids: HashSet<NodeId> = sub_opt
                .as_ref()
                .map(|s| s.node_ids.iter().copied().collect())
                .unwrap_or_default();

            let node_rows: Vec<(String, String)> = {
                let mut stmt = tx
                    .prepare("SELECT id, public_json FROM nodes")
                    .map_err(|e| IrError::Storage(e.to_string()))?;
                let mapped = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(|e| IrError::Storage(e.to_string()))?;
                mapped
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| IrError::Storage(e.to_string()))?
            };

            let mut del_node = tx
                .prepare_cached("DELETE FROM nodes WHERE id = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut del_hist = tx
                .prepare_cached("DELETE FROM latency_history WHERE node_id = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut upd_node = tx
                .prepare_cached("UPDATE nodes SET public_json = ?1, updated_at = ?2 WHERE id = ?3")
                .map_err(|e| IrError::Storage(e.to_string()))?;

            for (id_str, pub_json) in node_rows {
                let mut node: StandaloneNode = serde_json::from_str(&pub_json)
                    .map_err(|e| IrError::Serialization(e.to_string()))?;
                if node.source_sub_id == Some(sub_id) || sub_node_ids.contains(&node.id) {
                    if remove_children && !chain_hops.contains(&node.id) {
                        del_node
                            .execute(params![&id_str])
                            .map_err(|e| IrError::Storage(e.to_string()))?;
                        del_hist
                            .execute(params![&id_str])
                            .map_err(|e| IrError::Storage(e.to_string()))?;
                        deleted_nodes.insert(node.id);
                    } else {
                        if remove_children {
                            skipped_chain_nodes.push(node.id);
                        }
                        if node.source_sub_id == Some(sub_id) {
                            node.source_sub_id = None;
                            let new_json = serde_json::to_string(&node)
                                .map_err(|e| IrError::Serialization(e.to_string()))?;
                            upd_node
                                .execute(params![new_json, &now, &id_str])
                                .map_err(|e| IrError::Storage(e.to_string()))?;
                        }
                    }
                }
            }
        }

        // Proxy Groups
        {
            let sub_group_ids: HashSet<GroupId> = sub_opt
                .as_ref()
                .map(|s| s.group_ids.iter().copied().collect())
                .unwrap_or_default();
            let groups = Self::read_proxy_groups_with_conn(&tx)?;
            let mut del_grp = tx
                .prepare_cached("DELETE FROM proxy_groups WHERE id = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut upd_grp = tx
                .prepare_cached(
                    "UPDATE proxy_groups SET group_json = ?1, ordered_entries_json = ?2, updated_at = ?3 WHERE id = ?4",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for mut g in groups {
                if g.source_sub_id == Some(sub_id) || sub_group_ids.contains(&g.id) {
                    if remove_children {
                        del_grp
                            .execute(params![g.id.to_string()])
                            .map_err(|e| IrError::Storage(e.to_string()))?;
                        deleted_groups.insert(g.id);
                    } else if g.source_sub_id == Some(sub_id) {
                        g.source_sub_id = None;
                        let new_json = serde_json::to_string(&g)
                            .map_err(|e| IrError::Serialization(e.to_string()))?;
                        let ord_json = serde_json::to_string(&g.ordered_entries)
                            .map_err(|e| IrError::Serialization(e.to_string()))?;
                        upd_grp
                            .execute(params![new_json, ord_json, &now, g.id.to_string()])
                            .map_err(|e| IrError::Storage(e.to_string()))?;
                    }
                }
            }
        }

        // Traffic Rules
        {
            let sub_rule_ids: HashSet<Uuid> = sub_opt
                .as_ref()
                .map(|s| s.rule_ids.iter().copied().collect())
                .unwrap_or_default();
            let rules = Self::read_traffic_rules_with_conn(&tx)?;
            let mut del_tr = tx
                .prepare_cached("DELETE FROM traffic_rules WHERE id = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut upd_tr = tx
                .prepare_cached(
                    "UPDATE traffic_rules SET rule_json = ?1, updated_at = ?2 WHERE id = ?3",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for mut r in rules {
                if r.source_sub_id == Some(sub_id) || sub_rule_ids.contains(&r.id) {
                    if remove_children {
                        del_tr
                            .execute(params![r.id.to_string()])
                            .map_err(|e| IrError::Storage(e.to_string()))?;
                    } else if r.source_sub_id == Some(sub_id) {
                        r.source_sub_id = None;
                        let new_json = serde_json::to_string(&r)
                            .map_err(|e| IrError::Serialization(e.to_string()))?;
                        upd_tr
                            .execute(params![new_json, &now, r.id.to_string()])
                            .map_err(|e| IrError::Storage(e.to_string()))?;
                    }
                }
            }
        }

        // Rule Providers
        {
            let sub_prov_names: HashSet<&str> = sub_opt
                .as_ref()
                .map(|s| s.provider_names.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let providers = Self::read_rule_providers_with_conn(&tx)?;
            let mut del_rp = tx
                .prepare_cached("DELETE FROM rule_providers WHERE name = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut upd_rp = tx
                .prepare_cached(
                    "UPDATE rule_providers SET provider_json = ?1, updated_at = ?2 WHERE name = ?3",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for mut p in providers {
                let owned_by_sub = p.source_sub_id == Some(sub_id)
                    || (p.source_sub_id.is_none() && sub_prov_names.contains(p.name.as_str()));
                if owned_by_sub {
                    if remove_children {
                        del_rp
                            .execute(params![&p.name])
                            .map_err(|e| IrError::Storage(e.to_string()))?;
                    } else if p.source_sub_id == Some(sub_id) {
                        p.source_sub_id = None;
                        let new_json = serde_json::to_string(&p)
                            .map_err(|e| IrError::Serialization(e.to_string()))?;
                        upd_rp
                            .execute(params![new_json, &now, &p.name])
                            .map_err(|e| IrError::Storage(e.to_string()))?;
                    }
                }
            }
        }

        if remove_children {
            self.cascade_cleanup_deleted_targets_in_tx(
                &tx,
                &deleted_nodes,
                &deleted_groups,
                &deleted_chains,
            )?;
        }

        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交订阅删除事务失败: {e}",
                "Failed to commit the subscription deletion: {e}"
            ))
        })?;
        Ok(skipped_chain_nodes)
    }

    // ---- Proxy Groups ----

    fn read_proxy_groups_with_conn(conn: &Connection) -> Result<Vec<ProxyGroup>> {
        let mut stmt = conn
            .prepare("SELECT group_json, ordered_entries_json FROM proxy_groups ORDER BY rowid ASC")
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (json, ord_json) = row.map_err(|e| IrError::Storage(e.to_string()))?;
            let mut group: ProxyGroup =
                serde_json::from_str(&json).map_err(|e| IrError::Serialization(e.to_string()))?;
            if group.ordered_entries.is_empty()
                && !ord_json.trim().is_empty()
                && let Ok(ord) = serde_json::from_str::<Vec<OutboundTarget>>(&ord_json)
                && !ord.is_empty()
            {
                group.ordered_entries = ord;
            }
            out.push(group);
        }
        Ok(out)
    }

    pub fn upsert_proxy_group(&self, group: &ProxyGroup) -> Result<()> {
        let json =
            serde_json::to_string(group).map_err(|e| IrError::Serialization(e.to_string()))?;
        let ord_json = serde_json::to_string(&group.ordered_entries)
            .map_err(|e| IrError::Serialization(e.to_string()))?;
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启策略组事务失败: {e}",
                "Failed to begin the group transaction: {e}"
            ))
        })?;
        let mut merged = Self::read_proxy_groups_with_conn(&tx)?;
        merged.retain(|g| g.id != group.id);
        merged.push(group.clone());
        ProxyGroup::validate_dag(&merged)?;
        tx.execute(
            "INSERT INTO proxy_groups (id, name, group_json, ordered_entries_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                group_json = excluded.group_json,
                ordered_entries_json = excluded.ordered_entries_json,
                updated_at = excluded.updated_at",
            params![
                group.id.to_string(),
                group.name,
                json,
                ord_json,
                Utc::now().to_rfc3339(),
            ],
        )
        .map_err(|e| {
            IrError::Storage(crate::trf!(
                "保存策略组失败: {e}",
                "Failed to save the group: {e}"
            ))
        })?;
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交策略组事务失败: {e}",
                "Failed to commit the group: {e}"
            ))
        })?;
        Ok(())
    }

    pub fn list_proxy_groups(&self) -> Result<Vec<ProxyGroup>> {
        self.with_read_conn(|conn| Self::read_proxy_groups_with_conn(conn))
    }

    pub fn delete_proxy_group(&self, group_id: GroupId) -> Result<()> {
        self.delete_proxy_groups_batch(&[group_id])
    }

    pub fn upsert_proxy_groups_batch(&self, groups: &[ProxyGroup]) -> Result<()> {
        if groups.is_empty() {
            return Ok(());
        }
        let now = Utc::now().to_rfc3339();
        let mut prepared = Vec::with_capacity(groups.len());
        for group in groups {
            let json =
                serde_json::to_string(group).map_err(|e| IrError::Serialization(e.to_string()))?;
            let ord_json = serde_json::to_string(&group.ordered_entries)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            prepared.push((group, json, ord_json));
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启策略组批量事务失败: {e}",
                "Failed to begin the group batch transaction: {e}"
            ))
        })?;
        let incoming_ids: HashSet<GroupId> = groups.iter().map(|g| g.id).collect();
        let mut merged = Self::read_proxy_groups_with_conn(&tx)?;
        merged.retain(|g| !incoming_ids.contains(&g.id));
        merged.extend(groups.iter().cloned());
        ProxyGroup::validate_dag(&merged)?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO proxy_groups (id, name, group_json, ordered_entries_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        group_json = excluded.group_json,
                        ordered_entries_json = excluded.ordered_entries_json,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (group, json, ord_json) in prepared {
                stmt.execute(params![
                    group.id.to_string(),
                    group.name,
                    json,
                    ord_json,
                    &now
                ])
                .map_err(|e| {
                    IrError::Storage(crate::trf!(
                        "批量保存策略组失败: {e}",
                        "Failed to save groups: {e}"
                    ))
                })?;
            }
        }
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交策略组批量事务失败: {e}",
                "Failed to commit the group batch: {e}"
            ))
        })?;
        Ok(())
    }

    pub fn delete_proxy_groups_batch(&self, group_ids: &[GroupId]) -> Result<()> {
        if group_ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启策略组批量删除事务失败: {e}",
                "Failed to begin the group batch deletion: {e}"
            ))
        })?;
        let mut deleted_groups = HashSet::with_capacity(group_ids.len());
        {
            let mut stmt = tx
                .prepare_cached("DELETE FROM proxy_groups WHERE id = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for &gid in group_ids {
                stmt.execute(params![gid.to_string()])
                    .map_err(|e| IrError::Storage(e.to_string()))?;
                deleted_groups.insert(gid);
            }
        }
        self.cascade_cleanup_deleted_targets_in_tx(
            &tx,
            &HashSet::new(),
            &deleted_groups,
            &HashSet::new(),
        )?;
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交策略组批量删除事务失败: {e}",
                "Failed to commit the group batch deletion: {e}"
            ))
        })?;
        Ok(())
    }

    // ---- Traffic & Geo Rules ----

    fn read_traffic_rules_with_conn(conn: &Connection) -> Result<Vec<TrafficRule>> {
        let mut stmt = conn
            .prepare("SELECT rule_json FROM traffic_rules ORDER BY priority ASC, rowid ASC")
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|e| IrError::Storage(e.to_string()))?;
            out.push(
                serde_json::from_str(&json).map_err(|e| IrError::Serialization(e.to_string()))?,
            );
        }
        Ok(out)
    }

    /// Computes `raw_name -> scoped_name` for any rule provider of `sub_id` that was already
    /// disambiguated in SQLite because `raw_name` belonged to another subscription or user ruleset.
    fn existing_sub_provider_remap_in_tx(
        tx: &Connection,
        sub_id: SubId,
    ) -> Result<HashMap<String, String>> {
        let providers = Self::read_rule_providers_with_conn(tx)?;
        let by_name: HashMap<&str, Option<SubId>> = providers
            .iter()
            .map(|p| (p.name.as_str(), p.source_sub_id))
            .collect();
        let mut remap = HashMap::new();
        let short_suffix = format!("@{}", &sub_id.simple().to_string()[..8]);
        let full_suffix = format!("@{}", sub_id.simple());
        for p in &providers {
            if p.source_sub_id != Some(sub_id) {
                continue;
            }
            let raw_opt = p
                .name
                .strip_suffix(&short_suffix)
                .or_else(|| p.name.strip_suffix(&full_suffix));
            if let Some(raw) = raw_opt
                && by_name.get(raw).is_some_and(|owner| *owner != Some(sub_id))
            {
                remap.insert(raw.to_string(), p.name.clone());
            }
        }
        Ok(remap)
    }

    pub fn upsert_traffic_rule(&self, rule: &TrafficRule) -> Result<()> {
        self.upsert_traffic_rules_batch(std::slice::from_ref(rule))
    }

    pub fn list_traffic_rules(&self) -> Result<Vec<TrafficRule>> {
        self.with_read_conn(|conn| Self::read_traffic_rules_with_conn(conn))
    }

    pub fn delete_traffic_rule(&self, rule_id: TrafficRuleId) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM traffic_rules WHERE id = ?1",
            params![rule_id.to_string()],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn upsert_traffic_rules_batch(&self, rules: &[TrafficRule]) -> Result<()> {
        if rules.is_empty() {
            return Ok(());
        }
        let now = Utc::now().to_rfc3339();
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启流量规则批量事务失败: {e}",
                "Failed to begin the traffic rule batch transaction: {e}"
            ))
        })?;
        let mut remaps_by_sub: HashMap<SubId, HashMap<String, String>> = HashMap::new();
        for rule in rules {
            if let Some(sid) = rule.source_sub_id
                && !remaps_by_sub.contains_key(&sid)
            {
                remaps_by_sub.insert(sid, Self::existing_sub_provider_remap_in_tx(&tx, sid)?);
            }
        }
        let mut prepared = Vec::with_capacity(rules.len());
        for rule in rules {
            let mut effective = rule.clone();
            if let Some(sid) = effective.source_sub_id
                && let Some(remap) = remaps_by_sub.get(&sid)
            {
                rewrite_traffic_rule_provider_refs(&mut effective, remap);
            }
            let json = serde_json::to_string(&effective)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            prepared.push((effective, json));
        }
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO traffic_rules (id, priority, enabled, rule_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(id) DO UPDATE SET
                        priority = excluded.priority,
                        enabled = excluded.enabled,
                        rule_json = excluded.rule_json,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (rule, json) in prepared {
                stmt.execute(params![
                    rule.id.to_string(),
                    rule.priority,
                    i32::from(rule.enabled),
                    json,
                    &now,
                ])
                .map_err(|e| {
                    IrError::Storage(crate::trf!(
                        "批量保存流量规则失败: {e}",
                        "Failed to save traffic rules: {e}"
                    ))
                })?;
            }
        }
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交流量规则批量事务失败: {e}",
                "Failed to commit the traffic rule batch: {e}"
            ))
        })?;
        Ok(())
    }

    pub fn delete_traffic_rules_batch(&self, rule_ids: &[TrafficRuleId]) -> Result<()> {
        if rule_ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启流量规则批量删除事务失败: {e}",
                "Failed to begin the traffic rule batch deletion: {e}"
            ))
        })?;
        {
            let mut stmt = tx
                .prepare_cached("DELETE FROM traffic_rules WHERE id = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for rid in rule_ids {
                stmt.execute(params![rid.to_string()])
                    .map_err(|e| IrError::Storage(e.to_string()))?;
            }
        }
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交流量规则批量删除事务失败: {e}",
                "Failed to commit the traffic rule batch deletion: {e}"
            ))
        })?;
        Ok(())
    }

    // ---- Rule Providers ----

    fn read_rule_providers_with_conn(conn: &Connection) -> Result<Vec<RuleProvider>> {
        let mut stmt = conn
            .prepare("SELECT provider_json FROM rule_providers ORDER BY rowid ASC")
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|e| IrError::Storage(e.to_string()))?;
            out.push(
                serde_json::from_str(&json).map_err(|e| IrError::Serialization(e.to_string()))?,
            );
        }
        Ok(out)
    }

    pub fn upsert_rule_provider(&self, provider: &RuleProvider) -> Result<()> {
        self.upsert_rule_providers_batch(std::slice::from_ref(provider))
    }

    pub fn list_rule_providers(&self) -> Result<Vec<RuleProvider>> {
        self.with_read_conn(|conn| Self::read_rule_providers_with_conn(conn))
    }

    pub fn delete_rule_provider(&self, name: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM rule_providers WHERE name = ?1", params![name])
            .map_err(|e| IrError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn upsert_rule_providers_batch(&self, providers: &[RuleProvider]) -> Result<()> {
        if providers.is_empty() {
            return Ok(());
        }
        let now = Utc::now().to_rfc3339();
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启规则集批量事务失败: {e}",
                "Failed to begin the rule set batch transaction: {e}"
            ))
        })?;

        let existing = Self::read_rule_providers_with_conn(&tx)?;
        let mut occupied: HashMap<String, Option<SubId>> = existing
            .into_iter()
            .map(|p| (p.name, p.source_sub_id))
            .collect();

        let mut prepared = Vec::with_capacity(providers.len());
        let mut remaps_by_sub: HashMap<SubId, HashMap<String, String>> = HashMap::new();
        for provider in providers {
            let mut effective = provider.clone();
            let raw_name = effective.name.trim().to_string();
            effective.name = raw_name.clone();
            if let Some(sub_id) = effective.source_sub_id
                && occupied
                    .get(&raw_name)
                    .is_some_and(|owner| *owner != Some(sub_id))
            {
                let mut candidate = scoped_rule_provider_name(&raw_name, sub_id);
                if occupied
                    .get(&candidate)
                    .is_some_and(|owner| *owner != Some(sub_id))
                {
                    candidate = format!("{raw_name}@{}", sub_id.simple());
                }
                if candidate != raw_name {
                    remaps_by_sub
                        .entry(sub_id)
                        .or_default()
                        .insert(raw_name, candidate.clone());
                    effective.name = candidate;
                }
            }
            occupied.insert(effective.name.clone(), effective.source_sub_id);
            let json = serde_json::to_string(&effective)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            prepared.push((effective, json));
        }

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO rule_providers (name, enabled, provider_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(name) DO UPDATE SET
                        enabled = excluded.enabled,
                        provider_json = excluded.provider_json,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (provider, json) in prepared {
                stmt.execute(params![
                    provider.name,
                    i32::from(provider.enabled),
                    json,
                    &now,
                ])
                .map_err(|e| {
                    IrError::Storage(crate::trf!(
                        "批量保存规则集失败: {e}",
                        "Failed to save rule sets: {e}"
                    ))
                })?;
            }
        }

        // Rewrite any already-stored `traffic_rules` and `subscriptions.provider_names` for affected subs.
        if !remaps_by_sub.is_empty() {
            let traffic_rules = Self::read_traffic_rules_with_conn(&tx)?;
            let mut upd_tr = tx
                .prepare_cached(
                    "UPDATE traffic_rules SET rule_json = ?1, updated_at = ?2 WHERE id = ?3",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for mut tr in traffic_rules {
                if let Some(sid) = tr.source_sub_id
                    && let Some(remap) = remaps_by_sub.get(&sid)
                    && rewrite_traffic_rule_provider_refs(&mut tr, remap)
                {
                    let json = serde_json::to_string(&tr)
                        .map_err(|e| IrError::Serialization(e.to_string()))?;
                    upd_tr
                        .execute(params![json, &now, tr.id.to_string()])
                        .map_err(|e| IrError::Storage(e.to_string()))?;
                }
            }

            for (sid, remap) in &remaps_by_sub {
                let raw_opt: Option<String> = tx
                    .query_row(
                        "SELECT sub_json FROM subscriptions WHERE id = ?1",
                        params![sid.to_string()],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| IrError::Storage(e.to_string()))?;
                if let Some(raw_json) = raw_opt {
                    let mut sub: SubscriptionProfile = serde_json::from_str(&raw_json)
                        .map_err(|e| IrError::Serialization(e.to_string()))?;
                    let mut changed = false;
                    for nm in &mut sub.provider_names {
                        if let Some(scoped) = remap.get(nm.trim())
                            && *nm != *scoped
                        {
                            *nm = scoped.clone();
                            changed = true;
                        }
                    }
                    if changed {
                        let new_json = serde_json::to_string(&sub)
                            .map_err(|e| IrError::Serialization(e.to_string()))?;
                        tx.execute(
                            "UPDATE subscriptions SET sub_json = ?1, updated_at = ?2 WHERE id = ?3",
                            params![new_json, &now, sid.to_string()],
                        )
                        .map_err(|e| IrError::Storage(e.to_string()))?;
                    }
                }
            }
        }

        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交规则集批量事务失败: {e}",
                "Failed to commit the rule set batch: {e}"
            ))
        })?;
        Ok(())
    }

    pub fn delete_rule_providers_batch(&self, names: &[String]) -> Result<()> {
        if names.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启规则集批量删除事务失败: {e}",
                "Failed to begin the rule set batch deletion: {e}"
            ))
        })?;
        {
            let mut stmt = tx
                .prepare_cached("DELETE FROM rule_providers WHERE name = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for name in names {
                stmt.execute(params![name])
                    .map_err(|e| IrError::Storage(e.to_string()))?;
            }
        }
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交规则集批量删除事务失败: {e}",
                "Failed to commit the rule set batch deletion: {e}"
            ))
        })?;
        Ok(())
    }

    // ---- On-Demand Rules ----

    fn read_on_demand_rules_with_conn(conn: &Connection) -> Result<Vec<OnDemandRule>> {
        let mut stmt = conn
            .prepare("SELECT rule_json FROM on_demand_rules ORDER BY rowid ASC")
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|e| IrError::Storage(e.to_string()))?;
            out.push(
                serde_json::from_str(&json).map_err(|e| IrError::Serialization(e.to_string()))?,
            );
        }
        Ok(out)
    }

    pub fn upsert_on_demand_rule(&self, rule: &OnDemandRule) -> Result<()> {
        let json =
            serde_json::to_string(rule).map_err(|e| IrError::Serialization(e.to_string()))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO on_demand_rules (id, name, enabled, rule_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                enabled = excluded.enabled,
                rule_json = excluded.rule_json,
                updated_at = excluded.updated_at",
            params![
                rule.id.to_string(),
                rule.name,
                i32::from(rule.enabled),
                json,
                Utc::now().to_rfc3339(),
            ],
        )
        .map_err(|e| {
            IrError::Storage(crate::trf!(
                "保存按需规则失败: {e}",
                "Failed to save the on-demand rule: {e}"
            ))
        })?;
        Ok(())
    }

    pub fn list_on_demand_rules(&self) -> Result<Vec<OnDemandRule>> {
        self.with_read_conn(|conn| Self::read_on_demand_rules_with_conn(conn))
    }

    pub fn delete_on_demand_rule(&self, rule_id: Uuid) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM on_demand_rules WHERE id = ?1",
            params![rule_id.to_string()],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;
        Ok(())
    }

    // ---- Runtime Config & Snapshot ----

    fn write_runtime_config_with_conn(
        &self,
        conn: &Connection,
        cfg: &RuntimeConfig,
        now: &str,
    ) -> Result<()> {
        let mut scrubbed = cfg.clone();
        let sealed_overrides = SealedOverrides::take_from(&mut scrubbed.config_override);
        let overrides_blob = self
            .vault
            .encrypt_json(RUNTIME_OVERRIDES_AAD, &sealed_overrides)?;
        conn.execute(
            "INSERT INTO secret_kv (key, secret_blob, updated_at)
             VALUES ('runtime_overrides', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET
                secret_blob = excluded.secret_blob,
                updated_at = excluded.updated_at",
            params![overrides_blob, now],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;
        let webdav_pw = std::mem::take(&mut scrubbed.webdav.password);
        let webdav_url_secret = if scrubbed.webdav.url.is_empty() {
            None
        } else {
            Some(std::mem::take(&mut scrubbed.webdav.url))
        };
        let json =
            serde_json::to_string(&scrubbed).map_err(|e| IrError::Serialization(e.to_string()))?;

        conn.execute(
            "INSERT INTO runtime_settings (key, value_json, updated_at)
             VALUES ('runtime_config', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET
                value_json = excluded.value_json,
                updated_at = excluded.updated_at",
            params![json, now],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;

        if webdav_pw.is_empty() {
            conn.execute("DELETE FROM secret_kv WHERE key = 'webdav_password'", [])
                .map_err(|e| IrError::Storage(e.to_string()))?;
        } else {
            let blob = self
                .vault
                .encrypt_json("runtime:webdav_password:v1", &webdav_pw)?;
            conn.execute(
                "INSERT INTO secret_kv (key, secret_blob, updated_at)
                 VALUES ('webdav_password', ?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET
                    secret_blob = excluded.secret_blob,
                    updated_at = excluded.updated_at",
                params![blob, now],
            )
            .map_err(|e| IrError::Storage(e.to_string()))?;
        }

        if let Some(url_secret) = webdav_url_secret {
            let blob = self
                .vault
                .encrypt_json("runtime:webdav_url:v1", &url_secret)?;
            conn.execute(
                "INSERT INTO secret_kv (key, secret_blob, updated_at)
                 VALUES ('webdav_url', ?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET
                    secret_blob = excluded.secret_blob,
                    updated_at = excluded.updated_at",
                params![blob, now],
            )
            .map_err(|e| IrError::Storage(e.to_string()))?;
        } else {
            conn.execute("DELETE FROM secret_kv WHERE key = 'webdav_url'", [])
                .map_err(|e| IrError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    pub fn save_runtime_config(&self, cfg: &RuntimeConfig) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启运行配置事务失败: {e}",
                "Failed to begin the runtime configuration transaction: {e}"
            ))
        })?;
        self.write_runtime_config_with_conn(&tx, cfg, &now)?;
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交运行配置事务失败: {e}",
                "Failed to commit the runtime configuration: {e}"
            ))
        })?;
        Ok(())
    }

    fn read_runtime_config_with_conn(&self, conn: &Connection) -> Result<RuntimeConfig> {
        let val: Option<String> = conn
            .query_row(
                "SELECT value_json FROM runtime_settings WHERE key = 'runtime_config'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IrError::Storage(e.to_string()))?;
        let mut cfg = match val {
            Some(json) => serde_json::from_str::<RuntimeConfig>(&json)
                .map_err(|e| IrError::Serialization(e.to_string()))?,
            None => RuntimeConfig::default(),
        };

        // Sealed overrides always win over anything found in the plaintext row; databases written
        // by releases before sealing keep their plaintext overrides until the next save seals them.
        let overrides_blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT secret_blob FROM secret_kv WHERE key = 'runtime_overrides'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IrError::Storage(e.to_string()))?;
        if let Some(blob) = overrides_blob {
            let sealed: SealedOverrides = self.vault.decrypt_json(RUNTIME_OVERRIDES_AAD, &blob)?;
            sealed.apply_to(&mut cfg.config_override);
        }

        let secret_blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT secret_blob FROM secret_kv WHERE key = 'webdav_password'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IrError::Storage(e.to_string()))?;
        if let Some(blob) = secret_blob {
            let pw: String = self
                .vault
                .decrypt_json("runtime:webdav_password:v1", &blob)?;
            cfg.webdav.password = pw;
        }
        let url_blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT secret_blob FROM secret_kv WHERE key = 'webdav_url'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IrError::Storage(e.to_string()))?;
        if let Some(blob) = url_blob {
            let u: String = self.vault.decrypt_json("runtime:webdav_url:v1", &blob)?;
            cfg.webdav.url = u;
        }
        Ok(cfg)
    }

    pub fn load_runtime_config(&self) -> Result<RuntimeConfig> {
        self.with_read_conn(|conn| self.read_runtime_config_with_conn(conn))
    }

    pub fn record_latency(
        &self,
        node_id: NodeId,
        tcping_ms: Option<u32>,
        http204_ms: Option<u32>,
        checked_at: DateTime<Utc>,
    ) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| IrError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO latency_history (node_id, tcping_ms, http204_ms, checked_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                node_id.to_string(),
                tcping_ms.map(i64::from),
                http204_ms.map(i64::from),
                checked_at.to_rfc3339()
            ],
        )
        .map_err(|e| IrError::Storage(e.to_string()))?;
        Self::prune_latency_history_in_tx(&tx)?;
        tx.commit().map_err(|e| IrError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_bundle(&self) -> Result<UnifiedIrBundle> {
        self.with_read_conn(|conn| {
            let tx = conn.transaction().map_err(|e| {
                IrError::Storage(crate::trf!(
                    "开启快照读取事务失败: {e}",
                    "Failed to begin the snapshot read transaction: {e}"
                ))
            })?;

            let nodes = self.read_nodes_with_conn(&tx)?;
            let chains = Self::read_chains_with_conn(&tx)?;
            let app_rules = Self::read_app_rules_with_conn(&tx)?;
            let runtime = self.read_runtime_config_with_conn(&tx)?;
            let subscriptions = self.read_subscriptions_with_conn(&tx)?;
            let proxy_groups = Self::read_proxy_groups_with_conn(&tx)?;
            let traffic_rules = Self::read_traffic_rules_with_conn(&tx)?;
            let rule_providers = Self::read_rule_providers_with_conn(&tx)?;
            let on_demand_rules = Self::read_on_demand_rules_with_conn(&tx)?;

            Ok(UnifiedIrBundle {
                nodes,
                chains,
                app_rules,
                runtime,
                subscriptions,
                proxy_groups,
                traffic_rules,
                rule_providers,
                on_demand_rules,
            })
        })
    }

    fn write_bundle_in_tx(&self, tx: &Connection, raw_bundle: &UnifiedIrBundle) -> Result<()> {
        let now = Utc::now().to_rfc3339();

        // Disambiguate colliding `rule_providers` across subscriptions in `raw_bundle` (and against
        // any pre-existing providers in SQLite during `import_bundle`) so one subscription never
        // overwrites another subscription's ruleset!
        let mut normalized_providers = raw_bundle.rule_providers.clone();
        let mut normalized_traffic = raw_bundle.traffic_rules.clone();
        let mut normalized_subs = raw_bundle.subscriptions.clone();
        {
            let mut existing_provs = Self::read_rule_providers_with_conn(tx)?;
            let mut sub_order: Vec<SubId> = Vec::new();
            for p in &normalized_providers {
                if let Some(sid) = p.source_sub_id
                    && !sub_order.contains(&sid)
                {
                    sub_order.push(sid);
                }
            }
            // Include manual (`source_sub_id == None`) providers from `normalized_providers` in `existing_provs`
            for p in &normalized_providers {
                if p.source_sub_id.is_none() && !existing_provs.iter().any(|ep| ep.name == p.name) {
                    existing_provs.push(p.clone());
                }
            }
            for sid in sub_order {
                let mut sub_provs: Vec<RuleProvider> = normalized_providers
                    .iter()
                    .filter(|p| p.source_sub_id == Some(sid))
                    .cloned()
                    .collect();
                let mut sub_rules: Vec<TrafficRule> = normalized_traffic
                    .iter()
                    .filter(|r| r.source_sub_id == Some(sid))
                    .cloned()
                    .collect();
                let remap = disambiguate_subscription_rule_providers(
                    sid,
                    &mut sub_provs,
                    &mut sub_rules,
                    &existing_provs,
                );
                if !remap.is_empty() {
                    let mut p_iter = sub_provs.iter();
                    for p in &mut normalized_providers {
                        if p.source_sub_id == Some(sid)
                            && let Some(updated) = p_iter.next()
                        {
                            *p = updated.clone();
                        }
                    }
                    let mut r_iter = sub_rules.iter();
                    for r in &mut normalized_traffic {
                        if r.source_sub_id == Some(sid)
                            && let Some(updated) = r_iter.next()
                        {
                            *r = updated.clone();
                        }
                    }
                    for sub in &mut normalized_subs {
                        if sub.id == sid {
                            for nm in &mut sub.provider_names {
                                if let Some(scoped) = remap.get(nm.trim()) {
                                    *nm = scoped.clone();
                                }
                            }
                        }
                    }
                }
                existing_provs.retain(|ep| ep.source_sub_id != Some(sid));
                existing_provs.extend(sub_provs);
            }
        }
        let bundle = raw_bundle;

        // Pre-prepare & encrypt all entities before mutating SQLite rows
        let mut prepared_nodes = Vec::with_capacity(bundle.nodes.len());
        for node in &bundle.nodes {
            let (scrubbed, secrets) = node.split_for_storage();
            let public_json = serde_json::to_string(&scrubbed)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            let aad = format!("node:{}:v1", node.id);
            let secret_blob = self.vault.encrypt_json(&aad, &secrets)?;
            prepared_nodes.push((node, public_json, secret_blob));
        }

        let mut prepared_chains = Vec::with_capacity(bundle.chains.len());
        for chain in &bundle.chains {
            let json =
                serde_json::to_string(chain).map_err(|e| IrError::Serialization(e.to_string()))?;
            let ht_json = serde_json::to_string(&chain.hop_targets)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            prepared_chains.push((chain, json, ht_json));
        }

        let mut prepared_app_rules = Vec::with_capacity(bundle.app_rules.len());
        for rule in &bundle.app_rules {
            let json =
                serde_json::to_string(rule).map_err(|e| IrError::Serialization(e.to_string()))?;
            prepared_app_rules.push((rule, json));
        }

        let mut prepared_subs = Vec::with_capacity(normalized_subs.len());
        for sub in &normalized_subs {
            let mut scrubbed = sub.clone();
            let url_secret = std::mem::take(&mut scrubbed.url);
            let json = serde_json::to_string(&scrubbed)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            let url_blob = if url_secret.is_empty() {
                None
            } else {
                let aad = format!("sub:url:{}:v1", sub.id);
                Some(self.vault.encrypt_json(&aad, &url_secret)?)
            };
            prepared_subs.push((sub, json, url_blob));
        }

        let mut prepared_groups = Vec::with_capacity(bundle.proxy_groups.len());
        for group in &bundle.proxy_groups {
            let json =
                serde_json::to_string(group).map_err(|e| IrError::Serialization(e.to_string()))?;
            let ord_json = serde_json::to_string(&group.ordered_entries)
                .map_err(|e| IrError::Serialization(e.to_string()))?;
            prepared_groups.push((group, json, ord_json));
        }

        let mut prepared_traffic = Vec::with_capacity(normalized_traffic.len());
        for rule in &normalized_traffic {
            let json =
                serde_json::to_string(rule).map_err(|e| IrError::Serialization(e.to_string()))?;
            prepared_traffic.push((rule, json));
        }

        let mut prepared_providers = Vec::with_capacity(normalized_providers.len());
        for prov in &normalized_providers {
            let json =
                serde_json::to_string(prov).map_err(|e| IrError::Serialization(e.to_string()))?;
            prepared_providers.push((prov, json));
        }

        let mut prepared_od = Vec::with_capacity(bundle.on_demand_rules.len());
        for od in &bundle.on_demand_rules {
            let json =
                serde_json::to_string(od).map_err(|e| IrError::Serialization(e.to_string()))?;
            prepared_od.push((od, json));
        }

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO nodes (id, name, grp, protocol, public_json, secret_blob, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        grp = excluded.grp,
                        protocol = excluded.protocol,
                        public_json = excluded.public_json,
                        secret_blob = excluded.secret_blob,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (node, public_json, secret_blob) in prepared_nodes {
                stmt.execute(params![
                    node.id.to_string(),
                    node.name,
                    node.group,
                    node.protocol_kind().short_badge(),
                    public_json,
                    secret_blob,
                    node.created_at.to_rfc3339(),
                    &now,
                ])
                .map_err(|e| {
                    IrError::Storage(crate::trf!(
                        "写入节点失败: {e}",
                        "Failed to write a node: {e}"
                    ))
                })?;
            }
        }

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO proxy_chains (id, name, chain_json, hop_targets_json, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        chain_json = excluded.chain_json,
                        hop_targets_json = excluded.hop_targets_json,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (chain, json, ht_json) in prepared_chains {
                stmt.execute(params![
                    chain.id.to_string(),
                    chain.name,
                    json,
                    ht_json,
                    chain.created_at.to_rfc3339(),
                    &now,
                ])
                .map_err(|e| {
                    IrError::Storage(crate::trf!(
                        "写入链式代理失败: {e}",
                        "Failed to write a proxy chain: {e}"
                    ))
                })?;
            }
        }

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO app_rules (id, priority, enabled, rule_json, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(id) DO UPDATE SET
                        priority = excluded.priority,
                        enabled = excluded.enabled,
                        rule_json = excluded.rule_json,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (rule, json) in prepared_app_rules {
                stmt.execute(params![
                    rule.id.to_string(),
                    rule.priority,
                    i32::from(rule.enabled),
                    json,
                    rule.created_at.to_rfc3339(),
                    &now,
                ])
                .map_err(|e| {
                    IrError::Storage(crate::trf!(
                        "写入应用规则失败: {e}",
                        "Failed to write an app rule: {e}"
                    ))
                })?;
            }
        }

        {
            let mut sub_stmt = tx
                .prepare_cached(
                    "INSERT INTO subscriptions (id, name, enabled, sub_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        enabled = excluded.enabled,
                        sub_json = excluded.sub_json,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut kv_stmt = tx
                .prepare_cached(
                    "INSERT INTO secret_kv (key, secret_blob, updated_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(key) DO UPDATE SET
                        secret_blob = excluded.secret_blob,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            let mut kv_del_stmt = tx
                .prepare_cached("DELETE FROM secret_kv WHERE key = ?1")
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (sub, json, url_blob) in prepared_subs {
                sub_stmt
                    .execute(params![
                        sub.id.to_string(),
                        sub.name,
                        i32::from(sub.enabled),
                        json,
                        &now,
                    ])
                    .map_err(|e| {
                        IrError::Storage(crate::trf!(
                            "写入订阅失败: {e}",
                            "Failed to write a subscription: {e}"
                        ))
                    })?;
                let secret_key = format!("sub_url:{}", sub.id);
                if let Some(blob) = url_blob {
                    kv_stmt
                        .execute(params![secret_key, blob, &now])
                        .map_err(|e| {
                            IrError::Storage(crate::trf!(
                                "写入订阅加密地址失败: {e}",
                                "Failed to write an encrypted subscription URL: {e}"
                            ))
                        })?;
                } else {
                    kv_del_stmt
                        .execute(params![secret_key])
                        .map_err(|e| IrError::Storage(e.to_string()))?;
                }
            }
        }

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO proxy_groups (id, name, group_json, ordered_entries_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        group_json = excluded.group_json,
                        ordered_entries_json = excluded.ordered_entries_json,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (group, json, ord_json) in prepared_groups {
                stmt.execute(params![
                    group.id.to_string(),
                    group.name,
                    json,
                    ord_json,
                    &now
                ])
                .map_err(|e| {
                    IrError::Storage(crate::trf!(
                        "写入策略组失败: {e}",
                        "Failed to write a group: {e}"
                    ))
                })?;
            }
        }

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO traffic_rules (id, priority, enabled, rule_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(id) DO UPDATE SET
                        priority = excluded.priority,
                        enabled = excluded.enabled,
                        rule_json = excluded.rule_json,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (rule, json) in prepared_traffic {
                stmt.execute(params![
                    rule.id.to_string(),
                    rule.priority,
                    i32::from(rule.enabled),
                    json,
                    &now,
                ])
                .map_err(|e| {
                    IrError::Storage(crate::trf!(
                        "写入流量规则失败: {e}",
                        "Failed to write a traffic rule: {e}"
                    ))
                })?;
            }
        }

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO rule_providers (name, enabled, provider_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(name) DO UPDATE SET
                        enabled = excluded.enabled,
                        provider_json = excluded.provider_json,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (prov, json) in prepared_providers {
                stmt.execute(params![prov.name, i32::from(prov.enabled), json, &now])
                    .map_err(|e| {
                        IrError::Storage(crate::trf!(
                            "写入规则提供者失败: {e}",
                            "Failed to write a rule provider: {e}"
                        ))
                    })?;
            }
        }

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO on_demand_rules (id, name, enabled, rule_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        enabled = excluded.enabled,
                        rule_json = excluded.rule_json,
                        updated_at = excluded.updated_at",
                )
                .map_err(|e| IrError::Storage(e.to_string()))?;
            for (od, json) in prepared_od {
                stmt.execute(params![
                    od.id.to_string(),
                    od.name,
                    i32::from(od.enabled),
                    json,
                    &now,
                ])
                .map_err(|e| {
                    IrError::Storage(crate::trf!(
                        "写入按需规则失败: {e}",
                        "Failed to write an on-demand rule: {e}"
                    ))
                })?;
            }
        }

        self.write_runtime_config_with_conn(tx, &bundle.runtime, &now)?;
        Ok(())
    }

    pub fn import_bundle(&self, bundle: &UnifiedIrBundle) -> Result<()> {
        ProxyGroup::validate_dag(&bundle.proxy_groups)?;
        let bundle_node_map: HashMap<NodeId, &StandaloneNode> =
            bundle.nodes.iter().map(|n| (n.id, n)).collect();
        let missing_hop_ids: HashSet<NodeId> = bundle
            .chains
            .iter()
            .flat_map(|c| c.referenced_node_ids())
            .filter(|id| !bundle_node_map.contains_key(id))
            .collect();

        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| {
            IrError::Storage(crate::trf!(
                "开启导入事务失败: {e}",
                "Failed to begin the import transaction: {e}"
            ))
        })?;

        let mut merged_groups = Self::read_proxy_groups_with_conn(&tx)?;
        let incoming_gids: HashSet<GroupId> = bundle.proxy_groups.iter().map(|g| g.id).collect();
        merged_groups.retain(|g| !incoming_gids.contains(&g.id));
        merged_groups.extend(bundle.proxy_groups.iter().cloned());
        ProxyGroup::validate_dag(&merged_groups)?;

        let db_hop_nodes = Self::read_public_nodes_by_ids_with_conn(&tx, &missing_hop_ids)?;
        let mut combined_refs: HashMap<NodeId, &StandaloneNode> =
            db_hop_nodes.iter().map(|(&k, v)| (k, v)).collect();
        combined_refs.extend(bundle_node_map);
        ProxyChain::validate_all_ref(&bundle.chains, &combined_refs)?;

        self.write_bundle_in_tx(&tx, bundle)?;
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交导入事务失败: {e}",
                "Failed to commit the import: {e}"
            ))
        })?;
        Ok(())
    }

    /// Atomically replaces all stored IR entities with `bundle` (for `.cfbak` or WebDAV full restore)
    /// inside a single SQLite transaction so any failure rolls back completely without data loss.
    pub fn restore_bundle(&self, bundle: &UnifiedIrBundle) -> Result<()> {
        let nodes_ref_map: HashMap<NodeId, &StandaloneNode> =
            bundle.nodes.iter().map(|n| (n.id, n)).collect();
        ProxyChain::validate_all_ref(&bundle.chains, &nodes_ref_map)?;
        ProxyGroup::validate_dag(&bundle.proxy_groups)?;

        let mut conn = self.conn.lock();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| {
                IrError::Storage(crate::trf!(
                    "开启全量恢复事务失败: {e}",
                    "Failed to begin the full restore transaction: {e}"
                ))
            })?;

        tx.execute_batch(
            "DELETE FROM proxy_chains;
             DELETE FROM nodes;
             DELETE FROM app_rules;
             DELETE FROM subscriptions;
             DELETE FROM proxy_groups;
             DELETE FROM traffic_rules;
             DELETE FROM rule_providers;
             DELETE FROM on_demand_rules;
             DELETE FROM latency_history;
             DELETE FROM secret_kv;",
        )
        .map_err(|e| {
            IrError::Storage(crate::trf!(
                "清空旧数据失败: {e}",
                "Failed to clear old data: {e}"
            ))
        })?;

        self.write_bundle_in_tx(&tx, bundle)?;
        tx.commit().map_err(|e| {
            IrError::Storage(crate::trf!(
                "提交全量恢复事务失败: {e}",
                "Failed to commit the full restore: {e}"
            ))
        })?;
        Ok(())
    }
}

/// Masks a server IP/domain when privacy mode is active in the UI.
pub fn mask_host(host: &str) -> String {
    if host.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        return format!("{}.*.*.***", parts[0]);
    }
    if parts.len() >= 2 {
        let last = parts.last().copied().unwrap_or("");
        return format!("***.{last}");
    }
    "***".to_string()
}

fn is_preserved_ipv6(ip: &Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    let segs = ip.segments();
    // Preserve link-local `fe80::/10` and Fake-IP `fc00::/18`
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_fake_ip_v6 = segs[0] == 0xfc00 && (segs[1] & 0xc000) == 0;
    is_link_local || is_fake_ip_v6
}

/// Scans `input` for valid IPv6 literals (including leading `::`, trailing `::`, IPv4-mapped `::ffff:x.x.x.x`,
/// and multi-segment compressed addresses like `2001:db8::1:2`) without regex word-boundary truncation.
fn redact_ipv6_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    let is_v6_char = |b: u8| b.is_ascii_hexdigit() || b == b':' || b == b'.';

    while i < bytes.len() {
        if !is_v6_char(bytes[i]) {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let start = i;
        let mut colon_count = 0usize;
        while i < bytes.len() && is_v6_char(bytes[i]) {
            if bytes[i] == b':' {
                colon_count += 1;
            }
            i += 1;
        }
        let candidate = &input[start..i];
        if colon_count < 2 {
            out.push_str(candidate);
            continue;
        }
        if let Ok(ip) = candidate.parse::<Ipv6Addr>() {
            if is_preserved_ipv6(&ip) {
                out.push_str(candidate);
            } else {
                out.push_str("[REDACTED_IP]");
            }
            continue;
        }
        // Handle unbracketed `ipv6:port` where stripping the final `:port` yields a valid IPv6 literal
        if let Some((ip_part, port_part)) = candidate.rsplit_once(':')
            && !port_part.is_empty()
            && port_part.parse::<u16>().is_ok()
            && let Ok(ip) = ip_part.parse::<Ipv6Addr>()
        {
            if is_preserved_ipv6(&ip) {
                out.push_str(candidate);
            } else {
                out.push_str("[REDACTED_IP]:");
                out.push_str(port_part);
            }
            continue;
        }
        out.push_str(candidate);
    }
    out
}

/// Redacts IPs (IPv4 & IPv6), UUIDs, URI userinfo, Bearer tokens, Rust `Debug` `Some("...")` secrets,
/// JSON/quoted key-value secrets, and key parameters from diagnostic logs before display or export.
pub fn sanitize_log_line(line: &str) -> String {
    static RE_UUID: OnceLock<Regex> = OnceLock::new();
    static RE_URI_CREDS: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_SECRET: OnceLock<Regex> = OnceLock::new();
    static RE_IPV4: OnceLock<Regex> = OnceLock::new();

    let re_uuid = RE_UUID.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
            .expect("valid uuid regex")
    });
    let re_uri_creds = RE_URI_CREDS
        .get_or_init(|| Regex::new(r"(?i)(://)([^\s/@]+)(@)").expect("valid uri creds regex"));
    let re_bearer = RE_BEARER.get_or_init(|| {
        Regex::new(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*").expect("valid bearer regex")
    });
    let re_secret = RE_SECRET.get_or_init(|| {
        Regex::new(
            r#"(?i)(["']?(?:password|passwd|psk|pbk|private_key_passphrase|private_key|private-key|public_key|public-key|preshared_key|pre_shared_key|secret|dev_token|token|authorization|auth_str|auth-str|auth|api_key|cookie|short_id|short-id|sid|mtls_key_pem|mtls_private_key|ech_config|obfs_param|obfs-password|protocol_param)["']?\s*[:=]\s*)(?:Some\(\s*"(?:\\.|[^"\\])*"\s*\)|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|([^\s,&"'\}\]\)]+))"#,
        )
        .expect("valid secret regex")
    });
    let re_ipv4 = RE_IPV4.get_or_init(|| {
        Regex::new(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
        )
        .expect("valid ipv4 regex")
    });

    let step1 = re_uuid.replace_all(line, "[REDACTED_UUID]");
    let step2 = re_uri_creds.replace_all(&step1, "${1}[REDACTED_SECRET]${3}");
    let step3 = re_bearer.replace_all(&step2, "${1} [REDACTED_SECRET]");
    let step4 = re_secret.replace_all(&step3, |caps: &regex::Captures<'_>| {
        if caps.get(2).is_some_and(|m| m.as_str() == "None") {
            caps[0].to_string()
        } else {
            format!("{}[REDACTED_SECRET]", &caps[1])
        }
    });
    // Redact IPv6 before IPv4 so IPv4-mapped IPv6 (`::ffff:203.0.113.5`) is parsed & redacted intact.
    let step5 = redact_ipv6_tokens(&step4);
    let step6 = re_ipv4.replace_all(&step5, |caps: &regex::Captures<'_>| {
        let ip = &caps[0];
        if ip.starts_with("127.")
            || ip.starts_with("198.18.")
            || ip.starts_with("198.19.")
            || ip == "0.0.0.0"
        {
            ip.to_string()
        } else {
            "[REDACTED_IP]".to_string()
        }
    });
    step6.into_owned()
}

/// Associated data binding sealed override programs to their slot.
const RUNTIME_OVERRIDES_AAD: &str = "runtime:config_override:v1";

/// Override programs (`json_patch`, `yaml_append`, `js_script` and their toggles) stored with the
/// vault key instead of in the plaintext `runtime_settings` row: they stay confidential, and
/// editing the SQLite file cannot swap them for different programs.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct SealedOverrides {
    enabled: bool,
    json_patch: String,
    yaml_append: String,
    js_enabled: bool,
    js_script: String,
}

impl SealedOverrides {
    fn take_from(ov: &mut crate::ConfigOverride) -> Self {
        Self {
            enabled: std::mem::take(&mut ov.enabled),
            json_patch: std::mem::take(&mut ov.json_patch),
            yaml_append: std::mem::take(&mut ov.yaml_append),
            js_enabled: std::mem::take(&mut ov.js_enabled),
            js_script: std::mem::take(&mut ov.js_script),
        }
    }

    fn apply_to(self, ov: &mut crate::ConfigOverride) {
        ov.enabled = self.enabled;
        ov.json_patch = self.json_patch;
        ov.yaml_append = self.yaml_append;
        ov.js_enabled = self.js_enabled;
        ov.js_script = self.js_script;
    }
}
