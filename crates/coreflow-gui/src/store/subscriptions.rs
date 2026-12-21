//! Subscription lifecycle of [`AppStore`]: creating, refreshing and toggling subscriptions,
//! applying the Sub-Store pipeline, and merging fetched topology (nodes, groups, relay chains,
//! rules and rule providers) into the bundle.

use super::*;

impl AppStore {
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
        let Some(sub) = self
            .bundle
            .subscriptions
            .iter_mut()
            .find(|s| s.id == sub_id)
        else {
            return;
        };
        sub.enabled = !sub.enabled;
        let sub_bg = sub.clone();
        let enabled = sub.enabled;
        let name = sub.name.clone();
        self.local_edits_made = true;
        self.enqueue_db_write(move |db| db.upsert_subscription(&sub_bg));
        self.recompute_compat();

        let lang = self.ui_lang;
        let default_disabled_err = if self.bundle.runtime.routing_mode != RoutingMode::Direct
            && !self.bundle.runtime.app_whitelist_only
        {
            self.target_disabled_sub_error(&self.bundle.runtime.default_outbound)
        } else {
            None
        };

        if !enabled {
            if let Some(err) = default_disabled_err.or_else(|| self.first_blocking_error()) {
                self.daemon_has_active_bundle = false;
                self.reload_in_flight = false;
                let msg = if self.service_status.state != ProxyRunState::Stopped {
                    match lang {
                        UiLang::ZhCn => format!(
                            "已禁用订阅「{name}」，但当前默认出口仍指向该订阅（运行中代理保持原配置以防直连泄露）：{err}。请切换至其他可用出口或停止代理。"
                        ),
                        UiLang::EnUs => format!(
                            "Disabled subscription '{name}', but current default exit belongs to it (kept running proxy unchanged to prevent a DIRECT leak): {err}. Select another active exit or stop the proxy."
                        ),
                    }
                } else {
                    match lang {
                        UiLang::ZhCn => format!(
                            "已禁用订阅「{name}」（提示：当前默认出口属于该已禁用订阅，启动代理前请切换至其他可用节点或重新启用）"
                        ),
                        UiLang::EnUs => format!(
                            "Disabled subscription '{name}' (note: current default exit belongs to it; select another target before starting)"
                        ),
                    }
                };
                self.set_notice(msg, true);
                return;
            }
            self.reload_if_running();
            self.set_notice(
                match lang {
                    UiLang::ZhCn => format!(
                        "已禁用订阅「{name}」（所属节点、策略组与分流规则已暂停参与代理编译与自动更新）"
                    ),
                    UiLang::EnUs => format!(
                        "Disabled subscription '{name}' (its nodes, groups, and rules are excluded from compilation and auto-sync)"
                    ),
                },
                false,
            );
        } else {
            if self.service_status.state != ProxyRunState::Stopped
                && let Some(err) = default_disabled_err.or_else(|| self.first_blocking_error())
            {
                self.daemon_has_active_bundle = false;
                self.reload_in_flight = false;
                self.set_notice(
                    match lang {
                        UiLang::ZhCn => format!(
                            "已启用订阅「{name}」，但运行中代理存在兼容性阻断未能热重载：{err}"
                        ),
                        UiLang::EnUs => format!(
                            "Enabled subscription '{name}', but running proxy could not reload (blocking error): {err}"
                        ),
                    },
                    true,
                );
                return;
            }
            self.reload_if_running();
            self.set_notice(
                match lang {
                    UiLang::ZhCn => {
                        format!("已启用订阅「{name}」（所属节点、策略组与规则已恢复生效）")
                    }
                    UiLang::EnUs => {
                        format!(
                            "Enabled subscription '{name}' (nodes, groups, and rules are active)"
                        )
                    }
                },
                false,
            );
        }
    }

    pub fn cycle_subscription_interval(&mut self, sub_id: SubId) {
        if !self.ensure_writable_db() {
            return;
        }
        let Some(sub) = self
            .bundle
            .subscriptions
            .iter_mut()
            .find(|s| s.id == sub_id)
        else {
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
        let Some(sub) = self
            .bundle
            .subscriptions
            .iter_mut()
            .find(|s| s.id == sub_id)
        else {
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
        let Some(sub) = self
            .bundle
            .subscriptions
            .iter_mut()
            .find(|s| s.id == sub_id)
        else {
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
                UiLang::EnUs => {
                    format!("Switched import mode to '{mode_label}' and triggered sync")
                }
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
                    UiLang::ZhCn => {
                        format!("已保存订阅「{sub_name}」的 Sub-Store 规则，下次刷新生效")
                    }
                    UiLang::EnUs => format!("Saved Sub-Store pipeline for '{sub_name}'"),
                },
                false,
            );
            return;
        }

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

        // Build exact `removed_dup_id -> survivor_id` map for nodes merged solely by `deduplicate`.
        let mut dedup_remap: HashMap<NodeId, NodeId> = HashMap::new();
        if pipe.deduplicate {
            let mut pipe_no_dedup = pipe.clone();
            pipe_no_dedup.deduplicate = false;
            let filter_passed_ids: HashSet<NodeId> =
                apply_substore_pipeline(sub_nodes.clone(), &pipe_no_dedup)
                    .into_iter()
                    .map(|n| n.id)
                    .collect();
            let mut survivor_by_sig: HashMap<
                (String, u16, coreflow_ir::ProtocolKind, String, String),
                NodeId,
            > = HashMap::new();
            for orig in &sub_nodes {
                if kept_sub_ids.contains(&orig.id) {
                    survivor_by_sig.insert(substore_node_dedup_sig(orig), orig.id);
                }
            }
            for orig in &sub_nodes {
                if !kept_sub_ids.contains(&orig.id)
                    && filter_passed_ids.contains(&orig.id)
                    && let Some(&surv_id) = survivor_by_sig.get(&substore_node_dedup_sig(orig))
                {
                    dedup_remap.insert(orig.id, surv_id);
                }
            }
        }

        // Remap multi-hop chains where a deduplicated hop can cleanly point to its survivor
        // without creating a duplicate hop inside the same chain.
        let mut touched_chains: Vec<ProxyChain> = Vec::new();
        if !dedup_remap.is_empty() {
            for chain in &mut self.bundle.chains {
                let mut changed = false;
                let existing_refs: HashSet<NodeId> =
                    chain.referenced_node_ids().into_iter().collect();
                for hop in &mut chain.hops {
                    if let Some(&surv) = dedup_remap.get(hop)
                        && !existing_refs.contains(&surv)
                    {
                        *hop = surv;
                        changed = true;
                    }
                }
                for target in &mut chain.hop_targets {
                    if let OutboundTarget::Node(nid) = target
                        && let Some(&surv) = dedup_remap.get(nid)
                        && !existing_refs.contains(&surv)
                    {
                        *nid = surv;
                        changed = true;
                    }
                }
                if changed {
                    touched_chains.push(chain.clone());
                }
            }
        }

        let chain_hops: HashSet<NodeId> = self
            .bundle
            .chains
            .iter()
            .flat_map(|c| c.referenced_node_ids())
            .collect();

        // Retain chain-referenced hop nodes (not remapped above) so active multi-hop chains remain valid.
        let mut retained_chain_count = 0usize;
        for orig in &sub_nodes {
            if chain_hops.contains(&orig.id) && kept_sub_ids.insert(orig.id) {
                dedup_remap.remove(&orig.id);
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
        let mut updated_nodes_bg = transformed.clone();
        untouched_nodes.extend(transformed);
        self.bundle.nodes = untouched_nodes;

        // Remap or scrub `dial_opts.dialer` across all surviving nodes.
        let live_node_ids: HashSet<NodeId> = self.bundle.nodes.iter().map(|n| n.id).collect();
        for node in &mut self.bundle.nodes {
            if let Some(OutboundTarget::Node(dial_nid)) = node.dial_opts.dialer {
                if let Some(&surv) = dedup_remap.get(&dial_nid) {
                    let next = (surv != node.id && live_node_ids.contains(&surv))
                        .then_some(OutboundTarget::Node(surv));
                    if node.dial_opts.dialer != next {
                        node.dial_opts.dialer = next;
                        if !updated_nodes_bg.iter().any(|u| u.id == node.id) {
                            updated_nodes_bg.push(node.clone());
                        }
                    }
                } else if del_set.contains(&dial_nid) || !live_node_ids.contains(&dial_nid) {
                    node.dial_opts.dialer = None;
                    if !updated_nodes_bg.iter().any(|u| u.id == node.id) {
                        updated_nodes_bg.push(node.clone());
                    }
                }
            }
        }

        let mut runtime_dirty = false;
        if let OutboundTarget::Node(nid) = self.bundle.runtime.default_outbound {
            if let Some(&surv) = dedup_remap.get(&nid) {
                self.bundle.runtime.default_outbound = OutboundTarget::Node(surv);
                runtime_dirty = true;
            } else if del_set.contains(&nid) {
                self.bundle.runtime.default_outbound = OutboundTarget::Direct;
                runtime_dirty = true;
            }
        }

        let mut groups_dirty = false;
        for grp in &mut self.bundle.proxy_groups {
            let prev_members = grp.members.clone();
            let prev_ord = grp.ordered_entries.clone();
            let prev_sel = grp.selected.clone();

            let mut seen_m = HashSet::with_capacity(grp.members.len());
            let mut next_members = Vec::with_capacity(grp.members.len());
            for mid in grp.members.drain(..) {
                let mapped = dedup_remap.get(&mid).copied().unwrap_or(mid);
                if !del_set.contains(&mapped) && seen_m.insert(mapped) {
                    next_members.push(mapped);
                }
            }
            grp.members = next_members;

            if !grp.ordered_entries.is_empty() {
                let mut seen_ord = HashSet::with_capacity(grp.ordered_entries.len());
                let mut next_ord = Vec::with_capacity(grp.ordered_entries.len());
                for entry in grp.ordered_entries.drain(..) {
                    match entry {
                        OutboundTarget::Node(nid) => {
                            let mapped = dedup_remap.get(&nid).copied().unwrap_or(nid);
                            let candidate = OutboundTarget::Node(mapped);
                            if !del_set.contains(&mapped) && seen_ord.insert(candidate.clone()) {
                                next_ord.push(candidate);
                            }
                        }
                        other => {
                            if seen_ord.insert(other.clone()) {
                                next_ord.push(other);
                            }
                        }
                    }
                }
                grp.ordered_entries = next_ord;
            }

            if let Some(OutboundTarget::Node(nid)) = grp.selected {
                if let Some(&surv) = dedup_remap.get(&nid) {
                    grp.selected = Some(OutboundTarget::Node(surv));
                } else if del_set.contains(&nid) {
                    grp.selected = None;
                }
            }

            if grp.members != prev_members
                || grp.ordered_entries != prev_ord
                || grp.selected != prev_sel
            {
                groups_dirty = true;
            }
        }

        // Remap or scrub app_rules and traffic_rules referencing deduplicated or pruned nodes!
        let mut touched_app_rules = Vec::new();
        for rule in &mut self.bundle.app_rules {
            if let OutboundTarget::Node(nid) = rule.target {
                if let Some(&surv) = dedup_remap.get(&nid) {
                    rule.target = OutboundTarget::Node(surv);
                    touched_app_rules.push(rule.clone());
                } else if del_set.contains(&nid) {
                    rule.target = OutboundTarget::DefaultOutbound;
                    touched_app_rules.push(rule.clone());
                }
            }
        }
        let mut touched_traffic_rules = Vec::new();
        for rule in &mut self.bundle.traffic_rules {
            if let OutboundTarget::Node(nid) = rule.target {
                if let Some(&surv) = dedup_remap.get(&nid) {
                    rule.target = OutboundTarget::Node(surv);
                    touched_traffic_rules.push(rule.clone());
                } else if del_set.contains(&nid) {
                    rule.target = OutboundTarget::DefaultOutbound;
                    touched_traffic_rules.push(rule.clone());
                }
            }
        }

        let mut next_sub_node_ids =
            Vec::with_capacity(self.bundle.subscriptions[sub_idx].node_ids.len());
        let mut seen_sub_nids = HashSet::new();
        for nid in self.bundle.subscriptions[sub_idx].node_ids.drain(..) {
            let mapped = dedup_remap.get(&nid).copied().unwrap_or(nid);
            if kept_sub_ids.contains(&mapped) && seen_sub_nids.insert(mapped) {
                next_sub_node_ids.push(mapped);
            }
        }
        self.bundle.subscriptions[sub_idx].node_ids = next_sub_node_ids;
        let sub_bg = self.bundle.subscriptions[sub_idx].clone();
        let groups_bg = groups_dirty.then(|| self.bundle.proxy_groups.clone());
        let rt_bg = runtime_dirty.then(|| self.bundle.runtime.clone());

        self.enqueue_db_write(move |db| {
            for ch in &touched_chains {
                db.upsert_chain(ch)?;
            }
            if !to_delete.is_empty() {
                let _skipped = db.delete_nodes_batch(&to_delete)?;
            }
            if !updated_nodes_bg.is_empty() {
                db.upsert_nodes_batch(&updated_nodes_bg)?;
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
                UiLang::EnUs => {
                    format!(", {retained_chain_count} chain-referenced nodes protected")
                }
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

    pub(super) fn apply_fetched_subscription(
        &mut self,
        sub_id: Option<SubId>,
        group_name: &str,
        url: &str,
        mut fetched: FetchedSubscription,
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

        let mut old_node_set: HashSet<NodeId> = old_node_ids.iter().copied().collect();
        let mut old_group_set: HashSet<GroupId> = old_group_ids.iter().copied().collect();
        let mut old_rule_set: HashSet<TrafficRuleId> = old_rule_ids.iter().copied().collect();
        if let Some(sid) = resolved_sub_id {
            for n in &self.bundle.nodes {
                if n.source_sub_id == Some(sid) {
                    old_node_set.insert(n.id);
                }
            }
            for g in &self.bundle.proxy_groups {
                if g.source_sub_id == Some(sid) {
                    old_group_set.insert(g.id);
                }
            }
            for r in &self.bundle.traffic_rules {
                if r.source_sub_id == Some(sid) {
                    old_rule_set.insert(r.id);
                }
            }
        }
        let old_chain_ids: Vec<ChainId> = resolved_sub_id
            .map(|sid| {
                self.bundle
                    .chains
                    .iter()
                    .filter(|c| c.source_sub_id == Some(sid))
                    .map(|c| c.id)
                    .collect()
            })
            .unwrap_or_default();
        let old_chain_set: HashSet<ChainId> = old_chain_ids.iter().copied().collect();

        // Capture explicit `Direct` selection and whether `default_outbound` belonged to this
        // subscription BEFORE any reconciliation or pruning mutates `self.bundle`!
        let pool_was_empty = self.bundle.nodes.is_empty()
            && self.bundle.proxy_groups.is_empty()
            && self.bundle.chains.is_empty()
            && old_node_set.is_empty()
            && old_group_set.is_empty()
            && old_chain_set.is_empty();
        let was_explicit_direct =
            matches!(self.bundle.runtime.default_outbound, OutboundTarget::Direct)
                && (!pool_was_empty || self.local_edits_made);
        let prev_default_belonged_to_sub = match &self.bundle.runtime.default_outbound {
            OutboundTarget::Node(nid) => old_node_set.contains(nid),
            OutboundTarget::Group(gid) => old_group_set.contains(gid),
            OutboundTarget::Chain(cid) => old_chain_set.contains(cid),
            _ => false,
        };

        let existing_sub_nodes: Vec<coreflow_ir::StandaloneNode> = self
            .bundle
            .nodes
            .iter()
            .filter(|n| old_node_set.contains(&n.id))
            .cloned()
            .collect();
        let existing_sub_groups: Vec<ProxyGroup> = self
            .bundle
            .proxy_groups
            .iter()
            .filter(|g| old_group_set.contains(&g.id))
            .cloned()
            .collect();
        let existing_sub_chains: Vec<ProxyChain> = self
            .bundle
            .chains
            .iter()
            .filter(|c| old_chain_set.contains(&c.id))
            .cloned()
            .collect();

        let mut parsed_for_reconcile = coreflow_ir::ParsedSubscriptionBundle {
            nodes: std::mem::take(&mut fetched.nodes),
            proxy_groups: std::mem::take(&mut fetched.proxy_groups),
            traffic_rules: std::mem::take(&mut fetched.traffic_rules),
            rule_providers: std::mem::take(&mut fetched.rule_providers),
            default_target: fetched.default_target.take(),
            chains: std::mem::take(&mut fetched.chains),
            proxy_providers: Vec::new(),
            group_provider_uses: Vec::new(),
        };
        let reconcile_report = coreflow_ir::reconcile_refreshed_subscription(
            &mut parsed_for_reconcile,
            &existing_sub_nodes,
            &existing_sub_groups,
            &existing_sub_chains,
        );

        let mut runtime_dirty = false;
        let remapped_default = reconcile_report.remap_target(&self.bundle.runtime.default_outbound);
        if remapped_default != self.bundle.runtime.default_outbound {
            self.bundle.runtime.default_outbound = remapped_default;
            runtime_dirty = true;
        }

        // Remove this subscription's previous rule-providers first (only those owned by this sub),
        // then disambiguate refreshed providers against all remaining providers from other subs/manual!
        let old_prov_set: HashSet<&str> = old_providers.iter().map(String::as_str).collect();
        let other_sub_claimed_provs: HashSet<String> = self
            .bundle
            .subscriptions
            .iter()
            .filter(|s| Some(s.id) != resolved_sub_id)
            .flat_map(|s| s.provider_names.iter().cloned())
            .collect();
        let mut removed_provider_names: Vec<String> = Vec::new();
        self.bundle.rule_providers.retain(|p| {
            let owned_by_this = (resolved_sub_id.is_some() && p.source_sub_id == resolved_sub_id)
                || (p.source_sub_id.is_none()
                    && old_prov_set.contains(p.name.as_str())
                    && !other_sub_claimed_provs.contains(&p.name));
            if owned_by_this {
                removed_provider_names.push(p.name.clone());
                false
            } else {
                true
            }
        });
        if let Some(sid) = resolved_sub_id {
            let _ = coreflow_ir::disambiguate_subscription_rule_providers(
                sid,
                &mut parsed_for_reconcile.rule_providers,
                &mut parsed_for_reconcile.traffic_rules,
                &self.bundle.rule_providers,
            );
        }
        let refreshed_prov_names: HashSet<&str> = parsed_for_reconcile
            .rule_providers
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        removed_provider_names.retain(|name| !refreshed_prov_names.contains(name.as_str()));

        let reconciled_node_ids: HashSet<NodeId> =
            parsed_for_reconcile.nodes.iter().map(|n| n.id).collect();
        let reconciled_group_ids: HashSet<GroupId> = parsed_for_reconcile
            .proxy_groups
            .iter()
            .map(|g| g.id)
            .collect();
        let reconciled_chain_ids: HashSet<ChainId> =
            parsed_for_reconcile.chains.iter().map(|c| c.id).collect();

        // Replace this subscription's chains, groups, and traffic rules with the reconciled ones.
        self.bundle
            .chains
            .retain(|c| !old_chain_set.contains(&c.id));
        self.bundle
            .proxy_groups
            .retain(|g| !old_group_set.contains(&g.id));
        let old_rule_ids_for_db: Vec<TrafficRuleId> = old_rule_set.iter().copied().collect();
        self.bundle
            .traffic_rules
            .retain(|r| !old_rule_set.contains(&r.id));

        // Remap surviving manual / other-subscription chains before computing chain-protected nodes.
        let mut touched_external_chains: Vec<ProxyChain> = Vec::new();
        for chain in &mut self.bundle.chains {
            let mut changed = false;
            let current_nodes: HashSet<NodeId> = chain.referenced_node_ids().into_iter().collect();
            for hop in &mut chain.hops {
                if let Some(&mapped) = reconcile_report.node_id_map.get(hop)
                    && mapped != *hop
                    && !current_nodes.contains(&mapped)
                {
                    *hop = mapped;
                    changed = true;
                }
            }
            for target in &mut chain.hop_targets {
                let next = reconcile_report.remap_target(target);
                if next != *target {
                    let dup_node =
                        matches!(&next, OutboundTarget::Node(nid) if current_nodes.contains(nid));
                    if !dup_node {
                        *target = next;
                        changed = true;
                    }
                }
            }
            if changed {
                touched_external_chains.push(chain.clone());
            }
        }

        let surviving_chain_hops: HashSet<NodeId> = self
            .bundle
            .chains
            .iter()
            .flat_map(|c| c.referenced_node_ids())
            .collect();

        // Genuinely removed subscription IDs (excluding reused IDs and chain-protected hop nodes).
        let removed_chain_ids: Vec<ChainId> = old_chain_set
            .iter()
            .copied()
            .filter(|cid| !reconciled_chain_ids.contains(cid))
            .collect();
        let removed_group_ids: Vec<GroupId> = old_group_set
            .iter()
            .copied()
            .filter(|gid| !reconciled_group_ids.contains(gid))
            .collect();
        let removed_node_ids: Vec<NodeId> = old_node_set
            .iter()
            .copied()
            .filter(|nid| !reconciled_node_ids.contains(nid) && !surviving_chain_hops.contains(nid))
            .collect();

        for cid in &removed_chain_ids {
            self.chain_latencies.remove(cid);
        }

        // Remove all old subscription nodes EXCEPT removed nodes still protected by an external chain
        // (reconciled nodes are replaced in-place by `parsed_for_reconcile.nodes`, never duplicated!).
        let protected_orphan_node_ids: Vec<NodeId> = old_node_set
            .iter()
            .copied()
            .filter(|nid| !reconciled_node_ids.contains(nid) && surviving_chain_hops.contains(nid))
            .collect();
        let protected_set: HashSet<NodeId> = protected_orphan_node_ids.iter().copied().collect();
        self.bundle
            .nodes
            .retain(|n| !old_node_set.contains(&n.id) || protected_set.contains(&n.id));

        let mut new_node_ids: Vec<NodeId> = protected_orphan_node_ids;
        let mut nodes_bg = Vec::with_capacity(parsed_for_reconcile.nodes.len());
        for mut node in parsed_for_reconcile.nodes {
            node.group = target_group.clone();
            node.source_sub_id = resolved_sub_id;
            new_node_ids.push(node.id);
            nodes_bg.push(node.clone());
            self.bundle.nodes.push(node);
        }

        let mut chains_bg = Vec::with_capacity(parsed_for_reconcile.chains.len());
        for mut chain in parsed_for_reconcile.chains {
            chain.source_sub_id = resolved_sub_id;
            chains_bg.push(chain.clone());
            self.bundle.chains.push(chain);
        }

        let mut new_group_ids = Vec::with_capacity(parsed_for_reconcile.proxy_groups.len());
        let mut groups_bg = Vec::with_capacity(parsed_for_reconcile.proxy_groups.len());
        for mut grp in parsed_for_reconcile.proxy_groups {
            grp.source_sub_id = resolved_sub_id;
            new_group_ids.push(grp.id);
            groups_bg.push(grp.clone());
            self.bundle.proxy_groups.push(grp);
        }

        let mut new_provider_names = Vec::with_capacity(parsed_for_reconcile.rule_providers.len());
        let mut providers_bg = Vec::with_capacity(parsed_for_reconcile.rule_providers.len());
        for mut prov in parsed_for_reconcile.rule_providers {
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
        let mut new_rule_ids = Vec::with_capacity(parsed_for_reconcile.traffic_rules.len());
        let mut rules_bg = Vec::with_capacity(parsed_for_reconcile.traffic_rules.len());
        for (i, mut rule) in parsed_for_reconcile.traffic_rules.into_iter().enumerate() {
            rule.source_sub_id = resolved_sub_id;
            rule.priority = base_prio + (i as i32) * 10;
            new_rule_ids.push(rule.id);
            rules_bg.push(rule.clone());
            self.bundle.traffic_rules.push(rule);
        }

        // Reconcile and scrub external / manual groups, app_rules, user traffic_rules, and node dialers!
        let live_nodes: HashSet<NodeId> = self.bundle.nodes.iter().map(|n| n.id).collect();
        let live_groups: HashSet<GroupId> = self.bundle.proxy_groups.iter().map(|g| g.id).collect();
        let live_chains: HashSet<ChainId> = self.bundle.chains.iter().map(|c| c.id).collect();

        let is_target_alive = |tgt: &OutboundTarget| -> bool {
            match tgt {
                OutboundTarget::Direct
                | OutboundTarget::Block
                | OutboundTarget::DefaultOutbound => true,
                OutboundTarget::Node(nid) => live_nodes.contains(nid),
                OutboundTarget::Group(gid) => live_groups.contains(gid),
                OutboundTarget::Chain(cid) => live_chains.contains(cid),
            }
        };

        let mut touched_other_groups: Vec<ProxyGroup> = Vec::new();
        for grp in &mut self.bundle.proxy_groups {
            if reconciled_group_ids.contains(&grp.id) {
                continue;
            }
            let before_grp = grp.clone();

            let mut seen_m = HashSet::with_capacity(grp.members.len());
            let mut next_members = Vec::with_capacity(grp.members.len());
            for mid in grp.members.drain(..) {
                let mapped = reconcile_report
                    .node_id_map
                    .get(&mid)
                    .copied()
                    .unwrap_or(mid);
                if live_nodes.contains(&mapped) && seen_m.insert(mapped) {
                    next_members.push(mapped);
                }
            }
            grp.members = next_members;

            let mut seen_sg = HashSet::with_capacity(grp.sub_groups.len());
            let mut next_sg = Vec::with_capacity(grp.sub_groups.len());
            for sgid in grp.sub_groups.drain(..) {
                let mapped = reconcile_report
                    .group_id_map
                    .get(&sgid)
                    .copied()
                    .unwrap_or(sgid);
                if mapped != grp.id && live_groups.contains(&mapped) && seen_sg.insert(mapped) {
                    next_sg.push(mapped);
                }
            }
            grp.sub_groups = next_sg;

            let mut seen_ch = HashSet::with_capacity(grp.chains.len());
            let mut next_ch = Vec::with_capacity(grp.chains.len());
            for cid in grp.chains.drain(..) {
                let mapped = reconcile_report
                    .chain_id_map
                    .get(&cid)
                    .copied()
                    .unwrap_or(cid);
                if live_chains.contains(&mapped) && seen_ch.insert(mapped) {
                    next_ch.push(mapped);
                }
            }
            grp.chains = next_ch;

            if !grp.ordered_entries.is_empty() {
                let mut seen_ord = HashSet::with_capacity(grp.ordered_entries.len());
                let mut next_ord = Vec::with_capacity(grp.ordered_entries.len());
                for entry in grp.ordered_entries.drain(..) {
                    let mapped = reconcile_report.remap_target(&entry);
                    let valid = match &mapped {
                        OutboundTarget::Direct => grp.include_direct,
                        OutboundTarget::Block => grp.include_reject,
                        OutboundTarget::Node(nid) => live_nodes.contains(nid),
                        OutboundTarget::Group(gid) => *gid != grp.id && live_groups.contains(gid),
                        OutboundTarget::Chain(cid) => live_chains.contains(cid),
                        OutboundTarget::DefaultOutbound => false,
                    };
                    if valid && seen_ord.insert(mapped.clone()) {
                        next_ord.push(mapped);
                    }
                }
                grp.ordered_entries = next_ord;
            }

            if let Some(sel) = &grp.selected {
                let mapped_sel = reconcile_report.remap_target(sel);
                if is_target_alive(&mapped_sel) && mapped_sel != OutboundTarget::Group(grp.id) {
                    grp.selected = Some(mapped_sel);
                } else {
                    grp.selected = None;
                }
            }

            if *grp != before_grp {
                touched_other_groups.push(grp.clone());
            }
        }

        let mut touched_app_rules = Vec::new();
        for rule in &mut self.bundle.app_rules {
            let mapped = reconcile_report.remap_target(&rule.target);
            let next = if is_target_alive(&mapped) {
                mapped
            } else {
                OutboundTarget::DefaultOutbound
            };
            if rule.target != next {
                rule.target = next;
                touched_app_rules.push(rule.clone());
            }
        }

        let new_rule_id_set: HashSet<TrafficRuleId> = new_rule_ids.iter().copied().collect();
        for rule in &mut self.bundle.traffic_rules {
            if new_rule_id_set.contains(&rule.id) {
                continue;
            }
            let mapped = reconcile_report.remap_target(&rule.target);
            let next = if is_target_alive(&mapped) {
                mapped
            } else {
                OutboundTarget::DefaultOutbound
            };
            if rule.target != next {
                rule.target = next;
                rules_bg.push(rule.clone());
            }
        }

        for node in &mut self.bundle.nodes {
            let Some(cur_dialer) = node.dial_opts.dialer.clone() else {
                continue;
            };
            let mapped = reconcile_report.remap_target(&cur_dialer);
            let self_loop = matches!(&mapped, OutboundTarget::Node(nid) if *nid == node.id);
            let next = (!self_loop && is_target_alive(&mapped)).then_some(mapped);
            if node.dial_opts.dialer != next {
                node.dial_opts.dialer = next;
                if let Some(existing) = nodes_bg.iter_mut().find(|n| n.id == node.id) {
                    *existing = node.clone();
                } else {
                    nodes_bg.push(node.clone());
                }
            }
        }

        // Never overwrite an explicit `Direct` choice! Only fall back to `parsed_for_reconcile.default_target`
        // when the pool was completely empty on initial onboarding OR when the user's previous selection
        // belonged to this subscription and was genuinely removed.
        let default_target_candidate = parsed_for_reconcile.default_target.clone();
        let pick_sub_default = |nodes_slice: &[coreflow_ir::StandaloneNode]| -> OutboundTarget {
            default_target_candidate
                .clone()
                .filter(&is_target_alive)
                .or_else(|| new_group_ids.first().copied().map(OutboundTarget::Group))
                .or_else(|| {
                    let sub_nodes_slice: Vec<_> = nodes_slice
                        .iter()
                        .filter(|n| reconciled_node_ids.contains(&n.id))
                        .cloned()
                        .collect();
                    coreflow_ir::select_first_usable_node(&sub_nodes_slice)
                })
                .unwrap_or(OutboundTarget::Direct)
        };

        if pool_was_empty
            && !was_explicit_direct
            && matches!(self.bundle.runtime.default_outbound, OutboundTarget::Direct)
        {
            let initial_target = pick_sub_default(&self.bundle.nodes);
            if self.bundle.runtime.default_outbound != initial_target {
                self.bundle.runtime.default_outbound = initial_target;
                runtime_dirty = true;
            }
        } else if !was_explicit_direct && !is_target_alive(&self.bundle.runtime.default_outbound) {
            let fallback_target = if prev_default_belonged_to_sub {
                pick_sub_default(&self.bundle.nodes)
            } else {
                OutboundTarget::Direct
            };
            if self.bundle.runtime.default_outbound != fallback_target {
                self.bundle.runtime.default_outbound = fallback_target;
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
            for chain_id in &removed_chain_ids {
                db.delete_chain(*chain_id)?;
            }
            if !removed_group_ids.is_empty() {
                db.delete_proxy_groups_batch(&removed_group_ids)?;
            }
            if !old_rule_ids_for_db.is_empty() {
                db.delete_traffic_rules_batch(&old_rule_ids_for_db)?;
            }
            if !removed_provider_names.is_empty() {
                db.delete_rule_providers_batch(&removed_provider_names)?;
            }
            if !removed_node_ids.is_empty() {
                let _ = db.delete_nodes_batch(&removed_node_ids)?;
            }
            if !nodes_bg.is_empty() {
                db.upsert_nodes_batch(&nodes_bg)?;
            }
            for chain in &touched_external_chains {
                db.upsert_chain(chain)?;
            }
            for chain in &chains_bg {
                db.upsert_chain(chain)?;
            }
            if !touched_other_groups.is_empty() {
                db.upsert_proxy_groups_batch(&touched_other_groups)?;
            }
            if !groups_bg.is_empty() {
                db.upsert_proxy_groups_batch(&groups_bg)?;
            }
            if !providers_bg.is_empty() {
                db.upsert_rule_providers_batch(&providers_bg)?;
            }
            for ar in &touched_app_rules {
                db.upsert_app_rule(ar)?;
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
        let Some(pos) = self
            .bundle
            .subscriptions
            .iter()
            .position(|s| s.id == sub_id)
        else {
            return;
        };
        self.pending_batch_subs.remove(&sub_id);
        self.auto_refresh_cooldowns.remove(&sub_id);
        let sub = self.bundle.subscriptions.remove(pos);

        if remove_nodes {
            // 1. Delete relay chains imported from this subscription BEFORE computing surviving chain hops!
            let del_chain_set: HashSet<ChainId> = self
                .bundle
                .chains
                .iter()
                .filter(|c| c.source_sub_id == Some(sub_id))
                .map(|c| c.id)
                .collect();
            if !del_chain_set.is_empty() {
                self.bundle
                    .chains
                    .retain(|c| !del_chain_set.contains(&c.id));
                for cid in &del_chain_set {
                    self.chain_latencies.remove(cid);
                }
                if let OutboundTarget::Chain(cid) = self.bundle.runtime.default_outbound
                    && del_chain_set.contains(&cid)
                {
                    self.bundle.runtime.default_outbound = OutboundTarget::Direct;
                }
                for grp in &mut self.bundle.proxy_groups {
                    grp.chains.retain(|cid| !del_chain_set.contains(cid));
                    grp.ordered_entries.retain(
                        |e| !matches!(e, OutboundTarget::Chain(cid) if del_chain_set.contains(cid)),
                    );
                    if let Some(OutboundTarget::Chain(cid)) = grp.selected
                        && del_chain_set.contains(&cid)
                    {
                        grp.selected = None;
                    }
                }
                for rule in &mut self.bundle.app_rules {
                    if let OutboundTarget::Chain(cid) = rule.target
                        && del_chain_set.contains(&cid)
                    {
                        rule.target = OutboundTarget::DefaultOutbound;
                    }
                }
                for rule in &mut self.bundle.traffic_rules {
                    if let OutboundTarget::Chain(cid) = rule.target
                        && del_chain_set.contains(&cid)
                    {
                        rule.target = OutboundTarget::DefaultOutbound;
                    }
                }
                for node in &mut self.bundle.nodes {
                    if let Some(OutboundTarget::Chain(cid)) = node.dial_opts.dialer
                        && del_chain_set.contains(&cid)
                    {
                        node.dial_opts.dialer = None;
                    }
                }
            }

            // 2. Delete owned policy groups
            let mut grp_set: HashSet<GroupId> = sub.group_ids.iter().copied().collect();
            for g in &self.bundle.proxy_groups {
                if g.source_sub_id == Some(sub_id) {
                    grp_set.insert(g.id);
                }
            }
            if !grp_set.is_empty() {
                self.bundle
                    .proxy_groups
                    .retain(|g| !grp_set.contains(&g.id));
                for grp in &mut self.bundle.proxy_groups {
                    grp.sub_groups.retain(|sg| !grp_set.contains(sg));
                    grp.ordered_entries.retain(
                        |e| !matches!(e, OutboundTarget::Group(gid) if grp_set.contains(gid)),
                    );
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
                for node in &mut self.bundle.nodes {
                    if let Some(OutboundTarget::Group(gid)) = node.dial_opts.dialer
                        && grp_set.contains(&gid)
                    {
                        node.dial_opts.dialer = None;
                    }
                }
            }

            // 3. Delete owned traffic rules & rule providers
            let rule_set: HashSet<TrafficRuleId> = sub.rule_ids.iter().copied().collect();
            self.bundle
                .traffic_rules
                .retain(|r| r.source_sub_id != Some(sub_id) && !rule_set.contains(&r.id));

            let prov_set: HashSet<&str> = sub.provider_names.iter().map(String::as_str).collect();
            let other_claimed: HashSet<String> = self
                .bundle
                .subscriptions
                .iter()
                .flat_map(|s| s.provider_names.iter().cloned())
                .collect();
            self.bundle.rule_providers.retain(|p| {
                let owned = p.source_sub_id == Some(sub_id)
                    || (p.source_sub_id.is_none()
                        && prov_set.contains(p.name.as_str())
                        && !other_claimed.contains(&p.name));
                !owned
            });

            // 4. Delete owned nodes not referenced by any surviving manual/other chain
            let mut sub_node_set: HashSet<NodeId> = sub.node_ids.iter().copied().collect();
            for n in &self.bundle.nodes {
                if n.source_sub_id == Some(sub_id) {
                    sub_node_set.insert(n.id);
                }
            }
            if !sub_node_set.is_empty() {
                let chain_hops: HashSet<NodeId> = self
                    .bundle
                    .chains
                    .iter()
                    .flat_map(|c| c.referenced_node_ids())
                    .collect();
                let del_set: HashSet<NodeId> = sub_node_set
                    .iter()
                    .copied()
                    .filter(|nid| !chain_hops.contains(nid))
                    .collect();
                for n in &mut self.bundle.nodes {
                    if n.source_sub_id == Some(sub_id) {
                        n.source_sub_id = None;
                    }
                }
                if !del_set.is_empty() {
                    self.bundle.nodes.retain(|n| !del_set.contains(&n.id));
                    if let OutboundTarget::Node(nid) = self.bundle.runtime.default_outbound
                        && del_set.contains(&nid)
                    {
                        self.bundle.runtime.default_outbound = OutboundTarget::Direct;
                    }
                    for grp in &mut self.bundle.proxy_groups {
                        grp.members.retain(|m| !del_set.contains(m));
                        grp.ordered_entries.retain(
                            |e| !matches!(e, OutboundTarget::Node(nid) if del_set.contains(nid)),
                        );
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
                    for node in &mut self.bundle.nodes {
                        if let Some(OutboundTarget::Node(nid)) = node.dial_opts.dialer
                            && del_set.contains(&nid)
                        {
                            node.dial_opts.dialer = None;
                        }
                    }
                }
            }
        } else {
            // Detach `source_sub_id` in RAM to match `CoreFlowStore::delete_subscription_with_children(_, false)`
            for n in &mut self.bundle.nodes {
                if n.source_sub_id == Some(sub_id) {
                    n.source_sub_id = None;
                }
            }
            for g in &mut self.bundle.proxy_groups {
                if g.source_sub_id == Some(sub_id) {
                    g.source_sub_id = None;
                }
            }
            for c in &mut self.bundle.chains {
                if c.source_sub_id == Some(sub_id) {
                    c.source_sub_id = None;
                }
            }
            for r in &mut self.bundle.traffic_rules {
                if r.source_sub_id == Some(sub_id) {
                    r.source_sub_id = None;
                }
            }
            for p in &mut self.bundle.rule_providers {
                if p.source_sub_id == Some(sub_id) {
                    p.source_sub_id = None;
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
}

fn substore_node_dedup_sig(
    node: &coreflow_ir::StandaloneNode,
) -> (String, u16, coreflow_ir::ProtocolKind, String, String) {
    let proto_sig = serde_json::to_string(&node.protocol).unwrap_or_default();
    let dial_sig = serde_json::to_string(&node.dial_opts).unwrap_or_default();
    (
        node.server.trim().to_ascii_lowercase(),
        node.port,
        node.protocol_kind(),
        proto_sig,
        dial_sig,
    )
}
