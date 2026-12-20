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
            self.bundle
                .proxy_groups
                .retain(|g| !grp_set.contains(&g.id));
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

        // Chains imported from this subscription's `relay` groups are replaced wholesale.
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
        if !old_chain_ids.is_empty() {
            let chain_set: HashSet<ChainId> = old_chain_ids.iter().copied().collect();
            self.bundle.chains.retain(|c| !chain_set.contains(&c.id));
            for grp in &mut self.bundle.proxy_groups {
                grp.chains.retain(|cid| !chain_set.contains(cid));
            }
            if let OutboundTarget::Chain(cid) = self.bundle.runtime.default_outbound
                && chain_set.contains(&cid)
            {
                self.bundle.runtime.default_outbound = OutboundTarget::Direct;
                runtime_dirty = true;
            }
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

        let mut chains_bg = Vec::with_capacity(fetched.chains.len());
        for mut chain in fetched.chains {
            chain.source_sub_id = resolved_sub_id;
            chains_bg.push(chain.clone());
            self.bundle.chains.push(chain);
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
            for chain_id in &old_chain_ids {
                db.delete_chain(*chain_id)?;
            }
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
            for chain in &chains_bg {
                db.upsert_chain(chain)?;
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
            if !sub.group_ids.is_empty() {
                let grp_set: HashSet<GroupId> = sub.group_ids.iter().copied().collect();
                self.bundle
                    .proxy_groups
                    .retain(|g| !grp_set.contains(&g.id));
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
}
