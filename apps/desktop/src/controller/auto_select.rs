//! Controller submodule: `auto_select`.

use super::*;

impl Controller {
    pub(super) fn resolve_active_display(
        &self,
    ) -> (Option<Uuid>, String, String, String, String, i32) {
        if let (Some(target), Some(members)) =
            (self.active_auto, self.resolve_active_auto_members())
        {
            let (is_global, group) = match target {
                AutoSelectTarget::Global(gid) => (
                    true,
                    self.settings
                        .global_auto_select
                        .groups
                        .iter()
                        .find(|g| g.id == gid),
                ),
                AutoSelectTarget::Subscription(sid, gid) => (
                    false,
                    self.subscriptions
                        .iter()
                        .find(|s| s.id == sid)
                        .and_then(|s| s.auto_groups.iter().find(|g| g.id == gid)),
                ),
            };
            if let Some(group) = group {
                let name = if is_global {
                    format!("Global · {}", group.name)
                } else {
                    group.name.clone()
                };
                let prefix = if is_global { "GLOBAL" } else { "AUTO" };
                let badge = format!("{prefix} / URLTEST · {} servers", members.len());
                return (
                    None,
                    name,
                    String::new(),
                    badge,
                    "urltest".to_owned(),
                    group.icon.to_index(),
                );
            }
        }
        let active = self.active_node();
        let active_id = active.map(|n| n.id);
        let (name, code) = active.map_or_else(
            || ("No server selected".to_owned(), String::new()),
            |n| {
                let (clean, code) = split_flag_code(&n.name);
                (clean, code.unwrap_or_default())
            },
        );
        let badge = active.map_or_else(
            || "Import a subscription or URI".to_owned(),
            format_happ_badge,
        );
        let server = active.map_or_else(String::new, |n| format!("{}:{}", n.server, n.port));
        (active_id, name, code, badge, server, -1)
    }

    pub(super) fn resolve_active_auto_members(&self) -> Option<Vec<Node>> {
        match self.active_auto? {
            AutoSelectTarget::Global(group_id) => {
                if !self.settings.global_auto_select.enabled {
                    return None;
                }
                let group = self
                    .settings
                    .global_auto_select
                    .groups
                    .iter()
                    .find(|g| g.id == group_id && g.enabled)?;
                let members = self.global_group_members(group);
                (!members.is_empty()).then_some(members.into_iter().cloned().collect())
            }
            AutoSelectTarget::Subscription(sub_id, group_id) => {
                let sub = self.subscriptions.iter().find(|s| s.id == sub_id)?;
                if !sub.auto_select_enabled {
                    return None;
                }
                let group = sub
                    .auto_groups
                    .iter()
                    .find(|g| g.id == group_id && g.enabled)?;
                let members = sub_group_members(sub, group);
                (!members.is_empty()).then_some(members.into_iter().cloned().collect())
            }
        }
    }

    pub(super) fn global_group_members(&self, group: &AutoSelectGroup) -> Vec<&Node> {
        let mut out = Vec::new();
        for sub in &self.subscriptions {
            for node in &sub.nodes {
                if sub.is_node_archived(node) {
                    continue;
                }
                let key = global_node_exclusion_key(sub.id, node);
                if group.includes_node(node, &key) {
                    out.push(node);
                }
            }
        }
        out
    }

    pub(super) fn build_sub_auto_rows(&self, sub: &Subscription, needle: &str) -> Vec<AutoBtnData> {
        if !sub.auto_select_enabled {
            return Vec::new();
        }
        let mut out = Vec::new();
        for grp in &sub.auto_groups {
            if !grp.enabled {
                continue;
            }
            let search_hay = format!("{} auto urltest", grp.name.to_lowercase());
            if !needle.is_empty() && !search_hay.contains(needle) {
                continue;
            }
            let members = sub_group_members(sub, grp);
            if members.is_empty() {
                continue;
            }
            out.push(AutoBtnData {
                id: format_auto_id_sub(sub.id, grp.id),
                group_id: grp.id.to_string(),
                label: grp.name.clone(),
                meta: format!("URLTEST · {}", members.len()),
                icon_idx: grp.icon.to_index(),
                selected: self.active_auto == Some(AutoSelectTarget::Subscription(sub.id, grp.id)),
            });
        }
        out
    }

    pub(super) fn build_global_auto_btn_rows(&self) -> Vec<AutoBtnData> {
        let cfg = &self.settings.global_auto_select;
        if !cfg.enabled {
            return Vec::new();
        }
        let needle = self.nodes_filter.trim().to_lowercase();
        let mut out = Vec::new();
        for grp in &cfg.groups {
            if !grp.enabled {
                continue;
            }
            let search_hay = format!("{} auto global urltest", grp.name.to_lowercase());
            if !needle.is_empty() && !search_hay.contains(&needle) {
                continue;
            }
            let members = self.global_group_members(grp);
            if members.is_empty() {
                continue;
            }
            out.push(AutoBtnData {
                id: format_auto_id_global(grp.id),
                group_id: grp.id.to_string(),
                label: grp.name.clone(),
                meta: format!("GLOBAL · {}", members.len()),
                icon_idx: grp.icon.to_index(),
                selected: self.active_auto == Some(AutoSelectTarget::Global(grp.id)),
            });
        }
        out
    }

    pub(super) fn build_global_auto_group_rows(&self) -> Vec<AutoSelectRowItem> {
        self.settings
            .global_auto_select
            .groups
            .iter()
            .map(|grp| {
                let count = self.global_group_members(grp).len();
                to_auto_select_row_item(grp, count)
            })
            .collect()
    }

    pub(super) async fn handle_auto_select_command(&mut self, cmd: UiCommand) {
        match cmd {
            UiCommand::SetGlobalAutoEnabled(enabled) => {
                self.settings.global_auto_select.enabled = enabled;
                if !enabled && matches!(self.active_auto, Some(AutoSelectTarget::Global(_))) {
                    self.active_auto = None;
                }
                let _ = self.store.save_settings(&self.settings);
                self.sync_full_ui();
                self.refresh_raw_preview();
                self.set_settings_notice(if enabled {
                    "Global auto-select enabled"
                } else {
                    "Global auto-select disabled"
                });
                self.reconnect_if_running().await;
            }
            UiCommand::SetSubAutoEnabled { id, enabled } => {
                let Ok(uuid) = Uuid::parse_str(&id) else {
                    return;
                };
                let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == uuid) else {
                    return;
                };
                sub.auto_select_enabled = enabled;
                if !enabled
                    && matches!(self.active_auto, Some(AutoSelectTarget::Subscription(sid, _)) if sid == uuid)
                {
                    self.active_auto = None;
                }
                let _ = self.store.save_subscriptions(&self.subscriptions);
                self.push_active_edit_sub(uuid);
                self.sync_settings_ui();
                self.sync_full_ui();
                self.refresh_raw_preview();
                self.set_sub_notice(if enabled {
                    "Auto-select enabled"
                } else {
                    "Auto-select disabled"
                });
                self.reconnect_if_running().await;
            }
            UiCommand::AddAutoGroup { scope_id } => {
                self.handle_add_auto_group(&scope_id);
            }
            UiCommand::DeleteAutoGroup { scope_id, group_id } => {
                self.handle_delete_auto_group(&scope_id, &group_id).await;
            }
            UiCommand::SaveAutoGroup {
                scope_id,
                group_id,
                name,
                icon_idx,
                enabled,
                mode_idx,
                keywords,
            } => {
                self.handle_save_auto_group(
                    &scope_id, &group_id, &name, icon_idx, enabled, mode_idx, &keywords,
                )
                .await;
            }
            UiCommand::LoadAutoGroupEditor {
                scope_id,
                group_id,
                filter,
            } => {
                self.auto_editor_filter = filter;
                self.push_auto_group_editor_ui(&scope_id, &group_id);
            }
            UiCommand::ToggleAutoGroupKey {
                scope_id,
                group_id,
                key,
            } => {
                self.handle_toggle_auto_group_key(&scope_id, &group_id, &key)
                    .await;
            }
            UiCommand::SetAllAutoGroupKeys {
                scope_id,
                group_id,
                list_all,
                filter,
            } => {
                self.auto_editor_filter = filter;
                self.handle_bulk_auto_group_keys(&scope_id, &group_id, list_all)
                    .await;
            }
            cmd => self.handle_sub_test_exclusion_command(cmd),
        }
    }

    pub(super) fn handle_add_auto_group(&mut self, scope_id: &str) {
        self.auto_editor_filter.clear();
        if scope_id.trim().is_empty() {
            let idx = self.settings.global_auto_select.groups.len() + 1;
            let name = if idx == 1 {
                "Auto".to_owned()
            } else {
                format!("Auto {idx}")
            };
            let grp =
                AutoSelectGroup::new(name, AutoSelectIcon::Compass, AutoSelectListMode::Exclude);
            let gid = grp.id;
            self.settings.global_auto_select.groups.push(grp);
            let _ = self.store.save_settings(&self.settings);
            self.push_auto_group_editor_ui("", &gid.to_string());
            self.sync_full_ui();
            self.set_settings_notice("Button created");
        } else if let Ok(sub_id) = Uuid::parse_str(scope_id) {
            let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == sub_id) else {
                return;
            };
            let idx = sub.auto_groups.len() + 1;
            let name = if idx == 1 {
                "Auto".to_owned()
            } else {
                format!("Auto {idx}")
            };
            let grp =
                AutoSelectGroup::new(name, AutoSelectIcon::Compass, AutoSelectListMode::Exclude);
            let gid = grp.id;
            sub.auto_groups.push(grp);
            let _ = self.store.save_subscriptions(&self.subscriptions);
            self.push_active_edit_sub(sub_id);
            self.push_auto_group_editor_ui(scope_id, &gid.to_string());
            self.sync_full_ui();
            self.set_sub_notice("Button created");
        }
    }

    pub(super) async fn handle_delete_auto_group(&mut self, scope_id: &str, group_id: &str) {
        let Ok(gid) = Uuid::parse_str(group_id) else {
            return;
        };
        let mut was_active = false;
        if scope_id.trim().is_empty() {
            self.settings
                .global_auto_select
                .groups
                .retain(|g| g.id != gid);
            if self.active_auto == Some(AutoSelectTarget::Global(gid)) {
                self.active_auto = None;
                was_active = true;
            }
            let _ = self.store.save_settings(&self.settings);
            self.set_settings_notice("Button deleted");
        } else if let Ok(sub_id) = Uuid::parse_str(scope_id) {
            if let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                sub.auto_groups.retain(|g| g.id != gid);
            }
            if self.active_auto == Some(AutoSelectTarget::Subscription(sub_id, gid)) {
                self.active_auto = None;
                was_active = true;
            }
            let _ = self.store.save_subscriptions(&self.subscriptions);
            self.push_active_edit_sub(sub_id);
            self.set_sub_notice("Button deleted");
        }
        self.sync_full_ui();
        self.refresh_raw_preview();
        if was_active {
            self.reconnect_if_running().await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_save_auto_group(
        &mut self,
        scope_id: &str,
        group_id: &str,
        name: &str,
        icon_idx: i32,
        enabled: bool,
        mode_idx: i32,
        keywords: &str,
    ) {
        let Ok(gid) = Uuid::parse_str(group_id) else {
            return;
        };
        let clean_name = {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                "Auto".to_owned()
            } else {
                trimmed.to_owned()
            }
        };
        let icon = AutoSelectIcon::from_index(icon_idx);
        let mode = AutoSelectListMode::from_index(mode_idx);
        let parsed_kw = parse_keywords(keywords);

        let is_global = scope_id.trim().is_empty();
        let mut active_affected = false;
        if is_global {
            let Some(grp) = self
                .settings
                .global_auto_select
                .groups
                .iter_mut()
                .find(|g| g.id == gid)
            else {
                return;
            };
            grp.name = clean_name;
            grp.icon = icon;
            grp.enabled = enabled;
            grp.mode = mode;
            grp.keywords = parsed_kw;
            if self.active_auto == Some(AutoSelectTarget::Global(gid)) {
                if !enabled {
                    self.active_auto = None;
                }
                active_affected = true;
            }
            let _ = self.store.save_settings(&self.settings);
            self.set_settings_notice("Button saved");
        } else if let Ok(sub_id) = Uuid::parse_str(scope_id) {
            let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == sub_id) else {
                return;
            };
            let Some(grp) = sub.auto_groups.iter_mut().find(|g| g.id == gid) else {
                return;
            };
            grp.name = clean_name;
            grp.icon = icon;
            grp.enabled = enabled;
            grp.mode = mode;
            grp.keywords = parsed_kw;
            if self.active_auto == Some(AutoSelectTarget::Subscription(sub_id, gid)) {
                if !enabled {
                    self.active_auto = None;
                }
                active_affected = true;
            }
            let _ = self.store.save_subscriptions(&self.subscriptions);
            self.push_active_edit_sub(sub_id);
            self.set_sub_notice("Button saved");
        }
        self.push_auto_group_editor_ui(scope_id, group_id);
        self.sync_full_ui();
        if active_affected {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) async fn handle_toggle_auto_group_key(
        &mut self,
        scope_id: &str,
        group_id: &str,
        key: &str,
    ) {
        let Ok(gid) = Uuid::parse_str(group_id) else {
            return;
        };
        let mut active_affected = false;
        if scope_id.trim().is_empty() {
            let Some(grp) = self
                .settings
                .global_auto_select
                .groups
                .iter_mut()
                .find(|g| g.id == gid)
            else {
                return;
            };
            toggle_key_in_vec(&mut grp.keys, key);
            active_affected = self.active_auto == Some(AutoSelectTarget::Global(gid));
            let _ = self.store.save_settings(&self.settings);
        } else if let Ok(sub_id) = Uuid::parse_str(scope_id) {
            let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == sub_id) else {
                return;
            };
            let Some(grp) = sub.auto_groups.iter_mut().find(|g| g.id == gid) else {
                return;
            };
            toggle_key_in_vec(&mut grp.keys, key);
            active_affected = self.active_auto == Some(AutoSelectTarget::Subscription(sub_id, gid));
            let _ = self.store.save_subscriptions(&self.subscriptions);
            self.push_active_edit_sub(sub_id);
        }
        self.push_auto_group_editor_ui(scope_id, group_id);
        self.sync_full_ui();
        if active_affected {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) async fn handle_bulk_auto_group_keys(
        &mut self,
        scope_id: &str,
        group_id: &str,
        list_all: bool,
    ) {
        let Ok(gid) = Uuid::parse_str(group_id) else {
            return;
        };
        let needle = self.auto_editor_filter.trim().to_lowercase();
        let mut active_affected = false;
        if scope_id.trim().is_empty() {
            let keys: Vec<String> = self
                .subscriptions
                .iter()
                .flat_map(|sub| {
                    let sub_title = sub
                        .custom_name
                        .as_deref()
                        .or(sub.meta.title.as_deref())
                        .unwrap_or(sub.name.as_str())
                        .to_lowercase();
                    sub.nodes
                        .iter()
                        .filter(|n| {
                            needle.is_empty()
                                || n.name.to_lowercase().contains(&needle)
                                || n.server.to_lowercase().contains(&needle)
                                || sub_title.contains(&needle)
                        })
                        .map(|n| global_node_exclusion_key(sub.id, n))
                        .collect::<Vec<_>>()
                })
                .collect();
            let Some(grp) = self
                .settings
                .global_auto_select
                .groups
                .iter_mut()
                .find(|g| g.id == gid)
            else {
                return;
            };
            apply_bulk_exclusions(&mut grp.keys, &keys, list_all);
            active_affected = self.active_auto == Some(AutoSelectTarget::Global(gid));
            let _ = self.store.save_settings(&self.settings);
        } else if let Ok(sub_id) = Uuid::parse_str(scope_id) {
            let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == sub_id) else {
                return;
            };
            let keys: Vec<String> = sub
                .nodes
                .iter()
                .filter(|n| {
                    needle.is_empty()
                        || n.name.to_lowercase().contains(&needle)
                        || n.server.to_lowercase().contains(&needle)
                })
                .map(node_exclusion_key)
                .collect();
            let Some(grp) = sub.auto_groups.iter_mut().find(|g| g.id == gid) else {
                return;
            };
            apply_bulk_exclusions(&mut grp.keys, &keys, list_all);
            active_affected = self.active_auto == Some(AutoSelectTarget::Subscription(sub_id, gid));
            let _ = self.store.save_subscriptions(&self.subscriptions);
            self.push_active_edit_sub(sub_id);
        }
        self.push_auto_group_editor_ui(scope_id, group_id);
        self.sync_full_ui();
        if active_affected {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) fn push_auto_group_editor_ui(&self, scope_id: &str, group_id: &str) {
        let Ok(gid) = Uuid::parse_str(group_id) else {
            return;
        };
        let needle = self.auto_editor_filter.trim().to_lowercase();
        let (group_item, active_count, rows): (AutoSelectRowItem, i32, Vec<PoolRowData>) =
            if scope_id.trim().is_empty() {
                let Some(grp) = self
                    .settings
                    .global_auto_select
                    .groups
                    .iter()
                    .find(|g| g.id == gid)
                else {
                    return;
                };
                let mut total_active = 0_usize;
                let mut list = Vec::new();
                for sub in &self.subscriptions {
                    let sub_title = sub
                        .custom_name
                        .clone()
                        .or_else(|| sub.meta.title.clone())
                        .unwrap_or_else(|| sub.name.clone());
                    for node in &sub.nodes {
                        let key = global_node_exclusion_key(sub.id, node);
                        let effective = grp.includes_node(node, &key);
                        if effective {
                            total_active += 1;
                        }
                        if !needle.is_empty()
                            && !node.name.to_lowercase().contains(&needle)
                            && !sub_title.to_lowercase().contains(&needle)
                            && !node.server.to_lowercase().contains(&needle)
                        {
                            continue;
                        }
                        let (clean_name, country_code) = split_flag_code(&node.name);
                        list.push(PoolRowData {
                            listed: grp.keys.iter().any(|k| k == &key),
                            keyword_matched: grp.matches_keyword(node),
                            effective_included: effective,
                            key,
                            name: clean_name,
                            subtitle: format!("{sub_title} · {}", format_happ_badge(node)),
                            country_code: country_code.unwrap_or_default(),
                        });
                    }
                }
                (
                    to_auto_select_row_item(grp, total_active),
                    i32::try_from(total_active).unwrap_or(0),
                    list,
                )
            } else if let Ok(sub_id) = Uuid::parse_str(scope_id) {
                let Some(sub) = self.subscriptions.iter().find(|s| s.id == sub_id) else {
                    return;
                };
                let Some(grp) = sub.auto_groups.iter().find(|g| g.id == gid) else {
                    return;
                };
                let mut total_active = 0_usize;
                let mut list = Vec::new();
                for node in &sub.nodes {
                    let key = node_exclusion_key(node);
                    let effective = grp.includes_node(node, &key);
                    if effective {
                        total_active += 1;
                    }
                    if !needle.is_empty()
                        && !node.name.to_lowercase().contains(&needle)
                        && !node.server.to_lowercase().contains(&needle)
                    {
                        continue;
                    }
                    let (clean_name, country_code) = split_flag_code(&node.name);
                    list.push(PoolRowData {
                        listed: grp.keys.iter().any(|k| k == &key),
                        keyword_matched: grp.matches_keyword(node),
                        effective_included: effective,
                        key,
                        name: clean_name,
                        subtitle: format_happ_badge(node),
                        country_code: country_code.unwrap_or_default(),
                    });
                }
                (
                    to_auto_select_row_item(grp, total_active),
                    i32::try_from(total_active).unwrap_or(0),
                    list,
                )
            } else {
                return;
            };

        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let items = build_slint_pool_items(rows);
            let data = win.global::<AppData>();
            data.set_auto_editor_group(group_item);
            data.set_auto_editor_active_count(active_count);
            data.set_auto_editor_items(ModelRc::new(VecModel::from(items)));
        });
    }
}
