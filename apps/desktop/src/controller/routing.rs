//! Controller submodule: `routing`.

use super::*;

impl Controller {
    pub(super) async fn handle_routing_command(&mut self, cmd: UiCommand) {
        match cmd {
            UiCommand::OpenRoutingProfile(id) => {
                self.handle_open_routing_profile(&id);
                let proc_names: Vec<String> = self
                    .routing_profiles
                    .get(self.editing_routing_index())
                    .map(|p| {
                        p.rules
                            .iter()
                            .flat_map(|r| r.process_names.iter().cloned())
                            .collect()
                    })
                    .unwrap_or_default();
                if !proc_names.is_empty() && self.ensure_process_icons_resolved(&proc_names).await {
                    self.sync_routing_ui();
                }
            }
            UiCommand::ActivateRoutingProfile(id) => {
                self.handle_activate_routing_profile(&id).await;
            }
            UiCommand::CreateRoutingProfile => self.handle_create_routing_profile(),
            UiCommand::ResetRoutingProfileGeo(id) => self.handle_reset_routing_profile_geo(&id),
            UiCommand::SaveRoutingProfile { id, form } => {
                self.handle_save_routing_profile(&id, &form);
            }
            UiCommand::DeleteRoutingProfile(id) => {
                self.handle_delete_routing_profile(&id).await;
            }
            UiCommand::TogglePreset(tag) => self.handle_toggle_preset(&tag).await,
            UiCommand::ToggleFinalAction => self.handle_toggle_final_action().await,
            UiCommand::CreateEmptyRule(action) => self.handle_create_empty_rule(action).await,
            UiCommand::SelectRule(id) => self.handle_select_rule(&id).await,
            UiCommand::RenameRule { id, name } => self.handle_rename_rule(&id, &name),
            UiCommand::SetRuleAction { id, action } => {
                self.handle_set_rule_action(&id, action).await;
            }
            UiCommand::SetRulesFilter(filter) => {
                self.rules_filter = filter;
                self.sync_routing_ui();
            }
            UiCommand::UpdateRuleEntryDraft { kind, draft } => {
                self.handle_update_rule_entry_draft(&kind, &draft).await;
            }
            UiCommand::AddRuleEntries { rule_id, kind, raw } => {
                self.handle_add_rule_entries(&rule_id, &kind, &raw).await;
            }
            UiCommand::AddQuickRuleEntry {
                rule_id,
                kind,
                value,
            } => {
                self.handle_add_quick_rule_entry(&rule_id, &kind, &value)
                    .await;
            }
            UiCommand::RemoveRuleEntry {
                rule_id,
                kind,
                value,
            } => self.handle_remove_rule_entry(&rule_id, &kind, &value).await,
            UiCommand::AddRule {
                name,
                action,
                matcher,
                values,
            } => self.handle_add_rule(&name, action, matcher, &values).await,
            UiCommand::ToggleRule(id) => self.handle_toggle_rule(&id).await,
            UiCommand::MoveRule { id, delta } => self.handle_move_rule(&id, delta).await,
            UiCommand::DeleteRule(id) => self.handle_delete_rule(&id).await,
            _ => {}
        }
    }

    pub(super) fn active_routing_index(&self) -> usize {
        if let Some(target_id) = self.settings.active_routing_profile_id
            && let Some(idx) = self.routing_profiles.iter().position(|p| p.id == target_id)
        {
            return idx;
        }
        0
    }

    pub(super) fn editing_routing_index(&self) -> usize {
        if let Some(target_id) = self.editing_routing_id
            && let Some(idx) = self.routing_profiles.iter().position(|p| p.id == target_id)
        {
            return idx;
        }
        self.active_routing_index()
    }

    pub(super) fn editing_is_active(&self) -> bool {
        self.editing_routing_index() == self.active_routing_index()
    }

    pub(super) fn editing_routing_mut(&mut self) -> &mut RoutingProfile {
        if self.routing_profiles.is_empty() {
            self.routing_profiles.push(RoutingProfile::default());
        }
        let idx = self.editing_routing_index();
        &mut self.routing_profiles[idx]
    }

    pub(super) fn effective_routing_profile(&self) -> RoutingProfile {
        let mut profile = self
            .routing_profiles
            .get(self.active_routing_index())
            .cloned()
            .unwrap_or_default();
        profile.rule_sets = self.assets.installed_refs();
        profile
    }

    pub(super) fn handle_open_routing_profile(&mut self, id_str: &str) {
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        if self.routing_profiles.iter().any(|p| p.id == uuid) {
            self.editing_routing_id = Some(uuid);
            self.selected_rule_id = None;
            self.set_routing_notice("");
            self.sync_routing_ui();
            self.sync_assets_ui();
        }
    }

    pub(super) async fn handle_activate_routing_profile(&mut self, id_str: &str) {
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        let Some(profile) = self.routing_profiles.iter().find(|p| p.id == uuid) else {
            return;
        };
        let name = profile.name.clone();
        self.settings.active_routing_profile_id = Some(uuid);
        let _ = self.store.save_settings(&self.settings);
        self.sync_routing_ui();
        self.sync_assets_ui();
        self.sync_full_ui();
        self.set_routing_notice(format!("Active: {name}"));
        self.refresh_raw_preview();
        self.reconnect_if_running().await;
    }

    pub(super) fn handle_create_routing_profile(&mut self) {
        let name = format!("Profile {}", self.routing_profiles.len() + 1);
        let profile = RoutingProfile {
            id: Uuid::new_v4(),
            name: name.clone(),
            rules: Vec::new(),
            rule_sets: Vec::new(),
            presets: vec![RoutingPreset::BypassLan],
            final_action: RuleAction::Proxy,
            geo_sources: GeoSources::with_recommended_defaults(),
            process_icon_hints: std::collections::BTreeMap::new(),
        };
        let new_id = profile.id;
        self.routing_profiles.push(profile);
        self.editing_routing_id = Some(new_id);
        self.selected_rule_id = None;
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        self.sync_assets_ui();
        self.sync_full_ui();
        self.set_routing_notice(format!("Created \"{name}\""));
    }

    pub(super) fn handle_reset_routing_profile_geo(&mut self, id_str: &str) {
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        let Some(profile) = self.routing_profiles.iter_mut().find(|p| p.id == uuid) else {
            return;
        };
        profile.geo_sources = GeoSources::with_recommended_defaults();
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        self.sync_assets_ui();
        self.set_routing_notice("Reset to default GitHub sources");
    }

    pub(super) fn handle_save_routing_profile(&mut self, id_str: &str, form: &RoutingProfileForm) {
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        let existing_geo = self
            .routing_profiles
            .iter()
            .find(|p| p.id == uuid)
            .map(|p| &p.geo_sources);
        let geo_sources = match parse_profile_geo_sources(form, existing_geo) {
            Ok(sources) => sources,
            Err(err) => {
                self.set_routing_notice(err);
                return;
            }
        };
        let Some(profile) = self.routing_profiles.iter_mut().find(|p| p.id == uuid) else {
            return;
        };
        let trimmed = form.name.trim();
        if !trimmed.is_empty() {
            trimmed.clone_into(&mut profile.name);
        }
        profile.geo_sources = geo_sources;
        let saved_name = profile.name.clone();
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        self.sync_assets_ui();
        self.set_routing_notice(format!("Saved \"{saved_name}\""));
        self.refresh_raw_preview();
    }

    pub(super) async fn handle_delete_routing_profile(&mut self, id_str: &str) {
        if self.routing_profiles.len() <= 1 {
            self.set_routing_notice("At least one routing profile is required");
            return;
        }
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        let Some(pos) = self.routing_profiles.iter().position(|p| p.id == uuid) else {
            return;
        };
        let was_active = self.active_routing_index() == pos;
        let removed_name = self.routing_profiles.remove(pos).name;
        if was_active {
            self.settings.active_routing_profile_id = self.routing_profiles.first().map(|p| p.id);
            let _ = self.store.save_settings(&self.settings);
        }
        if self.editing_routing_id == Some(uuid) {
            self.editing_routing_id = self
                .settings
                .active_routing_profile_id
                .or_else(|| self.routing_profiles.first().map(|p| p.id));
            self.selected_rule_id = None;
        }
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        self.sync_assets_ui();
        self.sync_full_ui();
        self.set_routing_notice(format!("Deleted \"{removed_name}\""));
        if was_active {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) fn set_routing_notice(&self, msg: impl Into<String>) {
        self.set_timed_notice(1, msg.into());
    }

    pub(super) async fn handle_toggle_preset(&mut self, tag: &str) {
        let preset = match tag {
            "bypass_lan" => RoutingPreset::BypassLan,
            "bypass_ru_cis" => RoutingPreset::BypassRuCis,
            "adblock" => RoutingPreset::AdBlock,
            _ => return,
        };

        let profile = self.editing_routing_mut();
        if let Some(pos) = profile.presets.iter().position(|&p| p == preset) {
            profile.presets.remove(pos);
        } else {
            profile.presets.push(preset);
        }

        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        if self.editing_is_active() {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) async fn handle_toggle_final_action(&mut self) {
        let profile = self.editing_routing_mut();
        profile.final_action = match profile.final_action {
            RuleAction::Direct => RuleAction::Proxy,
            RuleAction::Proxy | RuleAction::Block => RuleAction::Direct,
        };
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        if self.editing_is_active() {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) async fn handle_add_rule(
        &mut self,
        name: &str,
        action_idx: i32,
        matcher_idx: i32,
        csv: &str,
    ) {
        self.set_error_banner("");
        let items: Vec<String> = csv
            .split([',', ';', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if items.is_empty() {
            self.set_error_banner("Enter at least one domain, IP/CIDR, process .exe, or rule-set.");
            return;
        }

        let action = match action_idx {
            0 => RuleAction::Proxy,
            2 => RuleAction::Block,
            _ => RuleAction::Direct,
        };
        let label = if name.trim().is_empty() {
            items[0].clone()
        } else {
            name.trim().to_owned()
        };

        let mut rule = RoutingRule::new(label, action);
        match matcher_idx {
            1 => rule.domains = items,
            2 => rule.domain_keywords = items,
            3 => {
                rule.ip_cidrs = items;
                if let Err(err) = rule.validate_cidrs() {
                    self.set_error_banner(err);
                    return;
                }
            }
            4 => rule.process_names = items,
            5 => rule.rule_sets = items,
            _ => rule.domain_suffixes = items,
        }

        self.editing_routing_mut().rules.push(rule);
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        if self.editing_is_active() {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) async fn handle_toggle_rule(&mut self, id_str: &str) {
        let Ok(id) = Uuid::parse_str(id_str) else {
            return;
        };
        let profile = self.editing_routing_mut();
        if let Some(rule) = profile.rules.iter_mut().find(|r| r.id == id) {
            rule.enabled = !rule.enabled;
        }
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        if self.editing_is_active() {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) async fn handle_move_rule(&mut self, id_str: &str, delta: i32) {
        let Ok(id) = Uuid::parse_str(id_str) else {
            return;
        };
        let profile = self.editing_routing_mut();
        let Some(idx) = profile.rules.iter().position(|r| r.id == id) else {
            return;
        };

        let target = if delta < 0 {
            idx.saturating_sub(1)
        } else {
            (idx + 1).min(profile.rules.len().saturating_sub(1))
        };
        if target == idx {
            return;
        }
        profile.rules.swap(idx, target);
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        if self.editing_is_active() {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) async fn handle_delete_rule(&mut self, id_str: &str) {
        let Ok(id) = Uuid::parse_str(id_str) else {
            return;
        };
        self.editing_routing_mut().rules.retain(|r| r.id != id);
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        if self.editing_is_active() {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) async fn handle_create_empty_rule(&mut self, action_idx: i32) {
        let action = match action_idx {
            1 => RuleAction::Direct,
            2 => RuleAction::Block,
            _ => RuleAction::Proxy,
        };
        let label = match action {
            RuleAction::Proxy => "Proxy list",
            RuleAction::Direct => "Direct list",
            RuleAction::Block => "Block list",
        };
        let rule = RoutingRule::new(label, action);
        let new_id = rule.id;
        self.editing_routing_mut().rules.push(rule);
        self.selected_rule_id = Some(new_id);
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        self.set_routing_notice("");
        if self.editing_is_active() {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) async fn handle_select_rule(&mut self, id_str: &str) {
        if let Ok(uuid) = Uuid::parse_str(id_str) {
            self.selected_rule_id = Some(uuid);
            self.sync_routing_ui();
            let proc_names: Vec<String> = self
                .routing_profiles
                .get(self.editing_routing_index())
                .and_then(|p| p.rules.iter().find(|r| r.id == uuid))
                .map(|r| r.process_names.clone())
                .unwrap_or_default();
            if !proc_names.is_empty() && self.ensure_process_icons_resolved(&proc_names).await {
                self.sync_routing_ui();
            }
        }
    }

    pub(super) fn handle_rename_rule(&mut self, id_str: &str, raw_name: &str) {
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        let trimmed = raw_name.trim();
        if trimmed.is_empty() {
            return;
        }
        let profile = self.editing_routing_mut();
        if let Some(rule) = profile.rules.iter_mut().find(|r| r.id == uuid) {
            trimmed.clone_into(&mut rule.name);
        }
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
    }

    pub(super) async fn handle_set_rule_action(&mut self, id_str: &str, action_idx: i32) {
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        let action = match action_idx {
            1 => RuleAction::Direct,
            2 => RuleAction::Block,
            _ => RuleAction::Proxy,
        };
        let profile = self.editing_routing_mut();
        if let Some(rule) = profile.rules.iter_mut().find(|r| r.id == uuid) {
            if rule.action == action {
                return;
            }
            rule.action = action;
        }
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        if self.editing_is_active() {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    fn merge_running_processes_into_known(&mut self) -> bool {
        let mut changed = false;
        for proc in &self.cached_processes {
            if let Some(path) = &proc.path
                && path.is_file()
            {
                let key = proc.name.to_ascii_lowercase();
                if self.known_process_paths.get(&key) != Some(path) {
                    self.known_process_paths.insert(key, path.clone());
                    changed = true;
                }
            }
        }
        changed
    }

    pub(super) async fn ensure_processes_cached(&mut self) {
        if !self.cached_processes.is_empty() {
            return;
        }
        let list_res = tokio::task::spawn_blocking(|| WinProcessEnumerator.list_running()).await;
        if let Ok(Ok(processes)) = list_res {
            self.cached_processes = processes;
            let _ = self.merge_running_processes_into_known();
        }
    }

    pub(super) async fn ensure_process_icons_resolved(&mut self, names: &[String]) -> bool {
        // Check if any requested name is missing or points to a stale/deleted path (e.g. updated Squirrel app).
        let needs_lookup = names.iter().any(|name| {
            let key = name.to_ascii_lowercase();
            match self.known_process_paths.get(&key) {
                Some(p) => !p.is_file(),
                None => true,
            }
        });
        if !needs_lookup {
            return false;
        }

        let mut changed = false;
        for name in names {
            let key = name.to_ascii_lowercase();
            if self
                .known_process_paths
                .get(&key)
                .is_some_and(|p| !p.is_file())
            {
                self.known_process_paths.remove(&key);
            }
        }

        let prev_empty = self.cached_processes.is_empty();
        if prev_empty {
            let list_res =
                tokio::task::spawn_blocking(|| WinProcessEnumerator.list_running()).await;
            if let Ok(Ok(processes)) = list_res {
                self.cached_processes = processes;
                changed |= self.merge_running_processes_into_known();
            }
        }

        let still_missing = names.iter().any(|n| {
            !self
                .known_process_paths
                .contains_key(&n.to_ascii_lowercase())
        });
        if still_missing && (!self.installed_paths_scanned || !prev_empty) {
            let discovered = tokio::task::spawn_blocking(discover_installed_exe_paths).await;
            if let Ok(map) = discovered {
                for (k, v) in map {
                    if !self.known_process_paths.contains_key(&k) && v.is_file() {
                        self.known_process_paths.insert(k, v);
                        changed = true;
                    }
                }
                self.installed_paths_scanned = true;
            }
        }

        changed
    }

    pub(super) async fn ensure_geo_catalog_loaded(&mut self) {
        if self.geo_catalog_loaded {
            return;
        }
        let (geosite_path, geoip_path) =
            resolve_geo_dat_paths(self.assets.rules_dir(), self.cores_dir.as_deref());
        let loaded = tokio::task::spawn_blocking(move || {
            let geosite = geosite_path
                .as_deref()
                .and_then(|p| list_geosite_tags(p).ok())
                .unwrap_or_default();
            let geoip = geoip_path
                .as_deref()
                .and_then(|p| list_geoip_tags(p).ok())
                .unwrap_or_default();
            GeoCatalog { geosite, geoip }
        })
        .await;
        if let Ok(catalog) = loaded {
            self.geo_catalog = catalog;
            self.geo_catalog_loaded = true;
        }
    }

    pub(super) async fn ensure_profile_geo_rules_compiled(
        &self,
        profile: &RoutingProfile,
    ) -> Result<(), String> {
        let installed: BTreeSet<String> = self
            .assets
            .installed_refs()
            .into_iter()
            .filter(|r| r.format == RuleSetFormat::Srs)
            .map(|r| r.tag)
            .collect();

        let mut missing: Vec<(bool, String, String)> = Vec::new();
        for rule in &profile.rules {
            if !rule.enabled {
                continue;
            }
            for tag in &rule.geosite_tags {
                if resolve_geo_ruleset_tag(false, tag, &installed).is_none() {
                    let compiled_tag = geo_compiled_tag(false, tag);
                    if !missing.iter().any(|(_, _, ct)| ct == &compiled_tag) {
                        missing.push((false, tag.clone(), compiled_tag));
                    }
                }
            }
            for tag in &rule.geoip_tags {
                if resolve_geo_ruleset_tag(true, tag, &installed).is_none() {
                    let compiled_tag = geo_compiled_tag(true, tag);
                    if !missing.iter().any(|(_, _, ct)| ct == &compiled_tag) {
                        missing.push((true, tag.clone(), compiled_tag));
                    }
                }
            }
        }
        if missing.is_empty() {
            return Ok(());
        }

        let Some(cores_dir) = self.cores_dir.clone() else {
            return Err("Core binaries (sing-box.exe) not found to compile geo rules.".to_owned());
        };
        let (geosite_path, geoip_path) =
            resolve_geo_dat_paths(self.assets.rules_dir(), Some(&cores_dir));
        let assets = self.assets.clone();

        tokio::task::spawn_blocking(move || -> Result<(), String> {
            for (is_geoip, raw_tag, compiled_tag) in missing {
                let out_path = assets.compiled_srs_path(&compiled_tag);
                if is_geoip {
                    let dat = geoip_path.as_deref().ok_or_else(|| {
                        format!(
                            "geoip.dat is not downloaded (needed for geoip:{raw_tag}). Download it in Routing > Profile > Databases."
                        )
                    })?;
                    let cidrs = extract_geoip_tag(dat, &raw_tag)
                        .map_err(|e| format!("Failed to read geoip.dat for '{raw_tag}': {e}"))?
                        .ok_or_else(|| format!("geoip:{raw_tag} was not found in geoip.dat"))?;
                    if cidrs.is_empty() {
                        return Err(format!("geoip:{raw_tag} contains no IP ranges"));
                    }
                    let src = geoip_to_srs_source_json(&cidrs);
                    compile_ruleset_srs(&cores_dir, &src, &out_path)
                        .map_err(|e| format!("Failed to compile geoip:{raw_tag}: {e}"))?;
                } else {
                    let dat = geosite_path.as_deref().ok_or_else(|| {
                        format!(
                            "geosite.dat is not downloaded (needed for geosite:{raw_tag}). Download it in Routing > Profile > Databases."
                        )
                    })?;
                    let rules = extract_geosite_tag(dat, &raw_tag)
                        .map_err(|e| format!("Failed to read geosite.dat for '{raw_tag}': {e}"))?
                        .ok_or_else(|| format!("geosite:{raw_tag} was not found in geosite.dat"))?;
                    if rules.is_empty() {
                        return Err(format!("geosite:{raw_tag} contains no domain rules"));
                    }
                    let src = geosite_to_srs_source_json(&rules);
                    compile_ruleset_srs(&cores_dir, &src, &out_path)
                        .map_err(|e| format!("Failed to compile geosite:{raw_tag}: {e}"))?;
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| format!("Geo rule compilation task failed: {e}"))?
    }

    pub(super) async fn handle_update_rule_entry_draft(&mut self, kind_str: &str, draft: &str) {
        let kind = EntryKind::from_label(kind_str).unwrap_or(EntryKind::Suffix);
        if matches!(kind, EntryKind::Process | EntryKind::Path) {
            self.ensure_processes_cached().await;
        }
        if matches!(kind, EntryKind::GeoSite | EntryKind::GeoIp) {
            self.ensure_geo_catalog_loaded().await;
        }
        let installed_tags: Vec<String> = self
            .assets
            .installed_refs()
            .into_iter()
            .map(|r| r.tag)
            .collect();
        let (suggestions, total_count): (Vec<RuleSuggestionData>, usize) = build_typed_suggestions(
            kind,
            draft,
            &self.cached_processes,
            &installed_tags,
            &self.geo_catalog,
        );
        let prepared: Vec<PreparedSuggestion> = suggestions
            .into_iter()
            .map(|s| {
                let icon = self.resolve_icon_for_entry(
                    &s.kind,
                    s.is_path,
                    &s.value,
                    s.icon_path.as_deref(),
                );
                PreparedSuggestion { data: s, icon }
            })
            .collect();
        let label = kind.label();
        let total_i32 = i32::try_from(total_count).unwrap_or(i32::MAX);
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let items: Vec<RuleSuggestionItem> = prepared
                .into_iter()
                .map(|p| {
                    let (icon, has_icon) = rgba_to_slint_image(p.icon);
                    RuleSuggestionItem {
                        kind: SharedString::from(p.data.kind),
                        value: SharedString::from(p.data.value),
                        subtitle: SharedString::from(p.data.subtitle),
                        icon,
                        has_icon,
                        is_path: p.data.is_path,
                    }
                })
                .collect();
            let data = win.global::<AppData>();
            data.set_rule_input_detected_kind(label.into());
            data.set_rule_suggestions_total(total_i32);
            data.set_rule_suggestions(ModelRc::new(VecModel::from(items)));
        });
    }

    pub(super) async fn handle_add_rule_entries(
        &mut self,
        rule_id: &str,
        kind_str: &str,
        raw: &str,
    ) {
        let Ok(uuid) = Uuid::parse_str(rule_id) else {
            return;
        };
        let default_kind = EntryKind::from_label(kind_str).unwrap_or(EntryKind::Suffix);
        let tokens: Vec<&str> = raw
            .split([',', ';', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if tokens.is_empty() {
            return;
        }
        // Validate ALL tokens on a temporary clone before mutating the live rule,
        // so an invalid CIDR mid-list never leaves partial in-memory mutations behind.
        let mut staged = {
            let profile = self.editing_routing_mut();
            let Some(rule) = profile.rules.iter().find(|r| r.id == uuid) else {
                return;
            };
            rule.clone()
        };
        let mut added = 0_usize;
        for token in tokens {
            if let Some((kind, val)) = parse_typed_entry(default_kind, token) {
                match push_entry(&mut staged, kind, &val) {
                    Ok(true) => added += 1,
                    Ok(false) => {}
                    Err(err) => {
                        self.set_routing_notice(err);
                        return;
                    }
                }
            }
        }
        if added > 0 {
            let new_procs = staged.process_names.clone();
            let mut hint_paths = Vec::new();
            for name in &new_procs {
                let key = name.to_ascii_lowercase();
                if let Some(p) = self.known_process_paths.get(&key)
                    && p.is_file()
                {
                    hint_paths.push((key, p.clone()));
                }
            }
            let profile = self.editing_routing_mut();
            for (k, p) in hint_paths {
                profile.process_icon_hints.insert(k, p);
            }
            if let Some(rule) = profile.rules.iter_mut().find(|r| r.id == uuid) {
                *rule = staged;
            }
            let _ = self.store.save_routing_profiles(&self.routing_profiles);
            self.sync_routing_ui();
            self.set_routing_notice("");
            let _ = self.ui.upgrade_in_event_loop(|win| {
                let data = win.global::<AppData>();
                data.set_rule_suggestions(ModelRc::new(VecModel::from(Vec::new())));
            });
            if self.editing_is_active() {
                if self.settings.proxy_mode == ProxyMode::Rule
                    && self.settings.core_mode != CoreMode::Xray
                {
                    let profile = self.effective_routing_profile();
                    if let Err(err) = self.ensure_profile_geo_rules_compiled(&profile).await {
                        self.set_routing_notice(err);
                    }
                }
                self.refresh_raw_preview();
                self.reconnect_if_running().await;
            }
        }
    }

    pub(super) async fn handle_add_quick_rule_entry(
        &mut self,
        rule_id: &str,
        kind_str: &str,
        value: &str,
    ) {
        let Ok(uuid) = Uuid::parse_str(rule_id) else {
            return;
        };
        let Some(kind) = EntryKind::from_label(kind_str) else {
            return;
        };
        let hint_path = (kind == EntryKind::Process)
            .then(|| {
                let key = value.to_ascii_lowercase();
                self.known_process_paths
                    .get(&key)
                    .filter(|p| p.is_file())
                    .map(|p| (key, p.clone()))
            })
            .flatten();
        let profile = self.editing_routing_mut();
        let Some(rule) = profile.rules.iter_mut().find(|r| r.id == uuid) else {
            return;
        };
        match push_entry(rule, kind, value) {
            Ok(true) => {
                if let Some((k, p)) = hint_path {
                    profile.process_icon_hints.insert(k, p);
                }
                let _ = self.store.save_routing_profiles(&self.routing_profiles);
                self.sync_routing_ui();
                self.set_routing_notice("");
                if self.editing_is_active() {
                    if matches!(kind, EntryKind::GeoSite | EntryKind::GeoIp)
                        && self.settings.proxy_mode == ProxyMode::Rule
                        && self.settings.core_mode != CoreMode::Xray
                    {
                        let profile = self.effective_routing_profile();
                        if let Err(err) = self.ensure_profile_geo_rules_compiled(&profile).await {
                            self.set_routing_notice(err);
                        }
                    }
                    self.refresh_raw_preview();
                    self.reconnect_if_running().await;
                }
            }
            Ok(false) => {}
            Err(err) => self.set_routing_notice(err),
        }
    }

    pub(super) async fn handle_remove_rule_entry(
        &mut self,
        rule_id: &str,
        kind_str: &str,
        value: &str,
    ) {
        let Ok(uuid) = Uuid::parse_str(rule_id) else {
            return;
        };
        let Some(kind) = EntryKind::from_label(kind_str) else {
            return;
        };
        let profile = self.editing_routing_mut();
        if let Some(rule) = profile.rules.iter_mut().find(|r| r.id == uuid) {
            remove_entry(rule, kind, value);
        }
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_routing_ui();
        if self.editing_is_active() {
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) async fn handle_refresh_processes(&mut self, filter: &str) {
        let needle = filter.trim().to_ascii_lowercase();
        let list_res = tokio::task::spawn_blocking(|| WinProcessEnumerator.list_running()).await;
        let Ok(Ok(processes)) = list_res else {
            return;
        };
        self.cached_processes.clone_from(&processes);
        let _ = self.merge_running_processes_into_known();

        let items: Vec<ProcessItem> = processes
            .into_iter()
            .filter(|p| {
                needle.is_empty()
                    || p.name.to_ascii_lowercase().contains(&needle)
                    || p.path.as_ref().is_some_and(|path| {
                        path.to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                    })
            })
            .take(120)
            .map(|p| ProcessItem {
                name: SharedString::from(p.name),
                path: SharedString::from(
                    p.path
                        .map(|pb| pb.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                ),
            })
            .collect();

        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<AppData>()
                .set_running_processes(ModelRc::new(VecModel::from(items)));
        });
    }

    pub(super) async fn handle_install_routing_preset(&mut self, template_id: &str) {
        let Some(tpl) = ROUTING_PRESET_TEMPLATES
            .iter()
            .find(|t| t.id == template_id)
        else {
            self.set_error_banner(format!("Unknown routing preset: {template_id}"));
            return;
        };

        self.set_error_banner("");
        self.installing_presets.insert(template_id.to_owned());
        self.sync_routing_ui();

        let installed_tags: BTreeSet<String> = self
            .assets
            .installed_refs()
            .into_iter()
            .map(|r| r.tag)
            .collect();
        for &asset_tag in tpl.required_assets {
            if installed_tags.contains(asset_tag) {
                continue;
            }
            self.push_app_log(format!(
                "Downloading rule-set '{asset_tag}' for preset '{}'...",
                tpl.title
            ));
            if let Err(err) = self.assets.download(asset_tag).await {
                self.installing_presets.remove(template_id);
                self.sync_routing_ui();
                self.set_error_banner(format!(
                    "Failed to download '{asset_tag}' for {}: {err}",
                    tpl.title
                ));
                push_logs_to_ui(&self.ui, &self.logs);
                return;
            }
        }

        if let Some(profile) = build_profile_from_template(template_id) {
            let new_id = profile.id;
            let new_name = profile.name.clone();
            self.routing_profiles.push(profile);
            self.editing_routing_id = Some(new_id);
            self.settings.active_routing_profile_id = Some(new_id);
            self.selected_rule_id = None;
            let _ = self.store.save_routing_profiles(&self.routing_profiles);
            let _ = self.store.save_settings(&self.settings);
            self.set_routing_notice(format!("Added '{new_name}' & set active"));
            self.push_app_log(format!(
                "Installed routing preset '{new_name}' and activated it."
            ));
        }

        self.installing_presets.remove(template_id);
        self.sync_assets_ui();
        self.sync_routing_ui();
        self.refresh_raw_preview();
        self.reconnect_if_running().await;
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) async fn handle_download_asset(&mut self, tag: &str) {
        self.set_error_banner("");
        self.downloading_assets.insert(tag.to_owned());
        self.sync_assets_ui();

        let custom_url = self
            .routing_profiles
            .get(self.editing_routing_index())
            .and_then(|p| p.geo_sources.effective_url_for(tag))
            .map(str::to_owned);
        self.push_app_log(match &custom_url {
            Some(url) => {
                let host = url
                    .split_once("://")
                    .map(|(_, rest)| {
                        rest.split(['/', '?', '#'])
                            .next()
                            .unwrap_or("custom source")
                    })
                    .filter(|h| !h.is_empty())
                    .unwrap_or("custom source");
                format!("Downloading local rule database '{tag}' from {host}...")
            }
            None => format!("Downloading local rule database '{tag}'..."),
        });
        match self
            .assets
            .download_with_url(tag, custom_url.as_deref())
            .await
        {
            Ok(rs) => {
                self.push_app_log(format!(
                    "Saved local rule database '{}' to {}",
                    rs.tag,
                    rs.local_path.display()
                ));
                if tag == "geosite-dat" || tag == "geoip-dat" {
                    self.geo_catalog_loaded = false;
                    self.ensure_geo_catalog_loaded().await;
                }
            }
            Err(err) => {
                self.set_error_banner(format!("Failed to download '{tag}': {err}"));
                self.push_app_log(format!("Rule asset download failed ({tag}): {err}"));
            }
        }

        self.downloading_assets.remove(tag);
        self.sync_assets_ui();
        self.refresh_raw_preview();
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) fn refresh_raw_preview(&mut self) {
        self.refresh_raw_preview_inner(false);
    }

    pub(super) fn refresh_raw_preview_force(&mut self) {
        self.refresh_raw_preview_inner(true);
    }

    fn refresh_raw_preview_inner(&mut self, force_push: bool) {
        let auto_members = self.resolve_active_auto_members();
        let single_node = if auto_members.is_none() {
            self.active_node().cloned()
        } else {
            None
        };
        if auto_members.is_none() && single_node.is_none() {
            self.last_preview = None;
            let _ = self.ui.upgrade_in_event_loop(|win| {
                let data = win.global::<AppData>();
                data.set_raw_engine_summary("Select a server to preview compiled config".into());
                data.set_raw_has_singbox(false);
                data.set_raw_has_xray(false);
                data.set_raw_singbox_json(SharedString::new());
                data.set_raw_xray_json(SharedString::new());
                data.set_raw_validation_msg(SharedString::new());
                data.set_raw_copy_status(SharedString::new());
            });
            return;
        }

        let ctx = self.build_context(9090, 10808, Vec::new());
        let build_res = if let Some(members) = &auto_members {
            let refs: Vec<&Node> = members.iter().collect();
            CompiledPreview::build_auto_select(&refs, self.settings.core_mode, &ctx)
        } else if let Some(node) = &single_node {
            CompiledPreview::build(node, self.settings.core_mode, &ctx)
        } else {
            return;
        };
        match build_res {
            Ok(preview) => {
                let summary = preview.engine_summary.clone();
                let has_sb = preview.singbox_json.is_some();
                let has_xr = preview.xray_json.is_some();
                let sb_json = preview.singbox_json.clone().unwrap_or_default();
                let xr_json = preview.xray_json.clone().unwrap_or_default();
                self.last_preview = Some(preview);

                let _ = self.ui.upgrade_in_event_loop(move |win| {
                    if !force_push && !win.get_settings_show_raw_json() {
                        return;
                    }
                    let data = win.global::<AppData>();
                    data.set_raw_engine_summary(summary.into());
                    data.set_raw_has_singbox(has_sb);
                    data.set_raw_has_xray(has_xr);
                    data.set_raw_singbox_json(sb_json.into());
                    data.set_raw_xray_json(xr_json.into());
                    data.set_raw_validation_msg(SharedString::new());
                    data.set_raw_copy_status(SharedString::new());
                });
            }
            Err(err) => {
                self.last_preview = None;
                let msg = err.to_string();
                let _ = self.ui.upgrade_in_event_loop(move |win| {
                    let data = win.global::<AppData>();
                    data.set_raw_engine_summary("Config build error".into());
                    data.set_raw_has_singbox(false);
                    data.set_raw_has_xray(false);
                    data.set_raw_validation_ok(false);
                    data.set_raw_validation_msg(msg.into());
                });
            }
        }
    }

    pub(super) async fn handle_validate_raw_preview(&mut self) {
        if self.settings.proxy_mode == ProxyMode::Rule && self.settings.core_mode != CoreMode::Xray
        {
            let profile = self.effective_routing_profile();
            if let Err(err) = self.ensure_profile_geo_rules_compiled(&profile).await {
                let msg = format!("✗ {err}");
                let _ = self.ui.upgrade_in_event_loop(move |win| {
                    let data = win.global::<AppData>();
                    data.set_raw_validation_ok(false);
                    data.set_raw_validation_msg(msg.into());
                });
                return;
            }
        }
        self.refresh_raw_preview();
        let auto_members = self.resolve_active_auto_members();
        let single_node = if auto_members.is_none() {
            self.active_node().cloned()
        } else {
            None
        };
        let ctx = self.build_context(9090, 10808, Vec::new());
        let unredacted = if let Some(members) = &auto_members {
            let refs: Vec<&Node> = members.iter().collect();
            CompiledPreview::build_auto_select_unredacted(&refs, self.settings.core_mode, &ctx)
        } else if let Some(node) = &single_node {
            CompiledPreview::build_unredacted(node, self.settings.core_mode, &ctx)
        } else {
            return;
        };
        let preview = match unredacted {
            Ok(p) => p,
            Err(err) => {
                let msg = format!("✗ {err}");
                let _ = self.ui.upgrade_in_event_loop(move |win| {
                    let data = win.global::<AppData>();
                    data.set_raw_validation_ok(false);
                    data.set_raw_validation_msg(msg.into());
                });
                return;
            }
        };
        let Some(cores_dir) = self.cores_dir.clone() else {
            let _ = self.ui.upgrade_in_event_loop(|win| {
                let data = win.global::<AppData>();
                data.set_raw_validation_ok(false);
                data.set_raw_validation_msg("Core binaries not found in vendor/cores/.".into());
            });
            return;
        };

        let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
            let mut lines = Vec::new();
            if let Some(sb) = &preview.singbox_json {
                let ok = validate_core_config(&cores_dir, CoreKind::SingBox, sb)
                    .map_err(|e| e.to_string())?;
                lines.push(ok);
            }
            if let Some(xr) = &preview.xray_json {
                let ok = validate_core_config(&cores_dir, CoreKind::Xray, xr)
                    .map_err(|e| e.to_string())?;
                lines.push(ok);
            }
            Ok(lines.join("  |  "))
        })
        .await;

        let (ok, msg) = match res {
            Ok(Ok(m)) => (true, format!("✓ {m}")),
            Ok(Err(e)) => (false, format!("✗ {e}")),
            Err(e) => (false, format!("✗ Validation task failed: {e}")),
        };

        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_raw_validation_ok(ok);
            data.set_raw_validation_msg(msg.into());
        });
    }

    pub(super) fn handle_copy_raw_json(&self, which: i32) {
        let Some(preview) = &self.last_preview else {
            return;
        };
        let text = if which == 0 {
            preview.singbox_json.as_deref()
        } else {
            preview.xray_json.as_deref()
        };
        let Some(payload) = text else {
            return;
        };

        let status = match copy_text_to_clipboard(payload) {
            Ok(()) => "Copied!",
            Err(_) => "Copy failed",
        };
        self.set_timed_notice(4, status.to_owned());
    }

    pub(super) fn build_routing_preset_items(&self) -> Vec<RoutingPresetItem> {
        ROUTING_PRESET_TEMPLATES
            .iter()
            .map(|tpl| {
                let installed = self.routing_profiles.iter().any(|p| {
                    p.name.eq_ignore_ascii_case(tpl.title)
                        || (tpl.id == "antizapret" && p.name.eq_ignore_ascii_case("AntiZapret"))
                        || (tpl.id == "roscomvpn" && p.name.eq_ignore_ascii_case("RoscomVPN"))
                        || (tpl.id == "regional_geo_split"
                            && p.name.eq_ignore_ascii_case("Geo-Split"))
                        || (tpl.id == "media_voice_only"
                            && p.name.eq_ignore_ascii_case("YouTube & Discord"))
                });
                RoutingPresetItem {
                    id: SharedString::from(tpl.id),
                    title: SharedString::from(tpl.title),
                    description: SharedString::from(tpl.description),
                    source: SharedString::from(tpl.source),
                    downloading: self.installing_presets.contains(tpl.id),
                    installed,
                }
            })
            .collect()
    }

    pub(super) fn build_routing_profile_rows(&self, active_idx: usize) -> Vec<RoutingProfileRow> {
        self.routing_profiles
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let is_active = i == active_idx;
                let rules_word = if p.rules.len() == 1 { "rule" } else { "rules" };
                let status = if is_active {
                    format!("Active · {} {rules_word}", p.rules.len())
                } else {
                    format!("{} {rules_word}", p.rules.len())
                };
                RoutingProfileRow {
                    id: SharedString::from(p.id.to_string()),
                    name: SharedString::from(&p.name),
                    status: SharedString::from(status),
                    is_active,
                }
            })
            .collect()
    }

    pub(super) fn prepare_rule_entries(
        &self,
        raw_entries: Vec<RuleEntryData>,
    ) -> Vec<PreparedEntry> {
        raw_entries
            .into_iter()
            .map(|e| {
                let icon = self.resolve_icon_for_entry(
                    &e.kind,
                    e.is_path,
                    &e.value,
                    e.icon_path.as_deref(),
                );
                PreparedEntry { data: e, icon }
            })
            .collect()
    }

    pub(super) fn sync_routing_ui(&self) {
        let active_idx = self.active_routing_index();
        let editing_idx = self.editing_routing_index();
        let is_current = editing_idx == active_idx;
        let profile = self
            .routing_profiles
            .get(editing_idx)
            .cloned()
            .unwrap_or_default();
        let profile_rows = self.build_routing_profile_rows(active_idx);
        let profile_count = i32::try_from(self.routing_profiles.len()).unwrap_or(1);
        let active_id = profile.id.to_string();
        let active_name = profile.name.clone();
        let custom_count = profile.geo_sources.custom_count();
        let geo_summary = if custom_count == 0 {
            "Default GitHub sources".to_owned()
        } else {
            format!(
                "{custom_count} custom GitHub link{}",
                if custom_count == 1 { "" } else { "s" }
            )
        };
        let geosite_srs = profile
            .geo_sources
            .effective_url_for("geosite-ru")
            .unwrap_or(DEFAULT_GEOSITE_RU_SRS_URL)
            .to_owned();
        let geoip_srs = profile
            .geo_sources
            .effective_url_for("geoip-ru")
            .unwrap_or(DEFAULT_GEOIP_RU_SRS_URL)
            .to_owned();
        let geosite_dat = profile
            .geo_sources
            .effective_url_for("geosite-dat")
            .unwrap_or(DEFAULT_GEOSITE_DAT_URL)
            .to_owned();
        let geoip_dat = profile
            .geo_sources
            .effective_url_for("geoip-dat")
            .unwrap_or(DEFAULT_GEOIP_DAT_URL)
            .to_owned();
        let bypass_lan = profile.presets.contains(&RoutingPreset::BypassLan);
        let bypass_ru = profile.presets.contains(&RoutingPreset::BypassRuCis);
        let adblock = profile.presets.contains(&RoutingPreset::AdBlock);
        let final_direct = profile.final_action == RuleAction::Direct;
        let preset_items = self.build_routing_preset_items();
        let (rule_items, sel_id_str, sel_name, sel_action, raw_entries) =
            build_rule_editor_state(&profile, self.selected_rule_id, &self.rules_filter);
        let prepared_entries = self.prepare_rule_entries(raw_entries);

        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let sel_entries = build_slint_rule_entries(prepared_entries);
            let data = win.global::<AppData>();
            data.set_routing_profile_list(ModelRc::new(VecModel::from(profile_rows)));
            data.set_routing_presets(ModelRc::new(VecModel::from(preset_items)));
            data.set_routing_profile_count(profile_count);
            data.set_active_routing_id(active_id.into());
            data.set_active_routing_name(active_name.into());
            data.set_active_routing_is_current(is_current);
            data.set_active_routing_geo_summary(geo_summary.into());
            data.set_active_routing_geosite_srs(geosite_srs.into());
            data.set_active_routing_geoip_srs(geoip_srs.into());
            data.set_active_routing_geosite_dat(geosite_dat.into());
            data.set_active_routing_geoip_dat(geoip_dat.into());
            data.set_preset_bypass_lan(bypass_lan);
            data.set_preset_bypass_ru(bypass_ru);
            data.set_preset_adblock(adblock);
            data.set_final_direct(final_direct);
            data.set_rules(ModelRc::new(VecModel::from(rule_items)));
            data.set_selected_rule_id(sel_id_str.into());
            data.set_selected_rule_name(sel_name.into());
            data.set_selected_rule_action(sel_action);
            data.set_selected_rule_entries(ModelRc::new(VecModel::from(sel_entries)));
        });
    }

    pub(super) fn resolve_icon_for_entry(
        &self,
        kind: &str,
        is_path: bool,
        value: &str,
        hint_path: Option<&std::path::Path>,
    ) -> Option<IconRgba> {
        if is_path || kind != "process" {
            return None;
        }
        let name_key = value.to_ascii_lowercase();
        let resolved: PathBuf = if let Some(p) = hint_path.filter(|p| p.is_file()) {
            p.to_path_buf()
        } else if let Some(p) = self
            .known_process_paths
            .get(&name_key)
            .filter(|p| p.is_file())
        {
            p.clone()
        } else if let Some(p) = self
            .cached_processes
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(value))
            .and_then(|p| p.path.as_ref())
            .filter(|p| p.is_file())
        {
            p.clone()
        } else {
            self.routing_profiles
                .get(self.editing_routing_index())
                .and_then(|prof| prof.process_icon_hints.get(&name_key))
                .filter(|p| p.is_file())?
                .clone()
        };
        let key = resolved.to_string_lossy().to_ascii_lowercase();
        if let Ok(cache) = self.exe_icon_cache.lock()
            && let Some(cached) = cache.get(&key)
        {
            return Some(cached.clone());
        }
        let extracted = extract_exe_icon_rgba(&resolved)?;
        if let Ok(mut cache) = self.exe_icon_cache.lock() {
            cache.insert(key, extracted.clone());
        }
        Some(extracted)
    }

    pub(super) fn sync_assets_ui(&self) {
        let active_geo = self
            .routing_profiles
            .get(self.editing_routing_index())
            .map(|p| &p.geo_sources);
        let statuses = self.assets.list_statuses();
        let mut installed_count = 0_i32;
        let items: Vec<AssetItem> = statuses
            .into_iter()
            .map(|s| {
                let downloading = self.downloading_assets.contains(&s.tag);
                let (installed, status) = match s.size_bytes {
                    Some(sz) => {
                        installed_count += 1;
                        (true, format!("Installed · {}", format_bytes(sz)))
                    }
                    None => (false, "Not downloaded".to_owned()),
                };
                let source_label = if active_geo.is_some_and(|g| g.is_custom(&s.tag)) {
                    "Custom GitHub URL"
                } else {
                    "Default GitHub"
                };
                AssetItem {
                    tag: SharedString::from(s.tag),
                    title: SharedString::from(s.title),
                    format: SharedString::from(match s.format {
                        RuleSetFormat::Srs => "SRS",
                        RuleSetFormat::Dat => "DAT",
                    }),
                    status: SharedString::from(status),
                    source_label: SharedString::from(source_label),
                    installed,
                    downloading,
                }
            })
            .collect();

        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_installed_assets_count(installed_count);
            data.set_rule_assets(ModelRc::new(VecModel::from(items)));
        });
    }
}
