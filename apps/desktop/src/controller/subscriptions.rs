//! Controller submodule: `subscriptions`.

use super::*;

impl Controller {
    pub(super) async fn handle_qr_and_sub_action(&mut self, cmd: UiCommand) {
        match cmd {
            UiCommand::ImportQrFile => {
                let picked = tokio::task::spawn_blocking(pick_qr_image_file)
                    .await
                    .ok()
                    .flatten();
                let Some(path) = picked else {
                    return;
                };
                match tokio::task::spawn_blocking(move || decode_qr_from_file(&path)).await {
                    Ok(Ok(payload)) => {
                        self.handle_import(&payload).await;
                        self.set_sub_notice("Imported from QR image");
                    }
                    Ok(Err(_)) => self.set_sub_notice("No QR code found in this image."),
                    Err(err) => self.set_sub_notice(&format!("QR task failed: {err}")),
                }
            }
            UiCommand::ImportQrScreen => {
                let _ = self.ui.upgrade_in_event_loop(|win| {
                    win.global::<AppData>().set_is_scanning_qr(true);
                    win.set_window_revealed(false);
                    let _ = win.hide();
                });
                tokio::time::sleep(Duration::from_secs(1)).await;
                let scan_res = tokio::task::spawn_blocking(decode_qr_from_screen).await;
                let _ = self.ui.upgrade_in_event_loop(|win| {
                    win.global::<AppData>().set_is_scanning_qr(false);
                    win.set_window_revealed(false);
                    let _ = win.show();
                    let weak = win.as_weak();
                    slint::Timer::single_shot(Duration::from_millis(16), move || {
                        if let Some(w) = weak.upgrade() {
                            w.set_window_revealed(true);
                        }
                    });
                });
                match scan_res {
                    Ok(Ok(payload)) => {
                        self.handle_import(&payload).await;
                        self.set_sub_notice("Imported from screen QR");
                    }
                    Ok(Err(_)) => self.set_sub_notice("No QR code found on screen."),
                    Err(err) => self.set_sub_notice(&format!("Screen scan failed: {err}")),
                }
            }
            UiCommand::CopySubscriptionUrl(id) => {
                let Ok(uuid) = Uuid::parse_str(&id) else {
                    return;
                };
                let Some(url) = self
                    .subscriptions
                    .iter()
                    .find(|s| s.id == uuid)
                    .and_then(|s| s.url.clone())
                else {
                    self.set_sub_notice("No URL for local subscription");
                    return;
                };
                match copy_text_to_clipboard(&url) {
                    Ok(()) => self.set_sub_notice("Subscription URL copied"),
                    Err(err) => self.set_sub_notice(&format!("Copy failed: {err}")),
                }
            }
            UiCommand::ExportSubscriptionQr(id) => self.handle_export_subscription_qr(&id),
            UiCommand::CloseQrModal => {
                let _ = self.ui.upgrade_in_event_loop(|win| {
                    win.global::<AppData>().set_qr_modal_open(false);
                });
            }
            UiCommand::ProbeSubById(id) => {
                self.handle_probe_sub_by_id(&id);
            }
            UiCommand::ProbeNodeById(id) => {
                self.handle_probe_node_by_id(&id);
            }
            UiCommand::ArchiveNode { sub_id, node_id } => {
                self.handle_archive_node(&sub_id, &node_id);
            }
            UiCommand::CopyNodeAddress(id) => {
                self.handle_copy_node_address(&id);
            }
            UiCommand::SpeedTestSubById(id) => {
                self.handle_speed_test_sub_by_id(&id);
            }
            UiCommand::OpenSubscriptionSettings(id) => self.handle_open_subscription_settings(&id),
            _ => {}
        }
    }

    pub(super) fn handle_export_subscription_qr(&self, id: &str) {
        let Ok(uuid) = Uuid::parse_str(id) else {
            return;
        };
        let Some(sub) = self.subscriptions.iter().find(|s| s.id == uuid) else {
            return;
        };
        let Some(url) = sub.url.clone() else {
            self.set_sub_notice("Local subscription has no URL to export");
            return;
        };
        let title = sub
            .custom_name
            .clone()
            .or_else(|| sub.meta.title.clone())
            .unwrap_or_else(|| sub.name.clone());
        let Some(buf) = render_qr_buffer(&url) else {
            self.set_sub_notice("Failed to render QR code");
            return;
        };
        let sub_id = sub.id.to_string();
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_qr_modal_title(title.into());
            data.set_qr_modal_sub_id(sub_id.into());
            data.set_qr_modal_image(slint::Image::from_rgba8(buf));
            data.set_qr_modal_open(true);
        });
    }

    pub(super) fn handle_open_subscription_settings(&self, id: &str) {
        let Ok(uuid) = Uuid::parse_str(id) else {
            return;
        };
        let Some(s) = self.subscriptions.iter().find(|s| s.id == uuid) else {
            return;
        };
        let item = self.build_sub_edit_item(s);
        let group_rows = build_sub_auto_group_rows(s);
        let owned_id = id.to_owned();
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_active_edit_sub(item);
            data.set_active_edit_sub_auto_groups(ModelRc::new(VecModel::from(group_rows)));
            data.set_pending_edit_sub_id(owned_id.into());
        });
    }

    pub(super) fn handle_archive_node(&mut self, sub_id_str: &str, node_id_str: &str) {
        let (Ok(sub_uuid), Ok(node_uuid)) =
            (Uuid::parse_str(sub_id_str), Uuid::parse_str(node_id_str))
        else {
            return;
        };
        let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == sub_uuid) else {
            return;
        };
        let Some(node) = sub.nodes.iter().find(|n| n.id == node_uuid) else {
            return;
        };
        let key = node_exclusion_key(node);
        let node_name = node.name.clone();
        if !sub.archived_nodes.contains(&key) {
            sub.archived_nodes.push(key);
        }
        let _ = self.store.save_subscriptions(&self.subscriptions);
        self.push_app_log(format!(
            "Archived server \"{node_name}\" (restore in Subscription settings)"
        ));
        self.sync_full_ui();
        self.push_active_edit_sub(sub_uuid);
        self.sync_settings_ui();
        self.set_sub_notice("Server hidden to archive — restore in Subscription settings");
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) fn handle_copy_node_address(&self, node_id_str: &str) {
        let Ok(node_uuid) = Uuid::parse_str(node_id_str) else {
            return;
        };
        let Some(text) = self.subscriptions.iter().find_map(|s| {
            s.nodes.iter().find(|n| n.id == node_uuid).map(|n| {
                n.raw_uri
                    .clone()
                    .unwrap_or_else(|| format!("{}:{}", n.server, n.port))
            })
        }) else {
            return;
        };
        if copy_text_to_clipboard(&text).is_ok() {
            self.set_sub_notice("Server URI / address copied");
        }
    }

    pub(super) async fn handle_paste_import(&mut self) {
        let clip = tokio::task::spawn_blocking(read_text_from_clipboard).await;
        match clip {
            Ok(Ok(text)) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    self.set_error_banner(
                        "Clipboard is empty. Copy a subscription URL or URI first.",
                    );
                    return;
                }
                self.handle_import(trimmed).await;
            }
            Ok(Err(_)) => {
                self.set_error_banner(
                    "Clipboard has no text. Copy a subscription URL or URI first.",
                );
            }
            Err(err) => {
                self.set_error_banner(format!("Clipboard read failed: {err}"));
            }
        }
    }

    pub(super) async fn handle_import(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        self.set_error_banner("");

        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            self.import_remote_subscription(trimmed).await;
        } else {
            match parse_subscription(trimmed) {
                Ok(parsed) => {
                    let (nodes, notices) = split_info_nodes(parsed);
                    let count = nodes.len();
                    let first_id = nodes.first().map(|n| n.id);
                    if let Some(manual) = self.subscriptions.iter_mut().find(|s| s.url.is_none()) {
                        manual.nodes.extend(nodes);
                        for notice in notices {
                            if !manual.meta.info_notices.contains(&notice) {
                                manual.meta.info_notices.push(notice);
                            }
                        }
                    } else {
                        self.subscriptions.push(Subscription::new(
                            Uuid::new_v4(),
                            "Imported Nodes".to_owned(),
                            None,
                            SubscriptionMeta {
                                info_notices: notices,
                                ..SubscriptionMeta::default()
                            },
                            nodes,
                            None,
                        ));
                    }
                    if self.settings.active_node_id.is_none() {
                        self.settings.active_node_id = first_id;
                        let _ = self.store.save_settings(&self.settings);
                    }
                    if let Err(err) = self.store.save_subscriptions(&self.subscriptions) {
                        self.set_error_banner(format!("Failed to save nodes: {err}"));
                    }
                    self.push_app_log(format!("Imported {count} proxy URI(s)."));
                }
                Err(err) => {
                    self.set_error_banner(err.to_string());
                }
            }
        }

        self.sync_full_ui();
        self.sync_settings_ui();
        self.refresh_raw_preview();
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) async fn import_remote_subscription(&mut self, url: &str) {
        let existing_id = self
            .subscriptions
            .iter()
            .find(|s| s.url.as_deref() == Some(url))
            .map(|s| s.id);
        if let Some(id) = existing_id {
            self.refreshing_subs.insert(id);
            self.sync_full_ui();
        }
        self.push_app_log("Fetching subscription...");
        let existing_sub = self
            .subscriptions
            .iter()
            .find(|s| s.url.as_deref() == Some(url));
        let custom_ua = existing_sub
            .and_then(|s| s.custom_user_agent.as_deref())
            .or(self.settings.subscription_user_agent.as_deref());
        let effective_send_hwid = existing_sub
            .and_then(|s| s.send_hwid)
            .unwrap_or(self.settings.send_hwid);
        let timeout_secs = existing_sub
            .and_then(|s| s.timeout_secs)
            .unwrap_or(self.settings.sub_timeout_secs);
        let hwid_owned = if effective_send_hwid {
            let id = *self.settings.install_id.get_or_insert_with(Uuid::new_v4);
            Some(id.to_string())
        } else {
            None
        };
        match fetch_subscription_url_with_timeout(
            url,
            custom_ua,
            hwid_owned.as_deref(),
            timeout_secs,
        )
        .await
        {
            Ok(mut sub) => {
                let count = sub.nodes.len();
                let notices = sub.meta.info_notices.len();
                let has_title = sub.meta.title.is_some();
                let has_userinfo = sub.meta.userinfo.is_some();
                let sub_name = sub.name.clone();
                let first_id = if let Some(existing) = self
                    .subscriptions
                    .iter_mut()
                    .find(|s| s.url.as_deref() == Some(url))
                {
                    // Preserve subscription UUID, custom settings, exclusions, and matching node UUIDs across refresh.
                    preserve_subscription_ids(existing, &mut sub);
                    sub.preserve_preferences_from(existing);
                    let first = sub.nodes.first().map(|n| n.id);
                    *existing = sub;
                    first
                } else {
                    let first = sub.nodes.first().map(|n| n.id);
                    self.subscriptions.push(sub);
                    first
                };
                if let Some(id) = existing_id {
                    self.refreshing_subs.remove(&id);
                }
                if self.settings.active_node_id.is_none() {
                    self.settings.active_node_id = first_id;
                    let _ = self.store.save_settings(&self.settings);
                }
                if let Err(err) = self.store.save_subscriptions(&self.subscriptions) {
                    self.set_error_banner(format!("Failed to save subscription: {err}"));
                }
                self.push_app_log(format!(
                    "Refreshed {sub_name}: {count} servers, {notices} notices (title={has_title}, userinfo={has_userinfo})."
                ));
            }
            Err(err) => {
                if let Some(id) = existing_id {
                    self.refreshing_subs.remove(&id);
                }
                self.set_error_banner(err.to_string());
                self.push_app_log(format!("Subscription fetch failed: {err}"));
            }
        }
    }

    pub(super) async fn handle_refresh_subscription(&mut self) {
        let urls: Vec<String> = self
            .subscriptions
            .iter()
            .filter_map(|s| s.url.clone())
            .collect();
        for url in urls {
            self.handle_import(&url).await;
        }
    }

    pub(super) async fn run_due_subscription_updates(&mut self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let due_urls: Vec<String> = self
            .subscriptions
            .iter()
            .filter_map(|s| {
                let url = s.url.as_ref()?;
                let hours = s
                    .update_interval_hours
                    .unwrap_or(self.settings.sub_auto_update_interval_hours);
                if hours == 0 {
                    return None;
                }
                let last = s.updated_at_unix.unwrap_or(0);
                let interval_secs = i64::from(hours) * 3600;
                (now.saturating_sub(last) >= interval_secs).then(|| url.clone())
            })
            .collect();
        for url in due_urls {
            self.push_app_log("Auto-updating due subscription...");
            self.handle_import(&url).await;
        }
    }

    pub(super) async fn handle_refresh_sub_by_id(&mut self, id_str: &str) {
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        let Some(url) = self
            .subscriptions
            .iter()
            .find(|s| s.id == uuid)
            .and_then(|s| s.url.clone())
        else {
            return;
        };
        self.handle_import(&url).await;
    }

    pub(super) fn handle_toggle_sub_collapsed(&mut self, id_str: &str) {
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        if !self.collapsed_subs.remove(&uuid) {
            self.collapsed_subs.insert(uuid);
        }
        self.sync_full_ui();
    }

    pub(super) fn handle_save_subscription_ua(&mut self, raw: &str) {
        let trimmed = raw.trim();
        self.settings.subscription_user_agent = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        let _ = self.store.save_settings(&self.settings);
        self.sync_settings_ui();
        self.set_settings_notice(if trimmed.is_empty() {
            "User-Agent reset to default"
        } else {
            "User-Agent saved — click ↻ to refresh"
        });
    }

    pub(super) async fn handle_subscription_command(&mut self, cmd: UiCommand) {
        match cmd {
            UiCommand::SetSendHwid(enabled) => {
                self.settings.send_hwid = enabled;
                if enabled && self.settings.install_id.is_none() {
                    self.settings.install_id = Some(Uuid::new_v4());
                }
                let _ = self.store.save_settings(&self.settings);
                self.set_sub_notice(if enabled {
                    "X-HWID enabled by default"
                } else {
                    "X-HWID disabled by default"
                });
            }
            UiCommand::SetServerSortOrder(idx) => {
                self.settings.server_sort_order = match idx {
                    1 => ServerSortOrder::Name,
                    2 => ServerSortOrder::Ping,
                    3 => ServerSortOrder::Speed,
                    _ => ServerSortOrder::Default,
                };
                let _ = self.store.save_settings(&self.settings);
                self.sync_full_ui();
                self.set_sub_notice("Sort order updated");
            }
            UiCommand::SetSubAutoUpdate(enabled) => {
                self.settings.sub_auto_update_on_start = enabled;
                let _ = self.store.save_settings(&self.settings);
                self.set_sub_notice("Startup auto-update saved");
            }
            UiCommand::SetSubAutoPing(enabled) => {
                self.settings.sub_auto_ping_on_start = enabled;
                let _ = self.store.save_settings(&self.settings);
                self.set_sub_notice("Startup auto-ping saved");
            }
            UiCommand::SetSubInterval(idx) => {
                self.settings.sub_auto_update_interval_hours = global_interval_from_idx(idx);
                let _ = self.store.save_settings(&self.settings);
                self.set_sub_notice("Auto-update interval saved");
            }
            UiCommand::SaveSubTimeout(raw) => {
                let Ok(secs) = raw.trim().parse::<u64>() else {
                    self.set_sub_notice("Enter seconds (3–120)");
                    return;
                };
                self.settings.sub_timeout_secs = secs.clamp(3, 120);
                let _ = self.store.save_settings(&self.settings);
                self.set_sub_notice("Timeout saved");
            }
            cmd @ UiCommand::SaveSubSettings { .. } => {
                self.apply_single_sub_settings(cmd);
            }
            cmd @ UiCommand::SavePingDefaults { .. } => {
                self.handle_save_ping_defaults(cmd);
                return;
            }
            UiCommand::ToggleSubPinned(id) => {
                self.handle_toggle_sub_pinned(&id);
                return;
            }
            UiCommand::DeleteSubscription(id) => {
                self.handle_delete_subscription(&id).await;
                return;
            }
            _ => return,
        }
        self.sync_settings_ui();
    }

    pub(super) async fn handle_delete_subscription(&mut self, id: &str) {
        let Ok(uuid) = Uuid::parse_str(id) else {
            return;
        };
        let deleted_node_ids: BTreeSet<Uuid> = self
            .subscriptions
            .iter()
            .find(|s| s.id == uuid)
            .map(|s| s.nodes.iter().map(|n| n.id).collect())
            .unwrap_or_default();
        let active_node_deleted = self
            .settings
            .active_node_id
            .is_some_and(|aid| deleted_node_ids.contains(&aid));
        let active_auto_deleted = matches!(
            self.active_auto,
            Some(AutoSelectTarget::Subscription(sid, _)) if sid == uuid
        );
        let active_global_auto = matches!(self.active_auto, Some(AutoSelectTarget::Global(_)));

        self.subscriptions.retain(|s| s.id != uuid);
        self.collapsed_subs.remove(&uuid);
        self.probing_subs.remove(&uuid);
        self.speed_testing_subs.remove(&uuid);
        self.sub_progress.remove(&uuid);
        for nid in &deleted_node_ids {
            self.node_pings.remove(nid);
            self.node_speeds.remove(nid);
        }
        // Forget all global auto-select exclusions tied to the deleted subscription.
        self.settings.global_auto_select.prune_subscription(uuid);
        if active_node_deleted {
            self.settings.active_node_id = self
                .subscriptions
                .iter()
                .find_map(|s| s.nodes.first().map(|n| n.id));
        }
        if active_auto_deleted {
            self.active_auto = None;
        }
        let _ = self.store.save_settings(&self.settings);
        let _ = self.store.save_subscriptions(&self.subscriptions);
        self.sync_settings_ui();
        self.sync_full_ui();
        self.refresh_raw_preview();
        self.set_sub_notice("Subscription deleted");
        if active_node_deleted || active_auto_deleted || active_global_auto {
            if self.resolve_active_auto_members().is_none() && self.active_node().is_none() {
                if self.is_connected() {
                    self.disconnect().await;
                }
            } else {
                self.reconnect_if_running().await;
            }
        }
    }

    pub(super) fn handle_toggle_sub_pinned(&mut self, id_str: &str) {
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == uuid) else {
            return;
        };
        sub.pinned = !sub.pinned;
        let pinned = sub.pinned;
        let _ = self.store.save_subscriptions(&self.subscriptions);
        self.sync_full_ui();
        self.sync_settings_ui();
        self.set_sub_notice(if pinned {
            "Subscription pinned"
        } else {
            "Subscription unpinned"
        });
    }

    pub(super) fn handle_save_ping_defaults(&mut self, cmd: UiCommand) {
        let UiCommand::SavePingDefaults {
            ping_type_idx,
            ping_mode_idx,
            ping_url,
            ping_concurrency,
            speed_provider_idx,
            speed_with_ping,
        } = cmd
        else {
            return;
        };
        let trimmed_url = ping_url.trim();
        let next_url = if trimmed_url.is_empty() {
            "https://www.gstatic.com/generate_204".to_owned()
        } else if trimmed_url.starts_with("http://") || trimmed_url.starts_with("https://") {
            trimmed_url.to_owned()
        } else {
            self.set_settings_notice("Test URL must start with http:// or https://");
            return;
        };
        let Ok(conc) = ping_concurrency.trim().parse::<u32>() else {
            self.set_settings_notice("Concurrency must be 1–64");
            return;
        };
        self.settings.ping_type = ping_type_from_idx(ping_type_idx);
        self.settings.proxy_ping_mode = ping_mode_from_idx(ping_mode_idx);
        self.settings.ping_url = next_url;
        self.settings.ping_concurrency = conc.clamp(1, 64);
        self.settings.speed_test_provider = speed_provider_from_idx(speed_provider_idx);
        self.settings.speed_test_with_ping = speed_with_ping;
        let _ = self.store.save_settings(&self.settings);
        self.sync_settings_ui();
        self.set_settings_notice("Ping & speed defaults saved");
    }

    pub(super) fn apply_single_sub_settings(&mut self, cmd: UiCommand) {
        let UiCommand::SaveSubSettings {
            id,
            custom_name,
            custom_ua,
            send_hwid,
            interval_idx,
            timeout_secs,
            sort_idx,
            auto_update_on_start,
            auto_ping_on_start,
            ping_type_idx,
            ping_mode_idx,
            ping_url,
            ping_concurrency,
            speed_provider_idx,
            speed_with_ping_idx,
        } = cmd
        else {
            return;
        };
        let Ok(uuid) = Uuid::parse_str(&id) else {
            return;
        };
        let trimmed_ping_url = ping_url.trim();
        if !trimmed_ping_url.is_empty()
            && !trimmed_ping_url.starts_with("http://")
            && !trimmed_ping_url.starts_with("https://")
        {
            self.set_sub_notice("Ping URL must start with http:// or https://");
            return;
        }
        let parsed_conc = {
            let c = ping_concurrency.trim();
            if c.is_empty() {
                None
            } else if let Ok(v) = c.parse::<u32>() {
                Some(v.clamp(1, 64))
            } else {
                self.set_sub_notice("Concurrency must be 1–64");
                return;
            }
        };
        if send_hwid && self.settings.install_id.is_none() {
            self.settings.install_id = Some(Uuid::new_v4());
            let _ = self.store.save_settings(&self.settings);
        }
        let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == uuid) else {
            return;
        };
        let name = custom_name.trim();
        sub.custom_name = (!name.is_empty()).then(|| name.to_owned());
        let ua = custom_ua.trim();
        sub.custom_user_agent = (!ua.is_empty()).then(|| ua.to_owned());
        sub.send_hwid = Some(send_hwid);
        sub.update_interval_hours = Some(global_interval_from_idx(interval_idx));
        let t = timeout_secs.trim();
        sub.timeout_secs = if t.is_empty() {
            None
        } else {
            t.parse::<u64>().ok().map(|v| v.clamp(3, 120))
        };
        sub.sort_order = match sort_idx {
            1 => ServerSortOrder::Name,
            2 => ServerSortOrder::Ping,
            3 => ServerSortOrder::Speed,
            _ => ServerSortOrder::Default,
        };
        sub.auto_update_on_start = auto_update_on_start;
        sub.auto_ping_on_start = auto_ping_on_start;
        sub.ping_type = opt_ping_type_from_idx(ping_type_idx);
        sub.proxy_ping_mode = opt_ping_mode_from_idx(ping_mode_idx);
        sub.ping_url = (!trimmed_ping_url.is_empty()).then(|| trimmed_ping_url.to_owned());
        sub.ping_concurrency = parsed_conc;
        sub.speed_test_provider = opt_speed_provider_from_idx(speed_provider_idx);
        sub.speed_test_with_ping = match speed_with_ping_idx {
            1 => Some(true),
            2 => Some(false),
            _ => None,
        };
        let _ = self.store.save_subscriptions(&self.subscriptions);
        self.push_active_edit_sub(uuid);
        self.sync_full_ui();
        self.set_sub_notice("Subscription saved");
    }

    pub(super) fn set_sub_notice(&self, msg: &str) {
        self.set_timed_notice(2, msg.to_owned());
    }

    pub(super) fn handle_rename_subscription(&mut self, id_str: &str, raw_name: &str) {
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == uuid) else {
            return;
        };
        let trimmed = raw_name.trim();
        sub.custom_name = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        let _ = self.store.save_subscriptions(&self.subscriptions);
        self.sync_full_ui();
        self.sync_settings_ui();
        self.set_settings_notice("Subscription name updated");
    }

    pub(super) fn build_sub_edit_item(&self, s: &Subscription) -> SubEditItem {
        let title = s
            .custom_name
            .clone()
            .or_else(|| s.meta.title.clone())
            .unwrap_or_else(|| s.name.clone());
        let source_label = if s.url.is_some() { "Remote" } else { "Local" };
        let meta = s
            .updated_at_unix
            .map_or_else(|| "Not updated".to_owned(), format_unix_date);
        SubEditItem {
            id: SharedString::from(s.id.to_string()),
            title: SharedString::from(title),
            source_label: SharedString::from(source_label),
            meta: SharedString::from(meta),
            node_count: i32::try_from(s.nodes.len()).unwrap_or(0),
            has_remote: s.url.is_some(),
            custom_name: SharedString::from(s.custom_name.clone().unwrap_or_default()),
            custom_ua: SharedString::from(s.custom_user_agent.clone().unwrap_or_default()),
            send_hwid: s.send_hwid.unwrap_or(self.settings.send_hwid),
            interval_idx: global_interval_to_idx(s.update_interval_hours.unwrap_or(0)),
            timeout_secs: SharedString::from(
                s.timeout_secs.map(|v| v.to_string()).unwrap_or_default(),
            ),
            sort_idx: match s.sort_order {
                ServerSortOrder::Default => 0,
                ServerSortOrder::Name => 1,
                ServerSortOrder::Ping => 2,
                ServerSortOrder::Speed => 3,
            },
            auto_update_on_start: s.auto_update_on_start,
            auto_ping_on_start: s.auto_ping_on_start,
            url: SharedString::from(s.url.clone().unwrap_or_default()),
            pinned: s.pinned,
            ping_type_idx: opt_ping_type_to_idx(s.ping_type),
            ping_mode_idx: opt_ping_mode_to_idx(s.proxy_ping_mode),
            ping_url: SharedString::from(s.ping_url.clone().unwrap_or_default()),
            ping_concurrency: SharedString::from(
                s.ping_concurrency
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
            ),
            speed_provider_idx: opt_speed_provider_to_idx(s.speed_test_provider),
            speed_with_ping_idx: match s.speed_test_with_ping {
                Some(true) => 1,
                Some(false) => 2,
                None => 0,
            },
            auto_select_enabled: s.auto_select_enabled,
            ping_excluded_count: i32::try_from(s.ping_excluded.len()).unwrap_or(0),
            speed_excluded_count: i32::try_from(s.speed_excluded.len()).unwrap_or(0),
            archived_count: i32::try_from(s.archived_nodes.len()).unwrap_or(0),
        }
    }

    pub(super) fn handle_sub_test_exclusion_command(&mut self, cmd: UiCommand) {
        match cmd {
            UiCommand::LoadSubExclusions { id, scope, filter } => {
                self.sub_excl_filter = filter;
                if let Ok(uuid) = Uuid::parse_str(&id) {
                    self.push_sub_exclusions_ui(uuid, scope);
                }
            }
            UiCommand::ToggleSubExclusion { id, scope, key } => {
                let Ok(uuid) = Uuid::parse_str(&id) else {
                    return;
                };
                let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == uuid) else {
                    return;
                };
                toggle_key_in_vec(sub_test_exclusion_list_mut(sub, scope), &key);
                let _ = self.store.save_subscriptions(&self.subscriptions);
                self.push_sub_exclusions_ui(uuid, scope);
                self.push_active_edit_sub(uuid);
                self.sync_settings_ui();
                if scope == 2 {
                    self.sync_full_ui();
                }
            }
            UiCommand::SetAllSubExclusions {
                id,
                scope,
                exclude,
                filter,
            } => {
                let Ok(uuid) = Uuid::parse_str(&id) else {
                    return;
                };
                self.sub_excl_filter = filter;
                let keys = self.collect_matching_sub_keys(uuid);
                let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == uuid) else {
                    return;
                };
                apply_bulk_exclusions(sub_test_exclusion_list_mut(sub, scope), &keys, exclude);
                let _ = self.store.save_subscriptions(&self.subscriptions);
                self.push_sub_exclusions_ui(uuid, scope);
                self.push_active_edit_sub(uuid);
                self.sync_settings_ui();
                if scope == 2 {
                    self.sync_full_ui();
                }
            }
            _ => {}
        }
    }

    pub(super) fn collect_matching_sub_keys(&self, sub_id: Uuid) -> Vec<String> {
        let needle = self.sub_excl_filter.trim().to_lowercase();
        let Some(sub) = self.subscriptions.iter().find(|s| s.id == sub_id) else {
            return Vec::new();
        };
        sub.nodes
            .iter()
            .filter(|n| {
                needle.is_empty()
                    || n.name.to_lowercase().contains(&needle)
                    || n.server.to_lowercase().contains(&needle)
            })
            .map(node_exclusion_key)
            .collect()
    }

    pub(super) fn push_sub_exclusions_ui(&self, sub_id: Uuid, scope: i32) {
        let needle = self.sub_excl_filter.trim().to_lowercase();
        let Some(sub) = self.subscriptions.iter().find(|s| s.id == sub_id) else {
            return;
        };
        let excluded_list = sub_test_exclusion_list(sub, scope);
        let mut rows: Vec<ExclusionRowData> = sub
            .nodes
            .iter()
            .filter(|n| {
                needle.is_empty()
                    || n.name.to_lowercase().contains(&needle)
                    || n.server.to_lowercase().contains(&needle)
            })
            .map(|node| {
                let key = node_exclusion_key(node);
                let (clean_name, country_code) = split_flag_code(&node.name);
                ExclusionRowData {
                    excluded: excluded_list.contains(&key),
                    key,
                    name: clean_name,
                    subtitle: format_happ_badge(node),
                    country_code: country_code.unwrap_or_default(),
                }
            })
            .collect();
        if scope == 2 {
            // Surface archived servers at the top so users can restore them immediately.
            rows.sort_by_key(|r| !r.excluded);
        }
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let items = build_slint_exclusion_items(rows);
            win.global::<AppData>()
                .set_sub_excl_items(ModelRc::new(VecModel::from(items)));
        });
    }

    pub(super) fn push_active_edit_sub(&self, sub_id: Uuid) {
        let Some(sub) = self.subscriptions.iter().find(|s| s.id == sub_id) else {
            return;
        };
        let item = self.build_sub_edit_item(sub);
        let group_rows = build_sub_auto_group_rows(sub);
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_active_edit_sub(item);
            data.set_active_edit_sub_auto_groups(ModelRc::new(VecModel::from(group_rows)));
        });
    }
}
