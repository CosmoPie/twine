//! Controller submodule: `extras` — lifecycle, deep links, DNS, IP check, Auto-Select retest,
//! server editor, backup/restore, and update checker.

use std::fs;

use twine_core::model::DnsStrategy;
use twine_core::parser::node_to_uri;
use twine_core::storage::{TwineBackupV1, TwineSettingsExportV1, check_for_updates};
use twine_win::{extract_deep_link_payload, set_autostart, set_uri_schemes_registered};

use super::*;
use crate::node_form::{empty_node_form, form_to_node, node_to_form};

const GITHUB_RELEASE_REPO: &str = "CosmoPie/twine";

impl Controller {
    pub(super) async fn handle_extras_command(&mut self, cmd: UiCommand) {
        match cmd {
            UiCommand::SetAutostart(enabled) => self.handle_set_autostart(enabled),
            UiCommand::SetStartMinimized(enabled) => self.handle_set_start_minimized(enabled),
            UiCommand::SetAutoConnect(enabled) => {
                self.settings.auto_connect_on_start = enabled;
                let _ = self.store.save_settings(&self.settings);
                self.sync_extras_ui();
            }
            UiCommand::SetDeepLinks(enabled) => {
                let ok = set_uri_schemes_registered(enabled);
                self.settings.deep_links_enabled = enabled && ok;
                let _ = self.store.save_settings(&self.settings);
                self.sync_extras_ui();
                self.set_settings_notice(if ok {
                    if enabled {
                        "Deep links registered (HKCU)"
                    } else {
                        "Deep links removed"
                    }
                } else {
                    "Failed to update URI scheme registration"
                });
            }
            UiCommand::SetKillSwitch(enabled) => {
                self.settings.kill_switch_enabled = enabled;
                if !enabled && !self.is_connected() && self.kill_switch_holding {
                    self.kill_switch_holding = false;
                    let _ = self.sysproxy.disable();
                    self.stop_proxy_guard();
                    self.set_error_banner("");
                }
                let _ = self.store.save_settings(&self.settings);
                self.sync_extras_ui();
                self.set_settings_notice(if enabled {
                    "Kill Switch (TUN) enabled"
                } else {
                    "Kill Switch disabled"
                });
            }
            UiCommand::SetGlobalHotkey(enabled) => {
                self.settings.global_hotkey_enabled = enabled;
                let _ = self.store.save_settings(&self.settings);
                self.sync_extras_ui();
                self.set_settings_notice(if enabled {
                    "Global hotkey Ctrl+Alt+T enabled"
                } else {
                    "Global hotkey disabled"
                });
            }
            UiCommand::SaveDnsConfig {
                remote,
                direct,
                strategy_idx,
            } => {
                self.handle_save_dns_config(&remote, &direct, strategy_idx)
                    .await;
            }
            UiCommand::RetestAutoGroup => self.handle_retest_auto_group().await,
            UiCommand::OpenNodeEditor { sub_id, node_id } => {
                self.handle_open_node_editor(&sub_id, &node_id);
            }
            UiCommand::SaveNodeEditor(form) => self.handle_save_node_editor(form).await,
            UiCommand::DuplicateNode { sub_id, node_id } => {
                self.handle_duplicate_node(&sub_id, &node_id);
            }
            UiCommand::CloseNodeEditor => {
                let _ = self.ui.upgrade_in_event_loop(|win| {
                    win.global::<AppData>().set_node_editor_open(false);
                });
            }
            UiCommand::OpenSubEditor(id) => self.handle_open_sub_editor(&id),
            UiCommand::SaveSubEditor { id, url, content } => {
                self.handle_save_sub_editor(&id, &url, &content).await;
            }
            UiCommand::CloseSubEditor => {
                let _ = self.ui.upgrade_in_event_loop(|win| {
                    win.global::<AppData>().set_sub_editor_open(false);
                });
            }
            UiCommand::ExportBackup => self.handle_export_backup(),
            UiCommand::ImportBackup => self.handle_import_backup().await,
            UiCommand::ExportSettingsOnly => self.handle_export_settings_only(),
            UiCommand::ImportSettingsOnly => self.handle_import_settings_only().await,
            UiCommand::ResetSettingsKeepData => self.handle_reset_settings_keep_data().await,
            UiCommand::FactoryResetAll => self.handle_factory_reset_all().await,
            UiCommand::CheckUpdates => self.handle_check_updates().await,
            UiCommand::OpenUpdateUrl => self.handle_open_update_url(),
            UiCommand::DeepLinkImport(raw) => {
                let payload = extract_deep_link_payload(&raw);
                if !payload.is_empty() {
                    self.handle_import(&payload).await;
                }
            }
            UiCommand::PowerResume => self.handle_power_resume().await,
            UiCommand::NetworkInterfaceChanged => self.handle_network_interface_changed().await,
            _ => {}
        }
    }

    fn handle_set_autostart(&mut self, enabled: bool) {
        let ok = set_autostart(enabled, self.settings.start_minimized);
        self.settings.autostart_enabled = enabled && ok;
        let _ = self.store.save_settings(&self.settings);
        self.sync_extras_ui();
        self.set_settings_notice(if ok {
            if enabled {
                "Autostart enabled"
            } else {
                "Autostart disabled"
            }
        } else {
            "Failed to update autostart entry"
        });
    }

    fn handle_set_start_minimized(&mut self, enabled: bool) {
        self.settings.start_minimized = enabled;
        if self.settings.autostart_enabled {
            let _ = set_autostart(true, enabled);
        }
        let _ = self.store.save_settings(&self.settings);
        self.sync_extras_ui();
    }

    async fn handle_save_dns_config(&mut self, remote: &str, direct: &str, strategy_idx: i32) {
        let rem = remote.trim();
        let dir = direct.trim();
        if !rem.is_empty() && !rem.chars().any(char::is_whitespace) {
            self.settings.dns.remote_server = rem.to_owned();
        }
        if !dir.is_empty() && !dir.chars().any(char::is_whitespace) {
            self.settings.dns.direct_server = dir.to_owned();
        }
        self.settings.dns.strategy = match strategy_idx {
            1 => DnsStrategy::PreferIpv6,
            2 => DnsStrategy::Ipv4Only,
            3 => DnsStrategy::Ipv6Only,
            _ => DnsStrategy::PreferIpv4,
        };
        let _ = self.store.save_settings(&self.settings);
        self.sync_extras_ui();
        self.refresh_raw_preview();
        self.set_settings_notice("DNS settings saved");
        self.reconnect_if_running().await;
    }

    async fn handle_retest_auto_group(&self) {
        let Some(client) = self.active_clash_client.clone() else {
            return;
        };
        let _ = client.retest_proxy_delay("proxy").await;
        self.refresh_auto_now_label().await;
    }

    pub(super) async fn refresh_auto_now_label(&self) {
        if self.active_auto.is_none() || !self.is_connected() {
            let _ = self.ui.upgrade_in_event_loop(|win| {
                win.global::<AppData>().set_auto_now_label("".into());
            });
            return;
        }
        let Some(client) = self.active_clash_client.clone() else {
            return;
        };
        let Ok((Some(now_tag), delay)) = client.get_proxy_now("proxy").await else {
            let _ = self.ui.upgrade_in_event_loop(|win| {
                win.global::<AppData>().set_auto_now_label("".into());
            });
            return;
        };
        let members = self.resolve_active_auto_members().unwrap_or_default();
        let display_name = now_tag
            .strip_prefix("auto-")
            .and_then(|s| s.parse::<usize>().ok())
            .and_then(|idx| members.get(idx))
            .map_or_else(|| now_tag.clone(), |n| split_flag_code(&n.name).0);
        let label = match delay {
            Some(ms) => format!("→ {display_name} · {ms} ms"),
            None => format!("→ {display_name}"),
        };
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<AppData>().set_auto_now_label(label.into());
        });
    }

    fn handle_open_node_editor(&mut self, sub_id: &str, node_id: &str) {
        let form = if node_id.is_empty() {
            let target_sub = if sub_id.is_empty() {
                self.subscriptions
                    .first()
                    .map(|s| s.id.to_string())
                    .unwrap_or_default()
            } else {
                sub_id.to_owned()
            };
            empty_node_form(&target_sub)
        } else if let (Ok(su), Ok(nu)) = (Uuid::parse_str(sub_id), Uuid::parse_str(node_id)) {
            let Some(node) = self
                .subscriptions
                .iter()
                .find(|s| s.id == su)
                .and_then(|s| s.nodes.iter().find(|n| n.id == nu))
            else {
                return;
            };
            node_to_form(su, node)
        } else {
            return;
        };
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_node_editor_form(form);
            data.set_node_editor_open(true);
        });
    }

    async fn handle_save_node_editor(&mut self, form: NodeEditForm) {
        let sub_uuid = Uuid::parse_str(form.sub_id.as_str()).ok();
        let node_uuid = (!form.is_new)
            .then(|| Uuid::parse_str(form.id.as_str()).ok())
            .flatten();

        let target_idx = if let Some(su) = sub_uuid
            && let Some(pos) = self.subscriptions.iter().position(|s| s.id == su)
        {
            pos
        } else {
            // Create a local "Manual" subscription if none exists.
            let manual = Subscription::new(
                Uuid::new_v4(),
                "Manual".to_owned(),
                None,
                SubscriptionMeta::default(),
                Vec::new(),
                None,
            );
            self.subscriptions.push(manual);
            self.subscriptions.len() - 1
        };

        let existing = node_uuid.and_then(|nu| {
            self.subscriptions[target_idx]
                .nodes
                .iter()
                .find(|n| n.id == nu)
        });
        let updated = match form_to_node(&form, existing) {
            Ok(n) => n,
            Err(err) => {
                self.set_sub_notice(&err);
                return;
            }
        };
        let edited_active = self.settings.active_node_id == Some(updated.id) && self.is_connected();

        if let Some(nu) = node_uuid
            && let Some(slot) = self.subscriptions[target_idx]
                .nodes
                .iter_mut()
                .find(|n| n.id == nu)
        {
            *slot = updated;
        } else {
            self.subscriptions[target_idx].nodes.push(updated);
        }

        let _ = self.store.save_subscriptions(&self.subscriptions);
        let _ = self.ui.upgrade_in_event_loop(|win| {
            win.global::<AppData>().set_node_editor_open(false);
        });
        self.sync_full_ui();
        self.sync_settings_ui();
        self.refresh_raw_preview();
        self.set_sub_notice(if form.is_new {
            "Server created"
        } else {
            "Server saved"
        });
        if edited_active {
            self.reconnect_if_running().await;
        }
    }

    fn handle_duplicate_node(&mut self, sub_id: &str, node_id: &str) {
        let (Ok(su), Ok(nu)) = (Uuid::parse_str(sub_id), Uuid::parse_str(node_id)) else {
            return;
        };
        let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == su) else {
            return;
        };
        let Some(orig) = sub.nodes.iter().find(|n| n.id == nu).cloned() else {
            return;
        };
        let mut copy = orig;
        copy.id = Uuid::new_v4();
        copy.name = format!("{} (copy)", copy.name);
        copy.raw_uri = Some(node_to_uri(&copy));
        sub.nodes.push(copy);
        let _ = self.store.save_subscriptions(&self.subscriptions);
        let _ = self.ui.upgrade_in_event_loop(|win| {
            win.global::<AppData>().set_node_editor_open(false);
        });
        self.sync_full_ui();
        self.sync_settings_ui();
        self.set_sub_notice("Server duplicated");
    }

    fn handle_open_sub_editor(&self, id: &str) {
        let Ok(uuid) = Uuid::parse_str(id) else {
            return;
        };
        let Some(sub) = self.subscriptions.iter().find(|s| s.id == uuid) else {
            return;
        };
        let title = sub
            .custom_name
            .clone()
            .or_else(|| sub.meta.title.clone())
            .unwrap_or_else(|| sub.name.clone());
        let url = sub.url.clone().unwrap_or_default();
        let content = sub
            .nodes
            .iter()
            .map(|n| n.raw_uri.clone().unwrap_or_else(|| node_to_uri(n)))
            .collect::<Vec<_>>()
            .join("\n");
        let sub_id = sub.id.to_string();
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_sub_editor_id(sub_id.into());
            data.set_sub_editor_title(title.into());
            data.set_sub_editor_url(url.into());
            data.set_sub_editor_content(content.into());
            data.set_sub_editor_error("".into());
            data.set_sub_editor_open(true);
        });
    }

    async fn handle_save_sub_editor(&mut self, id: &str, url: &str, content: &str) {
        let Ok(uuid) = Uuid::parse_str(id) else {
            return;
        };
        let trimmed_content = content.trim();
        let (parsed_nodes, info_notices) = if trimmed_content.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            match parse_subscription(trimmed_content) {
                Ok(nodes) => split_info_nodes(nodes),
                Err(err) => {
                    let msg = format!("Parse error: {err}");
                    let _ = self.ui.upgrade_in_event_loop(move |win| {
                        win.global::<AppData>().set_sub_editor_error(msg.into());
                    });
                    return;
                }
            }
        };

        let active_was_in_sub = self.settings.active_node_id.is_some_and(|aid| {
            self.subscriptions
                .iter()
                .find(|s| s.id == uuid)
                .is_some_and(|s| s.nodes.iter().any(|n| n.id == aid))
        });

        let Some(pos) = self.subscriptions.iter().position(|s| s.id == uuid) else {
            return;
        };
        let trimmed_url = url.trim();
        let mut refreshed = self.subscriptions[pos].clone();
        refreshed.url = (!trimmed_url.is_empty()).then(|| trimmed_url.to_owned());
        refreshed.nodes = parsed_nodes;
        if !info_notices.is_empty() {
            refreshed.meta.info_notices = info_notices;
        }
        preserve_subscription_ids(&self.subscriptions[pos], &mut refreshed);
        self.subscriptions[pos] = refreshed;

        let _ = self.store.save_subscriptions(&self.subscriptions);
        let _ = self.ui.upgrade_in_event_loop(|win| {
            let data = win.global::<AppData>();
            data.set_sub_editor_error("".into());
            data.set_sub_editor_open(false);
        });
        self.push_active_edit_sub(uuid);
        self.sync_full_ui();
        self.sync_settings_ui();
        self.refresh_raw_preview();
        self.set_sub_notice("Subscription config saved");
        if active_was_in_sub && self.is_connected() {
            self.reconnect_if_running().await;
        }
    }

    fn handle_export_settings_only(&self) {
        let exp = TwineSettingsExportV1::from_settings(&self.settings);
        let Ok(json) = exp.to_json_pretty() else {
            self.set_backup_status("Failed to serialize settings");
            return;
        };
        let path = documents_dir().join("twine-settings.json");
        match fs::write(&path, json) {
            Ok(()) => self.set_backup_status(&format!("Settings exported to {}", path.display())),
            Err(err) => self.set_backup_status(&format!("Export failed: {err}")),
        }
    }

    async fn handle_import_settings_only(&mut self) {
        let path = documents_dir().join("twine-settings.json");
        let raw = match read_bounded_utf8_file(&path, 4 * 1024 * 1024) {
            Ok(s) => s,
            Err(err) => {
                self.set_backup_status(&err);
                return;
            }
        };
        match TwineSettingsExportV1::from_json(&raw) {
            Ok(exp) => {
                // Preserve local OS registration flags so importing settings never silently
                // desyncs Windows Registry autostart / URI scheme / hotkey state.
                let kept_autostart = self.settings.autostart_enabled;
                let kept_deep_links = self.settings.deep_links_enabled;
                let kept_hotkey = self.settings.global_hotkey_enabled;
                exp.apply_into(&mut self.settings);
                self.settings.autostart_enabled = kept_autostart;
                self.settings.deep_links_enabled = kept_deep_links;
                self.settings.global_hotkey_enabled = kept_hotkey;
                let _ = self.store.save_settings(&self.settings);
                if let Some(dark) = self.settings.theme_dark {
                    self.dark_mode = dark;
                }
                let dark_now = self.dark_mode;
                let accent = self.settings.accent_color.to_index();
                let _ = self.ui.upgrade_in_event_loop(move |win| {
                    let theme = win.global::<crate::Theme>();
                    theme.set_dark_mode(dark_now);
                    theme.set_accent_idx(accent);
                });
                self.refresh_accent_visuals();
                self.sync_full_ui();
                self.sync_settings_ui();
                self.sync_extras_ui();
                self.refresh_raw_preview();
                self.set_backup_status("Settings imported (user data untouched)");
                self.reconnect_if_running().await;
            }
            Err(err) => self.set_backup_status(&err),
        }
    }

    async fn handle_reset_settings_keep_data(&mut self) {
        let active_node_id = self.settings.active_node_id;
        let active_routing_id = self.settings.active_routing_profile_id;
        let install_id = self.settings.install_id;
        self.settings = AppSettings {
            active_node_id,
            active_routing_profile_id: active_routing_id,
            install_id,
            ..AppSettings::default()
        };
        self.dark_mode = true;
        let _ = self.store.save_settings(&self.settings);
        let accent = self.settings.accent_color.to_index();
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let theme = win.global::<crate::Theme>();
            theme.set_dark_mode(true);
            theme.set_accent_idx(accent);
        });
        self.refresh_accent_visuals();
        self.sync_full_ui();
        self.sync_settings_ui();
        self.sync_extras_ui();
        self.refresh_raw_preview();
        self.set_settings_notice("Settings reset to defaults (user data kept)");
        self.reconnect_if_running().await;
    }

    async fn handle_factory_reset_all(&mut self) {
        self.disconnect().await;
        self.settings = AppSettings::default();
        self.subscriptions.clear();
        self.routing_profiles = vec![RoutingProfile::default()];
        self.editing_routing_id = self.routing_profiles.first().map(|p| p.id);
        self.selected_rule_id = None;
        self.active_auto = None;
        self.collapsed_subs.clear();
        self.node_pings.clear();
        self.node_speeds.clear();
        self.dark_mode = true;
        let _ = self.store.save_settings(&self.settings);
        let _ = self.store.save_subscriptions(&self.subscriptions);
        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        let accent = self.settings.accent_color.to_index();
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let theme = win.global::<crate::Theme>();
            theme.set_dark_mode(true);
            theme.set_accent_idx(accent);
        });
        self.refresh_accent_visuals();
        self.sync_full_ui();
        self.sync_routing_ui();
        self.sync_settings_ui();
        self.sync_extras_ui();
        self.refresh_raw_preview();
        self.set_settings_notice("Factory reset complete");
    }

    fn handle_export_backup(&self) {
        let backup = TwineBackupV1::new(
            self.settings.clone(),
            self.subscriptions.clone(),
            self.routing_profiles.clone(),
        );
        let Ok(json) = backup.to_json_pretty() else {
            self.set_backup_status("Failed to serialize backup");
            return;
        };
        let dir = documents_dir();
        let path = dir.join("twine-backup.json");
        match fs::write(&path, json) {
            Ok(()) => self.set_backup_status(&format!("Exported to {}", path.display())),
            Err(err) => self.set_backup_status(&format!("Export failed: {err}")),
        }
    }

    async fn handle_import_backup(&mut self) {
        let dir = documents_dir();
        let path = dir.join("twine-backup.json");
        let raw = match read_bounded_utf8_file(&path, 16 * 1024 * 1024) {
            Ok(s) => s,
            Err(err) => {
                self.set_backup_status(&err);
                return;
            }
        };
        match TwineBackupV1::from_json(&raw) {
            Ok(b) => {
                let kept_autostart = self.settings.autostart_enabled;
                let kept_deep_links = self.settings.deep_links_enabled;
                let kept_hotkey = self.settings.global_hotkey_enabled;
                self.settings = b.settings;
                self.settings.autostart_enabled = kept_autostart;
                self.settings.deep_links_enabled = kept_deep_links;
                self.settings.global_hotkey_enabled = kept_hotkey;
                self.subscriptions = b.subscriptions;
                if !b.routing_profiles.is_empty() {
                    self.routing_profiles = b.routing_profiles;
                }
                self.editing_routing_id = self
                    .settings
                    .active_routing_profile_id
                    .filter(|id| self.routing_profiles.iter().any(|p| p.id == *id))
                    .or_else(|| self.routing_profiles.first().map(|p| p.id));
                self.selected_rule_id = None;
                self.active_auto = None;
                self.collapsed_subs.clear();
                self.node_pings.clear();
                self.node_speeds.clear();
                self.probing_subs.clear();
                self.speed_testing_subs.clear();
                self.sub_progress.clear();
                if let Some(dark) = self.settings.theme_dark {
                    self.dark_mode = dark;
                }
                let dark_now = self.dark_mode;
                let accent = self.settings.accent_color.to_index();
                let _ = self.ui.upgrade_in_event_loop(move |win| {
                    let theme = win.global::<crate::Theme>();
                    theme.set_dark_mode(dark_now);
                    theme.set_accent_idx(accent);
                });
                let _ = self.store.save_settings(&self.settings);
                let _ = self.store.save_subscriptions(&self.subscriptions);
                let _ = self.store.save_routing_profiles(&self.routing_profiles);
                self.refresh_accent_visuals();
                self.sync_full_ui();
                self.sync_routing_ui();
                self.sync_settings_ui();
                self.sync_extras_ui();
                self.refresh_raw_preview();
                self.set_backup_status("Backup restored successfully");
                if self.active_node().is_none() {
                    if self.is_connected() {
                        self.disconnect().await;
                    }
                } else {
                    self.reconnect_if_running().await;
                }
            }
            Err(err) => self.set_backup_status(&err),
        }
    }

    async fn handle_check_updates(&self) {
        let current = env!("CARGO_PKG_VERSION");
        if GITHUB_RELEASE_REPO.contains('<') || GITHUB_RELEASE_REPO.contains('>') {
            let _ = self.ui.upgrade_in_event_loop(move |win| {
                let data = win.global::<AppData>();
                data.set_update_status(
                    format!("Update repository not configured (v{current})").into(),
                );
                data.set_update_available_url("".into());
            });
            return;
        }
        let _ = self.ui.upgrade_in_event_loop(|win| {
            win.global::<AppData>()
                .set_update_status("Checking GitHub releases...".into());
        });
        let res = check_for_updates(GITHUB_RELEASE_REPO, current).await;
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            match res {
                Ok(info) if info.update_available => {
                    data.set_update_status(
                        format!(
                            "Update available: {} (current v{current})",
                            info.latest_version
                        )
                        .into(),
                    );
                    data.set_update_available_url(info.release_url.into());
                }
                Ok(_) => {
                    data.set_update_status(format!("Up to date (v{current})").into());
                    data.set_update_available_url("".into());
                }
                Err(err) => {
                    data.set_update_status(format!("Check failed: {err}").into());
                }
            }
        });
    }

    fn handle_open_update_url(&self) {
        let _ = self.ui.upgrade_in_event_loop(|win| {
            let url = win
                .global::<AppData>()
                .get_update_available_url()
                .to_string();
            if !url.is_empty() {
                let _ = copy_text_to_clipboard(&url);
                win.global::<AppData>()
                    .set_update_status("Release URL copied to clipboard".into());
            }
        });
    }

    async fn handle_power_resume(&mut self) {
        if !self.is_connected() {
            return;
        }
        // Windows emits both `PBT_APMRESUMEAUTOMATIC` and `PBT_APMRESUMESUSPEND` on wake;
        // debounce them separately from `last_tunnel_transition` so a quick sleep still recovers.
        if self
            .last_power_resume
            .is_some_and(|t| t.elapsed() < Duration::from_secs(5))
        {
            return;
        }
        self.last_power_resume = Some(Instant::now());
        self.push_app_log("System resume detected — refreshing tunnel...");
        self.reconnect_if_running().await;
    }

    async fn handle_network_interface_changed(&mut self) {
        if !self.is_connected() {
            return;
        }
        // In TUN / Mixed mode, sing-box's `auto_detect_interface: true` handles physical NIC switches
        // seamlessly without tearing down Wintun (which would otherwise trigger a reconnect loop).
        if self.using_service
            || matches!(
                self.settings.inbound_mode,
                InboundMode::Tun | InboundMode::Mixed
            )
        {
            return;
        }
        if self
            .last_tunnel_transition
            .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
        {
            return;
        }
        self.push_app_log("Physical network interface change detected — refreshing proxy...");
        self.reconnect_if_running().await;
    }

    pub(super) fn sync_extras_ui(&self) {
        let autostart = self.settings.autostart_enabled;
        let start_min = self.settings.start_minimized;
        let auto_conn = self.settings.auto_connect_on_start;
        let deep_links = self.settings.deep_links_enabled;
        let kill_sw = self.settings.kill_switch_enabled;
        let hotkey = self.settings.global_hotkey_enabled;
        let dns_rem = SharedString::from(&self.settings.dns.remote_server);
        let dns_dir = SharedString::from(&self.settings.dns.direct_server);
        let dns_strat = match self.settings.dns.strategy {
            DnsStrategy::PreferIpv4 => 0,
            DnsStrategy::PreferIpv6 => 1,
            DnsStrategy::Ipv4Only => 2,
            DnsStrategy::Ipv6Only => 3,
        };
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_settings_autostart(autostart);
            data.set_settings_start_minimized(start_min);
            data.set_settings_auto_connect(auto_conn);
            data.set_settings_deep_links(deep_links);
            data.set_settings_kill_switch(kill_sw);
            data.set_settings_global_hotkey(hotkey);
            data.set_settings_dns_remote(dns_rem);
            data.set_settings_dns_direct(dns_dir);
            data.set_settings_dns_strategy_idx(dns_strat);
        });
    }

    fn set_backup_status(&self, msg: &str) {
        let m = SharedString::from(msg);
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<AppData>().set_backup_status(m);
        });
    }
}

fn read_bounded_utf8_file(path: &std::path::Path, max_bytes: u64) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|_| format!("File not found: {}", path.display()))?;
    if meta.len() > max_bytes {
        return Err(format!(
            "File exceeds maximum allowed size ({} MiB)",
            max_bytes / (1024 * 1024)
        ));
    }
    fs::read_to_string(path).map_err(|err| format!("Failed to read {}: {err}", path.display()))
}
