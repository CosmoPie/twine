//! Controller submodule: `ui_sync`.

use super::*;

impl Controller {
    pub(super) const fn accent_rgb(&self) -> (u8, u8, u8) {
        self.settings.accent_color.rgb(self.dark_mode)
    }

    pub(super) fn refresh_accent_visuals(&self) {
        let is_connected = self.is_connected();
        let dial_state = if is_connected {
            DialState::Connected
        } else {
            DialState::Disconnected
        };
        let tray_state = if is_connected {
            TrayIconState::from_inbound_connected(self.settings.inbound_mode)
        } else {
            TrayIconState::Disconnected
        };
        let dark = self.dark_mode;
        let accent_idx = self.settings.accent_color.to_index();
        let accent_rgb = self.accent_rgb();
        let status_kind = tray_state.to_status_kind();
        let tooltip = if is_connected {
            let name = self.active_node().map_or("Connected", |n| n.name.as_str());
            format!("Twine — {name}")
        } else {
            "Twine — Disconnected".to_owned()
        };
        self.win_tray
            .update(render_tray_icon_rgba(tray_state), tooltip);
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let scale = win.window().scale_factor().max(1.0);
            win.global::<AppData>()
                .set_dial_ticks(render_dial_ticks(dial_state, dark, accent_rgb, scale));
        });
        let _ = self.tray.upgrade_in_event_loop(move |tray| {
            let theme = tray.global::<crate::Theme>();
            theme.set_dark_mode(dark);
            theme.set_accent_idx(accent_idx);
            tray.set_status_kind(status_kind);
        });
    }

    pub(super) fn handle_accent_changed(&mut self, idx: i32) {
        let accent = AccentColor::from_index(idx);
        if self.settings.accent_color == accent {
            return;
        }
        self.settings.accent_color = accent;
        let _ = self.store.save_settings(&self.settings);
        self.refresh_accent_visuals();
        self.set_settings_notice("Accent color updated");
    }

    pub(super) fn handle_window_visibility(&self, visible: bool) {
        self.window_visible.store(visible, Ordering::Relaxed);
        if visible {
            self.sync_full_ui();
            push_logs_to_ui(&self.ui, &self.logs);
            push_connections_to_ui(
                &self.ui,
                &self.latest_connections,
                &self.connections_filter,
                &self.exe_icon_cache,
            );
        }
    }

    pub(super) fn set_timed_notice(&self, slot: usize, msg: String) {
        let gen_id = self.notice_gens[slot].fetch_add(1, Ordering::SeqCst) + 1;
        let is_error = msg.starts_with("Failed")
            || msg.starts_with("No QR")
            || msg.starts_with("Error")
            || msg.starts_with("Invalid")
            || msg.starts_with("Check")
            || msg.starts_with("Copy failed")
            || msg.starts_with("QR read failed")
            || msg.starts_with("Screen scan failed");
        let ttl = if is_error {
            Duration::from_millis(5500)
        } else {
            Duration::from_millis(3200)
        };
        if !msg.trim().is_empty() {
            self.show_toast(if is_error { 3 } else { 0 }, msg.clone());
        }

        let ui_set = self.ui.clone();
        let _ = ui_set.upgrade_in_event_loop(move |win| {
            apply_notice_slot(&win, slot, &msg);
        });

        let gens = Arc::clone(&self.notice_gens);
        let ui_clear = self.ui.clone();
        tokio::spawn(async move {
            tokio::time::sleep(ttl).await;
            if gens[slot].load(Ordering::SeqCst) == gen_id {
                let _ = ui_clear.upgrade_in_event_loop(move |win| {
                    apply_notice_slot(&win, slot, "");
                });
            }
        });
    }

    pub(super) async fn handle_activity_command(&mut self, cmd: UiCommand) {
        match cmd {
            UiCommand::ClearLogs => {
                if let Ok(mut buf) = self.logs.lock() {
                    buf.clear();
                }
                push_logs_to_ui(&self.ui, &self.logs);
                self.set_diag_status("Logs cleared");
            }
            UiCommand::SetLogsSourceFilter(idx) => {
                self.logs_source_filter = idx;
                let _ = self.ui.upgrade_in_event_loop(move |win| {
                    win.global::<AppData>().set_logs_source_filter(idx);
                });
                push_logs_to_ui(&self.ui, &self.logs);
            }
            UiCommand::CopyAllLogs => self.handle_copy_all_logs(),
            UiCommand::CopyConnectionText(text) => self.handle_copy_connection_text(&text),
            UiCommand::SaveDiagnostics => self.handle_save_diagnostics().await,
            _ => {}
        }
    }

    pub(super) fn set_diag_status(&self, msg: impl Into<String>) {
        self.set_timed_notice(3, msg.into());
    }

    pub(super) fn handle_copy_all_logs(&self) {
        let text = collect_filtered_log_text(&self.logs, self.logs_source_filter);
        if text.is_empty() {
            self.set_diag_status("No logs to copy");
            return;
        }
        match copy_text_to_clipboard(&text) {
            Ok(()) => self.set_diag_status("Copied all logs to clipboard"),
            Err(err) => self.set_diag_status(format!("Copy failed: {err}")),
        }
    }

    pub(super) fn handle_copy_connection_text(&self, text: &str) {
        match copy_text_to_clipboard(text) {
            Ok(()) => self.set_diag_status("Copied connection details"),
            Err(err) => self.set_diag_status(format!("Copy failed: {err}")),
        }
    }

    pub(super) async fn handle_save_diagnostics(&self) {
        let data_dir = self.data_dir.clone();
        let cores_dir = self.cores_dir.clone();
        let trace_report = tokio::task::spawn_blocking(move || {
            scan_network_traces(&data_dir, cores_dir.as_deref())
        })
        .await
        .unwrap_or_default();

        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let path = documents_dir().join(format!("Twine-Diagnostics-{ts}.txt"));
        let report = self.build_diagnostics_report(&trace_report);

        match tokio::task::spawn_blocking(move || std::fs::write(&path, report).map(|()| path))
            .await
        {
            Ok(Ok(saved_path)) => {
                self.set_diag_status(format!("Saved diagnostics: {}", saved_path.display()));
            }
            Ok(Err(err)) => {
                self.set_diag_status(format!("Failed to save diagnostics: {err}"));
            }
            Err(err) => {
                self.set_diag_status(format!("Diagnostics task failed: {err}"));
            }
        }
    }

    pub(super) fn build_diagnostics_report(&self, trace_report: &twine_win::TraceReport) -> String {
        let mut report = String::new();
        let _ = writeln!(
            report,
            "Twine Diagnostics Report (sanitized — no URLs, keys, or passwords)"
        );
        let _ = writeln!(
            report,
            "================================================================="
        );
        let _ = writeln!(
            report,
            "Versions: sing-box {} | Xray {}",
            twine_win::SING_BOX_VERSION,
            twine_win::XRAY_CORE_VERSION
        );
        let _ = writeln!(
            report,
            "State: connected={} | engine={} | service_running={}",
            self.is_connected(),
            self.active_engine_label,
            self.service_running
        );
        let _ = writeln!(
            report,
            "Modes: core={:?} | inbound={:?} | traffic={:?} | tun_dns={:?}",
            self.settings.core_mode,
            self.settings.inbound_mode,
            self.settings.proxy_mode,
            self.settings.dns.tun_dns_mode
        );
        let _ = writeln!(
            report,
            "Obfuscation: fragment={} (packets={}, len={}, intv={}, split={}) | noise={} (type={}, pkt={}, delay={}, apply={})",
            self.settings.fragment.enabled,
            self.settings.fragment.packets,
            self.settings.fragment.length,
            self.settings.fragment.interval,
            self.settings.fragment.max_split,
            self.settings.noise.enabled,
            self.settings.noise.noise_type,
            self.settings.noise.packet,
            self.settings.noise.delay,
            self.settings.noise.apply_to
        );
        let active_profile = self.effective_routing_profile();
        let _ = writeln!(
            report,
            "Active routing profile: {} (rules={}, presets={:?}, final={:?}, local_rule_sets={})",
            active_profile.name,
            active_profile.rules.len(),
            active_profile.presets,
            active_profile.final_action,
            active_profile.rule_sets.len()
        );
        let _ = writeln!(report, "\n--- Network Trace Scan ---");
        if trace_report.cleanable.is_empty() {
            let _ = writeln!(report, "Clean (no leftover Twine or proxy traces)");
        } else {
            for item in &trace_report.cleanable {
                let _ = writeln!(report, "- {}", sanitize_diagnostics_line(item));
            }
        }
        for note in &trace_report.external_notes {
            let _ = writeln!(report, "Note: {}", sanitize_diagnostics_line(note));
        }
        let _ = writeln!(report, "\n--- Active Connections Summary ---");
        if let Ok(conns) = self.latest_connections.lock() {
            let _ = writeln!(report, "Count: {}", conns.len());
            for c in conns.iter().take(100) {
                let proc_name = if c.process.is_empty() {
                    "-"
                } else {
                    c.process.as_str()
                };
                let _ = writeln!(
                    report,
                    "- {proc_name} | {} {}:{} | rule={} | outbound={}",
                    c.network, c.host, c.port, c.rule, c.outbound
                );
            }
        }
        let _ = writeln!(report, "\n--- Recent RAM Logs (up to 400 lines) ---");
        for line in collect_filtered_log_text(&self.logs, 0).lines() {
            let _ = writeln!(report, "{}", sanitize_diagnostics_line(line));
        }
        report
    }

    pub(super) fn push_app_log(&self, msg: impl Into<String>) {
        if let Ok(mut buf) = self.logs.lock() {
            buf.push(LogSource::App, msg);
        }
        if let Ok(mut last) = self.last_log_push.lock() {
            *last = Instant::now();
        }
    }

    pub(super) fn set_error_banner(&self, msg: impl Into<String>) {
        let owned = msg.into();
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<AppData>().set_error_banner(owned.into());
        });
    }

    pub(super) fn set_settings_notice(&self, msg: &str) {
        self.set_timed_notice(0, msg.to_owned());
    }

    pub(super) fn sync_settings_ui(&self) {
        let port = self.settings.mixed_port.to_string();
        let minimize = self.settings.minimize_to_tray;
        let ua = self
            .settings
            .subscription_user_agent
            .clone()
            .unwrap_or_default();
        let send_hwid = self.settings.send_hwid;
        let sort_order = match self.settings.server_sort_order {
            ServerSortOrder::Default => 0,
            ServerSortOrder::Name => 1,
            ServerSortOrder::Ping => 2,
            ServerSortOrder::Speed => 3,
        };
        let sub_auto_update = self.settings.sub_auto_update_on_start;
        let sub_auto_ping = self.settings.sub_auto_ping_on_start;
        let sub_interval_idx = global_interval_to_idx(self.settings.sub_auto_update_interval_hours);
        let sub_timeout = self.settings.sub_timeout_secs.to_string();
        let ping_type_idx = ping_type_to_idx(self.settings.ping_type);
        let ping_mode_idx = ping_mode_to_idx(self.settings.proxy_ping_mode);
        let ping_url = self.settings.ping_url.clone();
        let ping_conc = self.settings.ping_concurrency.to_string();
        let speed_provider_idx = speed_provider_to_idx(self.settings.speed_test_provider);
        let speed_with_ping = self.settings.speed_test_with_ping;
        let frag = self.settings.fragment.clone();
        let noise = self.settings.noise.clone();
        let frag_packets_idx = match frag.packets.as_str() {
            "tlshello" => 1,
            "1-2" => 2,
            "1-5" => 3,
            _ => 0,
        };
        let noise_type_idx = match noise.noise_type.as_str() {
            "str" => 1,
            "base64" => 2,
            "hex" => 3,
            _ => 0,
        };
        let noise_apply_idx = match noise.apply_to.as_str() {
            "ipv4" => 1,
            "ipv6" => 2,
            _ => 0,
        };
        let mut ordered_subs: Vec<&Subscription> = self.subscriptions.iter().collect();
        ordered_subs.sort_by_key(|s| !s.pinned);
        let subs: Vec<SubEditItem> = ordered_subs
            .into_iter()
            .map(|s| self.build_sub_edit_item(s))
            .collect();

        let high_refresh = self.settings.high_refresh_rate;
        let show_sparkline = self.settings.show_traffic_sparkline;
        let show_exit_ip = self.settings.show_exit_ip_pill;
        let theme_mode_idx = self.theme_mode.to_index();
        let window_mat_idx = self.settings.window_material.to_index();
        let global_auto_groups = self.build_global_auto_group_rows();
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let th = win.global::<crate::Theme>();
            th.set_theme_mode(theme_mode_idx);
            th.set_dark_mode(theme_mode_idx != 2);
            th.set_window_material(window_mat_idx);
            let data = win.global::<AppData>();
            data.set_settings_high_refresh_rate(high_refresh);
            data.set_settings_show_traffic_sparkline(show_sparkline);
            data.set_settings_show_exit_ip_pill(show_exit_ip);
            data.set_global_auto_groups(ModelRc::new(VecModel::from(global_auto_groups)));
            data.set_settings_mixed_port(port.into());
            data.set_settings_minimize_to_tray(minimize);
            data.set_settings_custom_ua(ua.into());
            data.set_settings_send_hwid(send_hwid);
            data.set_settings_sort_order(sort_order);
            data.set_settings_sub_auto_update(sub_auto_update);
            data.set_settings_sub_auto_ping(sub_auto_ping);
            data.set_settings_sub_interval_idx(sub_interval_idx);
            data.set_settings_sub_timeout(sub_timeout.into());
            data.set_settings_ping_type_idx(ping_type_idx);
            data.set_settings_ping_mode_idx(ping_mode_idx);
            data.set_settings_ping_url(ping_url.into());
            data.set_settings_ping_concurrency(ping_conc.into());
            data.set_settings_speed_provider_idx(speed_provider_idx);
            data.set_settings_speed_with_ping(speed_with_ping);
            data.set_settings_frag_enabled(frag.enabled);
            data.set_settings_frag_packets_idx(frag_packets_idx);
            data.set_settings_frag_length(frag.length.into());
            data.set_settings_frag_interval(frag.interval.into());
            data.set_settings_frag_max_split(frag.max_split.into());
            data.set_settings_noise_enabled(noise.enabled);
            data.set_settings_noise_type_idx(noise_type_idx);
            data.set_settings_noise_packet(noise.packet.into());
            data.set_settings_noise_delay(noise.delay.into());
            data.set_settings_noise_apply_idx(noise_apply_idx);
            data.set_settings_subs(ModelRc::new(VecModel::from(subs)));
        });
    }

    pub(super) fn sync_service_ui(&self) {
        let running = self.service_running;
        let text = if running {
            "Ready".to_owned()
        } else {
            "Sets up automatically when connecting in TUN mode".to_owned()
        };
        let inbound_mode = match self.settings.inbound_mode {
            InboundMode::SystemProxy => 0,
            InboundMode::Tun => 1,
            InboundMode::Mixed => 2,
        };
        let tun_dns_mode = i32::from(self.settings.dns.tun_dns_mode == TunDnsMode::FakeIp);

        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_service_running(running);
            data.set_service_status_text(text.into());
            data.set_inbound_mode(inbound_mode);
            data.set_tun_dns_mode(tun_dns_mode);
        });
    }

    pub(super) fn sync_full_ui(&self) {
        let is_connected = self.is_connected();
        let state_label = if is_connected {
            "Connected".to_owned()
        } else {
            "Disconnected".to_owned()
        };
        let engine_label = self.active_engine_label.clone();

        let (active_id, active_name, active_code, active_badge, active_server, active_auto_kind) =
            self.resolve_active_display();

        let proxy_mode = match self.settings.proxy_mode {
            ProxyMode::Rule => 0,
            ProxyMode::Global => 1,
            ProxyMode::Direct => 2,
        };
        let core_mode = match self.settings.core_mode {
            CoreMode::Auto => 0,
            CoreMode::SingBox => 1,
            CoreMode::Xray => 2,
        };

        let sub_summary = self.build_subscription_summary();
        let all_nodes = self.all_nodes();
        let node_items = self.build_node_items(&all_nodes, active_id);
        let favorite_items = self.build_favorite_node_rows(active_id);
        let favorites_collapsed = self.favorites_collapsed;
        let sub_groups = self.build_sub_groups(active_id);

        self.sync_tray_ui(
            &all_nodes,
            active_id,
            &active_name,
            is_connected,
            proxy_mode,
        );

        let dial_state = if is_connected {
            DialState::Connected
        } else {
            DialState::Disconnected
        };
        let active_node_speed = active_id
            .and_then(|id| self.node_speeds.get(&id).copied())
            .map_or_else(String::new, format_speed_result);
        let dark = self.dark_mode;
        let accent_rgb = self.accent_rgb();
        let active_code_for_flag = active_code.clone();
        let global_auto_enabled = self.settings.global_auto_select.enabled;
        let global_auto_rows_data = self.build_global_auto_btn_rows();
        let global_auto_groups_data = self.build_global_auto_group_rows();

        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let scale = win.window().scale_factor().max(1.0);
            let slint_nodes = build_slint_node_items(node_items);
            let slint_favorites = build_slint_node_items(favorite_items);
            let slint_groups = build_slint_sub_groups(sub_groups);
            let slint_global_rows = build_slint_auto_rows(global_auto_rows_data);
            let data = win.global::<AppData>();
            data.set_favorites_collapsed(favorites_collapsed);
            sync_nodes_model_in_place(&data.get_favorite_nodes(), slint_favorites, |m| {
                data.set_favorite_nodes(m);
            });
            data.set_dial_ticks(render_dial_ticks(dial_state, dark, accent_rgb, scale));
            data.set_is_connected(is_connected);
            data.set_connection_state(state_label.into());
            data.set_active_engine(engine_label.into());
            data.set_active_node_name(active_name.into());
            data.set_active_node_code(active_code.into());
            data.set_active_node_flag(render_country_flag(&active_code_for_flag));
            data.set_active_auto_icon(active_auto_kind);
            data.set_active_node_badge(active_badge.into());
            data.set_active_node_speed(active_node_speed.into());
            data.set_active_node_server(active_server.into());
            data.set_global_auto_enabled(global_auto_enabled);
            data.set_global_auto_rows(ModelRc::new(VecModel::from(slint_global_rows)));
            data.set_global_auto_groups(ModelRc::new(VecModel::from(global_auto_groups_data)));
            data.set_proxy_mode(proxy_mode);
            data.set_core_mode(core_mode);
            data.set_has_remote_sub(sub_summary.has_remote);
            data.set_sub_title(sub_summary.title.into());
            data.set_sub_meta_line(sub_summary.meta_line.into());
            data.set_sub_quota(sub_summary.quota.into());
            data.set_sub_quota_ratio(sub_summary.quota_ratio);
            data.set_sub_expire(sub_summary.expire.into());
            data.set_sub_announce(sub_summary.announce.into());
            data.set_sub_info_notices(ModelRc::new(VecModel::from(sub_summary.notices)));
            sync_nodes_model_in_place(&data.get_nodes(), slint_nodes, |m| data.set_nodes(m));
            sync_sub_groups_in_place(&data.get_sub_groups(), slint_groups, |m| {
                data.set_sub_groups(m);
            });
            if !is_connected {
                data.set_up_speed("0 B/s".into());
                data.set_down_speed("0 B/s".into());
                data.set_total_up("0 B".into());
                data.set_total_down("0 B".into());
                data.set_session_timer("00:00:00".into());
                data.set_traffic_bars(ModelRc::new(VecModel::from(Vec::new())));
                data.set_exit_ip_checking(false);
                data.set_exit_ip_address("".into());
                data.set_exit_ip_country_code("".into());
                data.set_exit_ip_location("".into());
                data.set_exit_ip_latency("".into());
                data.set_exit_ip_error("".into());
            }
        });
    }

    #[allow(clippy::cast_precision_loss)]
    pub(super) fn build_subscription_summary(&self) -> SubSummary {
        let primary = self
            .subscriptions
            .iter()
            .find(|s| s.url.is_some())
            .or_else(|| self.subscriptions.first());
        let has_remote = self.subscriptions.iter().any(|s| s.url.is_some());

        let Some(sub) = primary else {
            return SubSummary::default();
        };

        let title = sub
            .custom_name
            .clone()
            .or_else(|| sub.meta.title.clone())
            .unwrap_or_else(|| sub.name.clone());
        let meta_line = match sub.meta.update_interval_hours {
            Some(h) => format!("Auto-update · {h}h"),
            None => String::new(),
        };

        let (quota, quota_ratio, expire) = sub.meta.userinfo.map_or_else(
            || (String::new(), 0.0_f32, String::new()),
            |u| {
                let q = if u.total_bytes > 0 {
                    format!(
                        "{} / {}",
                        format_bytes(u.used_bytes()),
                        format_bytes(u.total_bytes)
                    )
                } else {
                    format!("{} / ∞", format_bytes(u.used_bytes()))
                };
                let ratio = if u.total_bytes > 0 {
                    (u.used_bytes() as f32 / u.total_bytes as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let exp = u
                    .expire_unix
                    .map(|ts| format!("Exp: {}", format_unix_date(ts)))
                    .unwrap_or_default();
                (q, ratio, exp)
            },
        );

        let notices = self
            .subscriptions
            .iter()
            .flat_map(|s| s.meta.info_notices.iter())
            .cloned()
            .map(SharedString::from)
            .collect();

        SubSummary {
            has_remote,
            title,
            meta_line,
            quota,
            quota_ratio,
            expire,
            announce: sub.meta.announce.clone().unwrap_or_default(),
            notices,
        }
    }

    pub(super) fn sort_matching_nodes(&self, order: ServerSortOrder, matching: &mut [&Node]) {
        match order {
            ServerSortOrder::Default => {}
            ServerSortOrder::Name => {
                matching.sort_by_key(|n| n.name.to_ascii_lowercase());
            }
            ServerSortOrder::Ping => {
                matching.sort_by_key(|n| match self.node_pings.get(&n.id) {
                    Some(PingStatus::Measured(ms)) => (0_u8, *ms),
                    _ => (1_u8, u32::MAX),
                });
            }
            ServerSortOrder::Speed => {
                matching.sort_by(|a, b| {
                    let da = self.node_speeds.get(&a.id).and_then(|s| s.download_mbps);
                    let db = self.node_speeds.get(&b.id).and_then(|s| s.download_mbps);
                    match (da, db) {
                        (Some(sa), Some(sb)) => sb.total_cmp(&sa),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => std::cmp::Ordering::Equal,
                    }
                });
            }
        }
    }

    pub(super) fn build_sub_groups(&self, active_id: Option<Uuid>) -> Vec<SubGroupData> {
        let needle = self.nodes_filter.trim().to_ascii_lowercase();
        let mut ordered: Vec<&Subscription> = self.subscriptions.iter().collect();
        ordered.sort_by_key(|s| !s.pinned);
        ordered
            .into_iter()
            .filter_map(|sub| self.build_single_sub_group(sub, active_id, &needle))
            .collect()
    }

    pub(super) fn build_single_sub_group(
        &self,
        sub: &Subscription,
        active_id: Option<Uuid>,
        needle: &str,
    ) -> Option<SubGroupData> {
        let mut matching: Vec<&Node> = sub
            .nodes
            .iter()
            .filter(|n| {
                !sub.is_node_archived(n)
                    && (needle.is_empty()
                        || n.name.to_ascii_lowercase().contains(needle)
                        || n.server.to_ascii_lowercase().contains(needle)
                        || format_happ_badge(n).to_ascii_lowercase().contains(needle))
            })
            .collect();
        self.sort_matching_nodes(sub.sort_order, &mut matching);
        let auto_buttons = self.build_sub_auto_rows(sub, needle);
        if !needle.is_empty() && matching.is_empty() && auto_buttons.is_empty() {
            return None;
        }
        let title = sub
            .custom_name
            .clone()
            .or_else(|| sub.meta.title.clone())
            .unwrap_or_else(|| sub.name.clone());
        let activity = if self.refreshing_subs.contains(&sub.id) {
            SubActivity::Refreshing
        } else if self.speed_testing_subs.contains(&sub.id) {
            SubActivity::SpeedTesting
        } else if self.probing_subs.contains(&sub.id) {
            SubActivity::Probing
        } else {
            SubActivity::Idle
        };
        let progress_pair = self.sub_progress.get(&sub.id).copied();
        #[allow(clippy::cast_precision_loss)]
        let activity_progress = match (activity, progress_pair) {
            (SubActivity::Probing | SubActivity::SpeedTesting, Some((done, tot))) if tot > 0 => {
                (done as f32 / tot as f32).clamp(0.0, 1.0)
            }
            _ => -1.0,
        };
        let meta_line = format_sub_meta_line(sub, activity, progress_pair);
        let (quota, quota_ratio, quota_unlimited, expire) = format_sub_userinfo(sub);
        let nodes = self.build_node_items(&matching, active_id);
        let collapsed = needle.is_empty() && self.collapsed_subs.contains(&sub.id);
        Some(SubGroupData {
            id: sub.id.to_string(),
            title,
            meta_line,
            quota,
            quota_ratio,
            quota_unlimited,
            expire,
            source: if sub.url.is_some() {
                SubSource::Remote
            } else {
                SubSource::Local
            },
            activity,
            activity_progress,
            auto_buttons,
            collapsed,
            pinned: sub.pinned,
            notices: sub.meta.info_notices.clone(),
            nodes,
        })
    }

    pub(super) fn build_node_items(
        &self,
        all_nodes: &[&Node],
        active_id: Option<Uuid>,
    ) -> Vec<NodeRowData> {
        let needle = self.nodes_filter.trim().to_ascii_lowercase();
        all_nodes
            .iter()
            .filter(|n| {
                needle.is_empty()
                    || n.name.to_ascii_lowercase().contains(&needle)
                    || n.server.to_ascii_lowercase().contains(&needle)
                    || format_happ_badge(n).to_ascii_lowercase().contains(&needle)
            })
            .map(|n| {
                let status = self
                    .node_pings
                    .get(&n.id)
                    .copied()
                    .unwrap_or(PingStatus::Untested);
                let (ping_text, ping_tier) = status.display();
                let speed_text = self
                    .node_speeds
                    .get(&n.id)
                    .copied()
                    .map_or_else(String::new, format_speed_result);
                let (clean_name, country_code) = split_flag_code(&n.name);
                let (sub_id_str, is_fav) = self
                    .subscriptions
                    .iter()
                    .find(|s| s.nodes.iter().any(|sn| sn.id == n.id))
                    .map_or((String::new(), false), |s| {
                        (s.id.to_string(), s.is_node_favorite(n))
                    });
                NodeRowData {
                    id: n.id.to_string(),
                    sub_id: sub_id_str,
                    name: clean_name,
                    country_code: country_code.unwrap_or_default(),
                    server: format!("{}:{}", n.server, n.port),
                    badge: format_happ_badge(n),
                    is_tandem: n.requires_xray(),
                    selected: active_id == Some(n.id),
                    favorite: is_fav,
                    ping_text,
                    ping_tier,
                    speed_text,
                }
            })
            .collect()
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn sync_tray_ui(
        &self,
        all_nodes: &[&Node],
        active_id: Option<Uuid>,
        active_name: &str,
        is_connected: bool,
        proxy_mode: i32,
    ) {
        let archived_ids: std::collections::HashSet<Uuid> = self
            .subscriptions
            .iter()
            .flat_map(|s| {
                s.nodes
                    .iter()
                    .filter(|n| s.is_node_archived(n))
                    .map(|n| n.id)
            })
            .collect();
        let non_archived: Vec<&Node> = all_nodes
            .iter()
            .copied()
            .filter(|n| !archived_ids.contains(&n.id))
            .collect();
        let total_servers = non_archived.len();
        let query = self.tray_filter.trim().to_lowercase();

        let tray_nodes_data: Vec<(String, String, String, i32, String, bool)> = non_archived
            .into_iter()
            .filter(|n| {
                if query.is_empty() {
                    return true;
                }
                let (clean, cc) = split_flag_code(&n.name);
                clean.to_lowercase().contains(&query)
                    || n.name.to_lowercase().contains(&query)
                    || cc.is_some_and(|c| c.to_lowercase().contains(&query))
            })
            .map(|n| {
                let (clean_name, country_code) = split_flag_code(&n.name);
                let status = self
                    .node_pings
                    .get(&n.id)
                    .copied()
                    .unwrap_or(PingStatus::Untested);
                let (ping_text, ping_tier) = status.display();
                (
                    n.id.to_string(),
                    clean_name,
                    ping_text,
                    ping_tier,
                    country_code.unwrap_or_default(),
                    self.active_auto.is_none() && active_id == Some(n.id),
                )
            })
            .collect();

        // Global auto-select buttons at the very top of the Servers list when enabled.
        let tray_auto_data: Vec<(String, String, String, i32, bool)> =
            if self.settings.global_auto_select.enabled {
                self.settings
                    .global_auto_select
                    .groups
                    .iter()
                    .filter(|g| {
                        g.enabled && (query.is_empty() || g.name.to_lowercase().contains(&query))
                    })
                    .map(|g| {
                        let count = self.global_group_members(g).len();
                        (
                            format_auto_id_global(g.id),
                            g.name.clone(),
                            format!("{count} srv"),
                            g.icon.to_index(),
                            self.active_auto == Some(AutoSelectTarget::Global(g.id)),
                        )
                    })
                    .collect()
            } else {
                Vec::new()
            };

        let active_prof = self.routing_profiles.get(self.active_routing_index());
        let active_prof_id = active_prof.map(|p| p.id);
        let active_prof_name = active_prof.map_or_else(|| "Default".to_owned(), |p| p.name.clone());
        let tray_profiles: Vec<TrayProfileItem> = self
            .routing_profiles
            .iter()
            .map(|p| TrayProfileItem {
                id: SharedString::from(p.id.to_string()),
                name: SharedString::from(&p.name),
                active: Some(p.id) == active_prof_id,
            })
            .collect();

        let mode_label = match self.settings.inbound_mode {
            InboundMode::SystemProxy => "Proxy",
            InboundMode::Tun => "TUN",
            InboundMode::Mixed => "Mixed",
        };
        let mode_badge = if is_connected {
            mode_label.to_owned()
        } else {
            String::new()
        };
        let tray_status = if is_connected {
            active_name.to_owned()
        } else {
            "Disconnected".to_owned()
        };
        let tray_tooltip = if is_connected {
            format!("Twine — {mode_label} · {active_name}")
        } else {
            "Twine — Disconnected".to_owned()
        };
        let tray_icon_state = if is_connected {
            TrayIconState::from_inbound_connected(self.settings.inbound_mode)
        } else {
            TrayIconState::Disconnected
        };
        let status_kind = tray_icon_state.to_status_kind();

        self.win_tray
            .update(render_tray_icon_rgba(tray_icon_state), tray_tooltip);

        let _ = self.tray.upgrade_in_event_loop(move |tray| {
            let nodes: Vec<TrayNodeItem> = tray_nodes_data
                .into_iter()
                .map(
                    |(id, label, ping_text, ping_tier, cc, selected)| TrayNodeItem {
                        id: SharedString::from(id),
                        label: SharedString::from(label),
                        ping_text: SharedString::from(ping_text),
                        ping_tier,
                        has_flag: !cc.is_empty(),
                        flag: if cc.is_empty() {
                            Image::default()
                        } else {
                            render_country_flag(&cc)
                        },
                        icon_idx: -1,
                        selected,
                    },
                )
                .collect();
            let auto_nodes: Vec<TrayNodeItem> = tray_auto_data
                .into_iter()
                .map(|(id, label, count_text, icon_idx, selected)| TrayNodeItem {
                    id: SharedString::from(id),
                    label: SharedString::from(label),
                    ping_text: SharedString::from(count_text),
                    ping_tier: 0,
                    flag: Image::default(),
                    has_flag: false,
                    icon_idx,
                    selected,
                })
                .collect();
            tray.set_status_text(tray_status.into());
            tray.set_mode_badge(mode_badge.into());
            if !is_connected {
                tray.set_speed_line("".into());
            }
            tray.set_status_kind(status_kind);
            tray.set_is_connected(is_connected);
            tray.set_is_busy(false);
            tray.set_is_connecting(false);
            tray.set_is_cancelling(false);
            tray.set_proxy_mode(proxy_mode);
            tray.set_total_servers(i32::try_from(total_servers).unwrap_or(0));
            tray.set_active_profile_name(active_prof_name.into());
            tray.set_auto_nodes(ModelRc::new(VecModel::from(auto_nodes)));
            tray.set_nodes(ModelRc::new(VecModel::from(nodes)));
            tray.set_profiles(ModelRc::new(VecModel::from(tray_profiles)));
        });
    }
}

/// Redacts embedded URLs (keeping scheme + host only), `Bearer` tokens, `token=`/`password=`/`secret=`
/// query values, and UUIDs before writing diagnostics reports to disk.
fn sanitize_diagnostics_line(line: &str) -> String {
    let mut words = Vec::new();
    for token in line.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("ws://")
            || lower.starts_with("wss://")
            || lower.starts_with("vless://")
            || lower.starts_with("vmess://")
            || lower.starts_with("trojan://")
            || lower.starts_with("ss://")
            || lower.starts_with("hysteria2://")
            || lower.starts_with("hy2://")
            || lower.starts_with("tuic://")
            || lower.starts_with("wireguard://")
        {
            let stripped = token.trim_matches(|c| matches!(c, '(' | ')' | '"' | '\'' | ',' | ';'));
            if let Some((scheme, rest)) = stripped.split_once("://") {
                let authority = rest.split(['/', '?', '#']).next().unwrap_or("<redacted>");
                let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
                words.push(format!("{scheme}://{host}/<REDACTED>"));
            } else {
                words.push("<REDACTED_URL>".to_owned());
            }
        } else if lower.contains("token=")
            || lower.contains("secret=")
            || lower.contains("password=")
            || lower.contains("private_key")
        {
            words.push("<REDACTED_SECRET>".to_owned());
        } else if uuid::Uuid::parse_str(
            token.trim_matches(|c| matches!(c, '(' | ')' | '"' | '\'' | ',' | ';' | '[' | ']')),
        )
        .is_ok()
        {
            words.push("<REDACTED_UUID>".to_owned());
        } else {
            words.push(token.to_owned());
        }
    }
    let joined = words.join(" ");
    if let Some(idx) = joined.to_ascii_lowercase().find("bearer ") {
        let end = joined[idx + 7..]
            .find(char::is_whitespace)
            .map_or(joined.len(), |off| idx + 7 + off);
        let mut out = String::with_capacity(joined.len());
        out.push_str(&joined[..idx + 7]);
        out.push_str("<REDACTED>");
        out.push_str(&joined[end..]);
        out
    } else {
        joined
    }
}
