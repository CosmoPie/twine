//! Controller submodule: `connect`.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceReadyOutcome {
    Ready,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StartOutcome {
    Started,
    Failed,
    Cancelled,
}

fn should_clear_twine_sysproxy_before_tun(inbound_mode: InboundMode) -> bool {
    matches!(inbound_mode, InboundMode::Tun)
}

fn format_service_readiness_error(
    service_running: bool,
    found_proto: Option<u32>,
    expected_proto: u32,
) -> String {
    if service_running && found_proto != Some(expected_proto) {
        let found = found_proto.map_or_else(|| "unknown".to_owned(), |v| v.to_string());
        format!(
            "TwineService protocol mismatch (running v{found}, expected v{expected_proto}). Rebuild and reinstall twine-svc.exe."
        )
    } else {
        "TUN service did not respond in time. Try connecting again.".to_owned()
    }
}

impl Controller {
    pub(super) fn handle_set_high_refresh_rate(&mut self, enabled: bool) {
        if self.settings.high_refresh_rate == enabled {
            return;
        }
        self.settings.high_refresh_rate = enabled;
        let _ = self.store.save_settings(&self.settings);
        self.sync_settings_ui();
        self.set_settings_notice(if enabled {
            "High-FPS animations enabled"
        } else {
            "Standard 60 Hz pacing enabled"
        });
    }

    pub(super) fn build_context(
        &self,
        clash_port: u16,
        tandem_port: u16,
        resolved_server_ips: Vec<IpAddr>,
    ) -> BuildContext {
        // In TUN/Mixed mode never fall back to the GUI runner's `xray.exe` path — if service path
        // is unknown, leave `None` so `sing-box` uses `process_name: ["xray.exe"]` instead of a wrong path.
        let xray_binary_path = if matches!(
            self.settings.inbound_mode,
            InboundMode::Tun | InboundMode::Mixed
        ) {
            self.service_xray_path.clone()
        } else {
            self.runner.as_ref().map(|r| r.xray_exe_path())
        };
        let xray_http_port = if self.settings.mixed_port < u16::MAX {
            self.settings.mixed_port + 1
        } else {
            self.settings.mixed_port - 1
        };
        BuildContext {
            inbound_mode: self.settings.inbound_mode,
            proxy_mode: self.settings.proxy_mode,
            mixed_port: self.settings.mixed_port,
            xray_http_port,
            clash_api: ClashApiEndpoint::with_ephemeral_secret(clash_port),
            tandem_socks: LocalSocksEndpoint::with_ephemeral_auth(tandem_port),
            xray_binary_path,
            resolved_server_ips,
            dns: self.settings.dns.clone(),
            fragment: self.settings.fragment.clone(),
            noise: self.settings.noise.clone(),
            routing: self.effective_routing_profile(),
        }
    }

    pub(super) async fn check_tunnel_liveness(&mut self) {
        if self.connected_at.is_none() {
            return;
        }
        let alive = if self.using_service {
            matches!(
                tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::task::spawn_blocking(ServiceIpcClient::ping),
                )
                .await,
                Ok(Ok(Ok(info))) if info.running
            )
        } else {
            self.runner
                .as_ref()
                .is_some_and(|r| r.state() == CoreState::Running)
        };
        if !alive {
            self.handle_core_dropped_unexpectedly().await;
        }
    }

    pub(super) async fn handle_core_dropped_unexpectedly(&mut self) {
        if self.connected_at.is_none() {
            return;
        }
        // Ignore transient notifications within 1.5s of an intentional transition.
        if self
            .last_tunnel_transition
            .is_some_and(|t| t.elapsed() < Duration::from_millis(1500))
        {
            return;
        }

        // Confirm the core is truly dead before acting (guards against transient WS hiccups).
        let still_alive = if self.using_service {
            matches!(
                tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::task::spawn_blocking(ServiceIpcClient::ping),
                )
                .await,
                Ok(Ok(Ok(info))) if info.running
            )
        } else {
            self.runner
                .as_ref()
                .is_some_and(|r| r.state() == CoreState::Running)
        };
        if still_alive {
            // Core is alive, so only the Clash API WebSocket stream dropped (e.g. after sleep).
            // Restart telemetry streams so live speed/connections never stay frozen.
            if let Some(client) = self.active_clash_client.clone() {
                self.start_telemetry_streams(client.endpoint().clone(), self.using_service);
            }
            return;
        }

        if let Some(tx) = self.telemetry_shutdown.take() {
            let _ = tx.send(true);
        }
        self.active_clash_client = None;
        self.using_service = false;
        self.connected_at = None;
        "Idle".clone_into(&mut self.active_engine_label);

        if self.settings.kill_switch_enabled {
            self.kill_switch_holding = matches!(
                self.settings.inbound_mode,
                InboundMode::SystemProxy | InboundMode::Mixed
            );
            self.push_app_log(
                "Kill Switch: tunnel core exited unexpectedly — attempting automatic reconnect...",
            );
            self.set_error_banner("Tunnel dropped — Kill Switch active, reconnecting...");
            self.set_busy(true, "Reconnecting...");
            push_logs_to_ui(&self.ui, &self.logs);

            // Attempt one automatic reconnect while keeping System Proxy fail-closed (in Proxy/Mixed).
            self.connect().await;
            if !self.is_connected() && self.kill_switch_holding {
                self.set_error_banner(
                    "Tunnel dropped — Kill Switch is holding System Proxy closed. Click Connect to release proxy (or disable Kill Switch).",
                );
            }
        } else {
            self.kill_switch_holding = false;
            if let Err(err) = self.sysproxy.disable() {
                self.push_app_log(format!("System proxy restore error: {err}"));
            }
            self.stop_proxy_guard();
            self.push_app_log("Core process exited unexpectedly — transitioned to Disconnected.");
            self.set_error_banner("Connection lost unexpectedly.");
            self.set_busy(false, "Disconnected");
            self.sync_full_ui();
            push_logs_to_ui(&self.ui, &self.logs);
        }
    }

    pub(super) async fn handle_toggle_connect(&mut self) {
        if self.is_connected() {
            self.disconnect().await;
        } else if self.kill_switch_holding {
            // Escape hatch from Kill Switch fail-closed hold: clicking releases System Proxy cleanly.
            self.kill_switch_holding = false;
            if let Err(err) = self.sysproxy.disable() {
                self.push_app_log(format!("System proxy restore error: {err}"));
            }
            self.stop_proxy_guard();
            self.set_error_banner("");
            self.set_busy(false, "Disconnected");
            self.sync_full_ui();
            self.push_app_log("Kill Switch released — Windows System Proxy restored.");
            push_logs_to_ui(&self.ui, &self.logs);
        } else {
            self.connect().await;
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) async fn connect(&mut self) {
        self.set_error_banner("");
        let auto_members = self.resolve_active_auto_members();
        let single_node = if auto_members.is_none() {
            self.active_node().cloned()
        } else {
            None
        };
        if auto_members.is_none() && single_node.is_none() {
            self.fail_connect("Import a subscription or proxy URI first.");
            return;
        }

        let tun_mode = matches!(
            self.settings.inbound_mode,
            InboundMode::Tun | InboundMode::Mixed
        );
        let system_proxy_mode = matches!(
            self.settings.inbound_mode,
            InboundMode::SystemProxy | InboundMode::Mixed
        );
        if tun_mode && self.settings.core_mode == CoreMode::Xray {
            self.fail_connect(
                "TUN / Mixed mode requires sing-box frontend; switch Core Engine to Auto or sing-box.",
            );
            return;
        }

        self.last_tunnel_transition = Some(Instant::now());
        self.connect_cancel.begin();
        self.set_connect_phase(true, false, "Connecting...");

        // Ensure no orphaned service TUN session is squatting on system routes before connecting.
        if !tun_mode {
            let ping_res = tokio::select! {
                res = tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::task::spawn_blocking(ServiceIpcClient::ping),
                ) => Some(res),
                () = self.connect_cancel.wait_cancelled() => None,
            };
            let Some(ping_res) = ping_res else {
                self.finish_cancelled_connect();
                return;
            };
            if let Ok(Ok(Ok(info))) = ping_res
                && info.running
            {
                self.push_app_log("Stopping leftover TwineService TUN session...");
                let _ = tokio::time::timeout(
                    Duration::from_secs(8),
                    tokio::task::spawn_blocking(ServiceIpcClient::stop),
                )
                .await;
            }
            if self.connect_cancel.is_cancelled() {
                self.finish_cancelled_connect();
                return;
            }
        }

        let resolved_ips = if tun_mode {
            // Silently verify (and auto-install/upgrade once if needed) TwineService, just like Happ.
            match self.ensure_service_ready_for_tun().await {
                ServiceReadyOutcome::Ready => {}
                ServiceReadyOutcome::Failed => return,
                ServiceReadyOutcome::Cancelled => {
                    self.finish_cancelled_connect();
                    return;
                }
            }
            let cancel_ref = Arc::clone(&self.connect_cancel);
            let ips = tokio::select! {
                res = resolve_target_ips(auto_members.as_deref(), single_node.as_ref()) => Some(res),
                () = cancel_ref.wait_cancelled() => None,
            };
            if let Some(ips) = ips {
                ips
            } else {
                self.finish_cancelled_connect();
                return;
            }
        } else {
            Vec::new()
        };

        if self.connect_cancel.is_cancelled() {
            self.finish_cancelled_connect();
            return;
        }

        let Ok(port_guards) = twine_win::process::reserve_free_port_guards(2) else {
            self.fail_connect("Failed to allocate loopback Clash API / tandem ports.");
            return;
        };
        let clash_port = port_guards[0].0;
        let tandem_port = port_guards[1].0;
        drop(port_guards);

        if self.settings.proxy_mode == ProxyMode::Rule && self.settings.core_mode != CoreMode::Xray
        {
            let active_profile = self.effective_routing_profile();
            let compile_res = self
                .ensure_profile_geo_rules_compiled(&active_profile)
                .await;
            if let Err(err) = compile_res {
                self.fail_connect(err);
                return;
            }
            if self.connect_cancel.is_cancelled() {
                self.finish_cancelled_connect();
                return;
            }
        }

        let ctx = self.build_context(clash_port, tandem_port, resolved_ips);
        let plan = match compile_active_plan(
            auto_members.as_deref(),
            single_node.as_ref(),
            self.settings.core_mode,
            &ctx,
        ) {
            Ok(p) => p,
            Err(err) => {
                self.fail_connect(err.to_string());
                return;
            }
        };

        if self.connect_cancel.is_cancelled() {
            self.finish_cancelled_connect();
            return;
        }

        let (engine_label, sysproxy_port, clash_api) = describe_plan(&plan, &ctx);

        let outcome = if tun_mode {
            self.start_tun_via_service(plan, system_proxy_mode, sysproxy_port)
                .await
        } else {
            self.start_local_core(plan, system_proxy_mode, sysproxy_port)
                .await
        };
        match outcome {
            StartOutcome::Started => {}
            StartOutcome::Failed => return,
            StartOutcome::Cancelled => {
                self.finish_cancelled_connect();
                return;
            }
        }

        if self.connect_cancel.is_cancelled() {
            if self.using_service {
                let _ = tokio::time::timeout(
                    Duration::from_secs(8),
                    tokio::task::spawn_blocking(ServiceIpcClient::stop),
                )
                .await;
                self.using_service = false;
            } else if let Some(runner) = self.runner.clone() {
                let _ = tokio::task::spawn_blocking(move || runner.stop()).await;
            }
            self.finish_cancelled_connect();
            return;
        }

        if self.settings.proxy_mode == ProxyMode::Direct {
            self.push_app_log(
                "Notice: Traffic mode is Direct — all traffic bypasses VPN until switched to Rule or Global.",
            );
        }

        self.finish_connect(engine_label, clash_api, tun_mode);
    }

    pub(super) async fn start_tun_via_service(
        &mut self,
        plan: ExecutionPlan,
        also_enable_sysproxy: bool,
        sysproxy_port: u16,
    ) -> StartOutcome {
        let cancel_bg = Arc::clone(&self.connect_cancel);
        let mut handle = tokio::task::spawn_blocking(move || -> Result<bool, String> {
            let res = ServiceIpcClient::start_plan(&plan);
            if res.is_ok() && cancel_bg.is_cancelled() {
                // Atomic rollback: even if `connect()` already moved on after cancellation,
                // stop the freshly started service session so no orphaned Wintun adapter remains.
                let _ = ServiceIpcClient::stop();
                return Ok(false);
            }
            match res {
                Ok(()) => Ok(true),
                Err(_) if cancel_bg.is_cancelled() => Ok(false),
                Err(err) => Err(err.to_string()),
            }
        });
        let cancel_wait = Arc::clone(&self.connect_cancel);
        let start_res = tokio::select! {
            res = tokio::time::timeout(Duration::from_secs(15), &mut handle) => Some(res),
            () = cancel_wait.wait_cancelled() => None,
        };
        let Some(start_res) = start_res else {
            self.set_connect_phase(true, true, "Stopping...");
            // Wait briefly for the blocking start call to finish its atomic rollback before returning.
            let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
            return StartOutcome::Cancelled;
        };
        match start_res {
            Ok(Ok(Ok(true))) => {
                if self.connect_cancel.is_cancelled() {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(8),
                        tokio::task::spawn_blocking(ServiceIpcClient::stop),
                    )
                    .await;
                    return StartOutcome::Cancelled;
                }
                self.using_service = true;
                if also_enable_sysproxy {
                    if let Err(err) = self.sysproxy.enable("127.0.0.1", sysproxy_port) {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(8),
                            tokio::task::spawn_blocking(ServiceIpcClient::stop),
                        )
                        .await;
                        self.using_service = false;
                        self.fail_connect(format!(
                            "Failed to enable Windows System Proxy for Mixed mode: {err}"
                        ));
                        return StartOutcome::Failed;
                    }
                    self.stop_proxy_guard();
                    self.proxy_guard = spawn_proxy_guard(self.sysproxy.backup_path());
                } else if should_clear_twine_sysproxy_before_tun(self.settings.inbound_mode) {
                    self.stop_proxy_guard();
                    match self.sysproxy.reset_if_twine_owned() {
                        Ok(true) => self.push_app_log(
                            "Cleared stale Twine loopback System Proxy for pure TUN mode.",
                        ),
                        Ok(false) => {}
                        Err(err) => self.push_app_log(format!(
                            "Warning: failed to clear stale System Proxy before pure TUN: {err}"
                        )),
                    }
                }
                StartOutcome::Started
            }
            Ok(Ok(Ok(false))) => StartOutcome::Cancelled,
            Ok(Ok(Err(err))) => {
                self.fail_connect(format!("Service failed to start TUN core: {err}"));
                StartOutcome::Failed
            }
            Ok(Err(err)) => {
                self.fail_connect(format!("Service start task panicked: {err}"));
                StartOutcome::Failed
            }
            Err(_) => {
                self.fail_connect("Service start timed out after 15 seconds.");
                StartOutcome::Failed
            }
        }
    }

    pub(super) async fn start_local_core(
        &mut self,
        plan: ExecutionPlan,
        system_proxy_mode: bool,
        sysproxy_port: u16,
    ) -> StartOutcome {
        let Some(runner) = self.runner.clone() else {
            self.fail_connect(
                "Core binaries (sing-box.exe / xray.exe) not found. Run scripts/fetch-cores.ps1.",
            );
            return StartOutcome::Failed;
        };
        let cancel_bg = Arc::clone(&self.connect_cancel);
        let runner_bg = Arc::clone(&runner);
        let mut handle = tokio::task::spawn_blocking(move || -> Result<bool, String> {
            let res = runner_bg.start(&plan);
            if res.is_ok() && cancel_bg.is_cancelled() {
                let _ = runner_bg.stop();
                return Ok(false);
            }
            match res {
                Ok(()) => Ok(true),
                Err(_) if cancel_bg.is_cancelled() => Ok(false),
                Err(err) => Err(err.to_string()),
            }
        });
        let cancel_wait = Arc::clone(&self.connect_cancel);
        let start_res = tokio::select! {
            res = &mut handle => Some(res),
            () = cancel_wait.wait_cancelled() => None,
        };
        let Some(start_res) = start_res else {
            self.set_connect_phase(true, true, "Stopping...");
            let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
            return StartOutcome::Cancelled;
        };
        match start_res {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => return StartOutcome::Cancelled,
            Ok(Err(err)) => {
                self.fail_connect(format!("Core failed to start: {err}"));
                return StartOutcome::Failed;
            }
            Err(err) => {
                self.fail_connect(format!("Core startup task panicked: {err}"));
                return StartOutcome::Failed;
            }
        }
        if self.connect_cancel.is_cancelled() {
            let _ = tokio::task::spawn_blocking(move || runner.stop()).await;
            return StartOutcome::Cancelled;
        }
        if system_proxy_mode {
            if let Err(err) = self.sysproxy.enable("127.0.0.1", sysproxy_port) {
                if let Some(r) = &self.runner {
                    let _ = r.stop();
                }
                self.fail_connect(format!("Failed to enable Windows System Proxy: {err}"));
                return StartOutcome::Failed;
            }
            self.stop_proxy_guard();
            self.proxy_guard = spawn_proxy_guard(self.sysproxy.backup_path());
        } else {
            self.push_app_log(format!(
                "Mixed proxy active on 127.0.0.1:{sysproxy_port} (System Proxy untouched)."
            ));
        }
        self.using_service = false;
        StartOutcome::Started
    }

    pub(super) fn finish_connect(
        &mut self,
        engine_label: String,
        clash_api: Option<ClashApiEndpoint>,
        drain_service_logs: bool,
    ) {
        self.kill_switch_holding = false;
        self.active_engine_label = engine_label;
        self.connected_at = Some(Instant::now());
        self.last_tunnel_transition = Some(Instant::now());
        if let Ok(mut hist) = self.traffic.lock() {
            hist.reset();
        }
        if let Ok(mut conns) = self.latest_connections.lock() {
            conns.clear();
        }
        if let Some(endpoint) = clash_api {
            self.active_clash_client = Some(ClashApiClient::new(endpoint.clone()));
            self.start_telemetry_streams(endpoint, drain_service_logs);
        } else {
            self.active_clash_client = None;
        }

        // Zero SSD wear: `settings` is not mutated during `connect()`; do not fsync `settings.json`.
        self.connect_cancel.finish();
        self.set_connect_phase(false, false, "Connected");
        self.sync_full_ui();
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) fn stop_proxy_guard(&mut self) {
        if let Some(mut guard) = self.proxy_guard.take() {
            let _ = guard.kill();
            let _ = guard.wait();
        }
    }

    pub(super) async fn disconnect(&mut self) {
        self.disconnect_inner(false).await;
    }

    async fn disconnect_inner(&mut self, for_reconnect: bool) {
        self.last_tunnel_transition = Some(Instant::now());
        self.set_busy(
            true,
            if for_reconnect {
                "Reconnecting..."
            } else {
                "Disconnecting..."
            },
        );

        if let Some(tx) = self.telemetry_shutdown.take() {
            let _ = tx.send(true);
        }
        self.active_clash_client = None;

        // Keep Windows System Proxy locked during seamless reconnects when staying in Proxy/Mixed
        // mode (prevents both `sysproxy-backup.json` SSD churn and brief plaintext leak windows).
        let keep_sysproxy = for_reconnect
            && matches!(
                self.settings.inbound_mode,
                InboundMode::SystemProxy | InboundMode::Mixed
            );
        if !keep_sysproxy {
            self.kill_switch_holding = false;
            if let Err(err) = self.sysproxy.disable() {
                self.push_app_log(format!("System proxy restore error: {err}"));
            }
            self.stop_proxy_guard();
        }

        if self.using_service {
            let _ = tokio::time::timeout(
                Duration::from_secs(10),
                tokio::task::spawn_blocking(ServiceIpcClient::stop),
            )
            .await;
            self.using_service = false;
        } else if let Some(runner) = self.runner.clone() {
            let _ = tokio::task::spawn_blocking(move || runner.stop()).await;
        }

        if let Ok(mut hist) = self.traffic.lock() {
            hist.reset();
        }
        if let Ok(mut conns) = self.latest_connections.lock() {
            conns.clear();
        }
        "Idle".clone_into(&mut self.active_engine_label);
        self.connected_at = None;
        self.last_tunnel_transition = Some(Instant::now());
        if !for_reconnect {
            self.set_busy(false, "Disconnected");
            self.sync_full_ui();
        }
        push_connections_to_ui(
            &self.ui,
            &self.latest_connections,
            &self.connections_filter,
            &self.exe_icon_cache,
        );
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) async fn reconnect_if_running(&mut self) {
        if self.is_connected() {
            self.disconnect_inner(true).await;
            self.connect().await;
        }
    }

    pub(super) fn start_telemetry_streams(
        &mut self,
        endpoint: ClashApiEndpoint,
        drain_service_logs: bool,
    ) {
        if let Some(tx) = self.telemetry_shutdown.take() {
            let _ = tx.send(true);
        }

        let (tx, rx_traffic) = watch::channel(false);
        let rx_conns = tx.subscribe();
        let rx_svc_logs = tx.subscribe();
        self.telemetry_shutdown = Some(tx);

        if drain_service_logs {
            let ui_l = self.ui.clone();
            let logs_l = Arc::clone(&self.logs);
            let visible_l = Arc::clone(&self.window_visible);
            tokio::spawn(async move {
                drain_service_logs_loop(rx_svc_logs, ui_l, logs_l, visible_l).await;
            });
        }

        // Stream 1: /traffic -> RAM TrafficHistory + sparkline + session timer + instant drop detection
        let ui_t = self.ui.clone();
        let tray_t = self.tray.clone();
        let traffic = Arc::clone(&self.traffic);
        let visible_t = Arc::clone(&self.window_visible);
        let endpoint_t = endpoint.clone();
        let connected_at = self.connected_at;
        let cmd_tx_t = self.cmd_tx.clone();
        tokio::spawn(async move {
            let client = ClashApiClient::new(endpoint_t);
            let shutdown_check = rx_traffic.clone();
            let _ = client
                .stream_traffic(rx_traffic, |sample: TrafficSample| {
                    let (total_up, total_down, bars) = if let Ok(mut hist) = traffic.lock() {
                        hist.push(sample);
                        (
                            hist.total_up_bytes(),
                            hist.total_down_bytes(),
                            features::build_traffic_bars(&hist),
                        )
                    } else {
                        (0, 0, Vec::new())
                    };

                    if !visible_t.load(Ordering::Relaxed) {
                        return;
                    }

                    let up = format_speed(sample.up_bytes_per_sec);
                    let down = format_speed(sample.down_bytes_per_sec);
                    let speed_line = format!("↓ {down} ↑ {up}");
                    let t_up = format_bytes(total_up);
                    let t_down = format_bytes(total_down);
                    let timer = connected_at.map_or_else(
                        || "00:00:00".to_owned(),
                        |start| format_duration(start.elapsed()),
                    );

                    let _ = tray_t.upgrade_in_event_loop(move |tray| {
                        tray.set_speed_line(speed_line.into());
                    });
                    let _ = ui_t.upgrade_in_event_loop(move |win| {
                        let data = win.global::<AppData>();
                        data.set_up_speed(up.into());
                        data.set_down_speed(down.into());
                        data.set_total_up(t_up.into());
                        data.set_total_down(t_down.into());
                        data.set_session_timer(timer.into());
                        data.set_traffic_bars(ModelRc::new(VecModel::from(bars)));
                    });
                })
                .await;
            // If the stream ended while intentional shutdown was NOT signaled, notify controller immediately.
            if !*shutdown_check.borrow() {
                let _ = cmd_tx_t.send(UiCommand::CoreDroppedUnexpectedly);
            }
        });

        // Stream 2: /connections -> RAM ActiveConnection list
        let ui_c = self.ui.clone();
        let conns_store = Arc::clone(&self.latest_connections);
        let filter_store = Arc::clone(&self.connections_filter);
        let icons_store = Arc::clone(&self.exe_icon_cache);
        let visible_c = Arc::clone(&self.window_visible);
        tokio::spawn(async move {
            let client = ClashApiClient::new(endpoint);
            let _ = client
                .stream_connections(rx_conns, |snapshot: ConnectionsSnapshot| {
                    if let Ok(mut guard) = conns_store.lock() {
                        *guard = snapshot.connections;
                    }
                    if visible_c.load(Ordering::Relaxed) {
                        push_connections_to_ui(&ui_c, &conns_store, &filter_store, &icons_store);
                    }
                })
                .await;
        });
    }

    pub(super) async fn handle_close_connection(&self, id: &str) {
        if let Some(client) = &self.active_clash_client {
            let _ = client.close_connection(id).await;
        }
    }

    pub(super) async fn handle_close_all_connections(&self) {
        if let Some(client) = &self.active_clash_client {
            let _ = client.close_all_connections().await;
        }
    }

    pub(super) async fn handle_set_proxy_mode(&mut self, idx: i32) {
        let mode = match idx {
            1 => ProxyMode::Global,
            2 => ProxyMode::Direct,
            _ => ProxyMode::Rule,
        };
        if self.settings.proxy_mode == mode {
            return;
        }
        self.settings.proxy_mode = mode;
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<AppData>().set_proxy_mode(idx);
        });
        let _ = self.store.save_settings(&self.settings);
        let _ = self.tray.upgrade_in_event_loop(move |tray| {
            tray.set_proxy_mode(idx);
        });
        self.refresh_raw_preview();
        self.reconnect_if_running().await;
    }

    pub(super) async fn handle_set_core_mode(&mut self, idx: i32) {
        let mode = match idx {
            1 => CoreMode::SingBox,
            2 => CoreMode::Xray,
            _ => CoreMode::Auto,
        };
        if self.settings.core_mode == mode {
            return;
        }
        let tun_mode = matches!(
            self.settings.inbound_mode,
            InboundMode::Tun | InboundMode::Mixed
        );
        if tun_mode && mode == CoreMode::Xray {
            let prev_idx = match self.settings.core_mode {
                CoreMode::SingBox => 1,
                CoreMode::Xray => 2,
                CoreMode::Auto => 0,
            };
            let _ = self.ui.upgrade_in_event_loop(move |win| {
                win.global::<AppData>().set_core_mode(prev_idx);
            });
            self.set_error_banner(
                "TUN / Mixed mode requires sing-box frontend; switch Inbound Mode to Proxy first.",
            );
            return;
        }
        self.settings.core_mode = mode;
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<AppData>().set_core_mode(idx);
        });
        let _ = self.store.save_settings(&self.settings);
        self.refresh_raw_preview();
        self.reconnect_if_running().await;
    }

    pub(super) fn fail_connect(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        self.connect_cancel.finish();
        // Release any held System Proxy on failed connect/reconnect unless Kill Switch is intentionally holding it closed.
        if !self.kill_switch_holding {
            let _ = self.sysproxy.disable();
            self.stop_proxy_guard();
        }
        self.push_app_log(format!("Connect failed: {msg}"));
        self.set_error_banner(msg);
        self.set_connect_phase(false, false, "Disconnected");
        self.sync_full_ui();
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) fn finish_cancelled_connect(&mut self) {
        self.connect_cancel.finish();
        if self.kill_switch_holding {
            self.set_error_banner(
                "Reconnect cancelled — Kill Switch is still holding System Proxy closed. Click Connect to release proxy (or disable Kill Switch).",
            );
        } else {
            let _ = self.sysproxy.disable();
            self.stop_proxy_guard();
            self.set_error_banner("");
        }
        self.push_app_log("Connection cancelled by user.");
        self.set_connect_phase(false, false, "Disconnected");
        self.sync_full_ui();
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) fn set_busy(&self, busy: bool, state_text: &str) {
        self.set_busy_inner(busy, false, false, state_text);
    }

    pub(super) fn set_connect_phase(&self, connecting: bool, cancelling: bool, state_text: &str) {
        self.set_busy_inner(connecting || cancelling, connecting, cancelling, state_text);
    }

    fn set_busy_inner(&self, busy: bool, connecting: bool, cancelling: bool, state_text: &str) {
        let state_owned = state_text.to_owned();
        let tray_state = state_owned.clone();
        let tray_icon_kind = if busy {
            TrayIconState::Working
        } else if self.is_connected() {
            TrayIconState::from_inbound_connected(self.settings.inbound_mode)
        } else {
            TrayIconState::Disconnected
        };
        let dial_state = if busy {
            DialState::Working
        } else if self.is_connected() {
            DialState::Connected
        } else {
            DialState::Disconnected
        };
        let dark = self.dark_mode;
        let accent_rgb = self.accent_rgb();
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let scale = win.window().scale_factor().max(1.0);
            let data = win.global::<AppData>();
            data.set_is_busy(busy);
            data.set_is_connecting(connecting);
            data.set_is_cancelling(cancelling);
            data.set_connection_state(state_owned.into());
            data.set_dial_ticks(render_dial_ticks(dial_state, dark, accent_rgb, scale));
        });
        self.win_tray.update(
            render_tray_icon_rgba(tray_icon_kind),
            format!("Twine — {tray_state}"),
        );
        let status_kind = tray_icon_kind.to_status_kind();
        let _ = self.tray.upgrade_in_event_loop(move |tray| {
            tray.set_is_busy(busy);
            tray.set_is_connecting(connecting);
            tray.set_is_cancelling(cancelling);
            tray.set_status_kind(status_kind);
            tray.set_status_text(tray_state.into());
        });
    }

    pub(super) async fn handle_save_mixed_port(&mut self, raw: &str) {
        let Ok(port) = raw.trim().parse::<u16>() else {
            self.set_settings_notice("Invalid port (use 1024–65534)");
            return;
        };
        if !(1024..=65534).contains(&port) {
            self.set_settings_notice("Port must be between 1024 and 65534");
            return;
        }
        self.settings.mixed_port = port;
        let _ = self.store.save_settings(&self.settings);
        self.sync_settings_ui();
        self.set_settings_notice("Port saved");
        self.refresh_raw_preview();
        self.reconnect_if_running().await;
    }

    pub(super) fn handle_set_minimize_to_tray(&mut self, enabled: bool) {
        self.settings.minimize_to_tray = enabled;
        let _ = self.store.save_settings(&self.settings);
        self.sync_settings_ui();
        self.set_settings_notice("Saved");
    }

    pub(super) async fn handle_obfuscation_command(&mut self, cmd: UiCommand) {
        match cmd {
            UiCommand::SetFragmentEnabled(enabled) => {
                if self.settings.fragment.enabled == enabled {
                    return;
                }
                self.settings.fragment.enabled = enabled;
                self.set_settings_notice(if enabled {
                    "Fragmentation enabled"
                } else {
                    "Fragmentation disabled"
                });
            }
            UiCommand::SetFragmentPackets(idx) => {
                let packets = match idx {
                    1 => "tlshello",
                    2 => "1-2",
                    3 => "1-5",
                    _ => "1-3",
                };
                packets.clone_into(&mut self.settings.fragment.packets);
                self.set_settings_notice("Fragment packets updated");
            }
            UiCommand::SaveFragmentParams {
                length,
                interval,
                max_split,
            } => {
                let len = length.trim();
                let intv = interval.trim();
                let split = max_split.trim();
                if !is_valid_range(len)
                    || !is_valid_range(intv)
                    || (!split.is_empty() && !is_valid_range(split))
                {
                    self.set_settings_notice("Use min-max numbers (e.g. 50-100)");
                    return;
                }
                len.clone_into(&mut self.settings.fragment.length);
                intv.clone_into(&mut self.settings.fragment.interval);
                split.clone_into(&mut self.settings.fragment.max_split);
                self.set_settings_notice("Fragment settings saved");
            }
            UiCommand::SetNoiseEnabled(enabled) => {
                if self.settings.noise.enabled == enabled {
                    return;
                }
                self.settings.noise.enabled = enabled;
                self.set_settings_notice(if enabled {
                    "Noise enabled"
                } else {
                    "Noise disabled"
                });
            }
            UiCommand::SetNoiseType(idx) => {
                let kind = match idx {
                    1 => "str",
                    2 => "base64",
                    3 => "hex",
                    _ => "rand",
                };
                kind.clone_into(&mut self.settings.noise.noise_type);
                self.set_settings_notice("Noise type updated");
            }
            UiCommand::SetNoiseApply(idx) => {
                let apply = match idx {
                    1 => "ipv4",
                    2 => "ipv6",
                    _ => "ip",
                };
                apply.clone_into(&mut self.settings.noise.apply_to);
                self.set_settings_notice("Noise target updated");
            }
            UiCommand::SaveNoiseParams { packet, delay } => {
                let pkt = packet.trim();
                let dly = delay.trim();
                if pkt.is_empty()
                    || (self.settings.noise.noise_type == "rand" && !is_valid_range(pkt))
                    || !is_valid_range(dly)
                {
                    self.set_settings_notice("Check packet/delay format (e.g. 10-20)");
                    return;
                }
                pkt.clone_into(&mut self.settings.noise.packet);
                dly.clone_into(&mut self.settings.noise.delay);
                self.set_settings_notice("Noise settings saved");
            }
            _ => return,
        }

        let _ = self.store.save_settings(&self.settings);
        self.sync_settings_ui();
        self.refresh_raw_preview();
        self.reconnect_if_running().await;
    }

    pub(super) fn probe_service_sync(&mut self) {
        if let Ok(info) = ServiceIpcClient::ping() {
            if info.running && !self.using_service {
                // Clean up any orphaned TUN core left running by a crashed/killed prior instance.
                let _ = ServiceIpcClient::stop();
                self.push_app_log("Cleared orphaned TwineService TUN session on startup.");
            }
            self.service_running = true;
            self.service_protocol_version = Some(info.protocol_version);
            self.service_xray_path = Some(info.xray_exe_path);
        } else {
            self.service_running = false;
            self.service_protocol_version = None;
            self.service_xray_path = None;
        }
        self.sync_service_ui();
    }

    pub(super) async fn probe_service_async(&mut self) -> bool {
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(ServiceIpcClient::ping),
        )
        .await;
        if let Ok(Ok(Ok(info))) = res {
            self.service_running = true;
            self.service_protocol_version = Some(info.protocol_version);
            self.service_xray_path = Some(info.xray_exe_path);
        } else {
            self.service_running = false;
            self.service_protocol_version = None;
            self.service_xray_path = None;
        }
        self.sync_service_ui();
        self.service_running
    }

    /// Ensures `TwineService` is running, reachable, and matches `IPC_PROTOCOL_VERSION`.
    /// If missing, stopped, or outdated, runs a single elevated `--install` and polls until ready.
    async fn ensure_service_ready_for_tun(&mut self) -> ServiceReadyOutcome {
        let cancel_probe = Arc::clone(&self.connect_cancel);
        let probe_ok = tokio::select! {
            ok = self.probe_service_async() => Some(ok),
            () = cancel_probe.wait_cancelled() => None,
        };
        let Some(probe_ok) = probe_ok else {
            return ServiceReadyOutcome::Cancelled;
        };
        if probe_ok && self.service_protocol_version == Some(twine_win::IPC_PROTOCOL_VERSION) {
            return ServiceReadyOutcome::Ready;
        }

        self.set_connect_phase(true, false, "Setting up TUN...");
        if self.service_running {
            self.push_app_log(format!(
                "Upgrading TwineService (protocol {:?} -> {})...",
                self.service_protocol_version,
                twine_win::IPC_PROTOCOL_VERSION
            ));
        } else {
            self.push_app_log("Preparing TwineService for TUN mode...");
        }
        let cancel_for_elev = Arc::clone(&self.connect_cancel);
        let res = tokio::task::spawn_blocking(move || {
            install_service_elevated_with_cancel(cancel_for_elev.cancelled_flag())
        })
        .await;
        match res {
            Ok(Ok(ElevatedRunOutcome::Completed)) => {}
            Ok(Ok(ElevatedRunOutcome::Cancelled)) => return ServiceReadyOutcome::Cancelled,
            Ok(Err(err)) => {
                if self.connect_cancel.is_cancelled() {
                    return ServiceReadyOutcome::Cancelled;
                }
                let lower = err.to_string().to_ascii_lowercase();
                if lower.contains("canceled by user") || lower.contains("cancelled by user") {
                    self.fail_connect(
                        "TUN permission was declined — switch to Proxy or Mixed to connect without admin.",
                    );
                } else {
                    self.fail_connect(format!("TUN service setup failed: {err}"));
                }
                return ServiceReadyOutcome::Failed;
            }
            Err(err) => {
                self.fail_connect(format!("TUN setup failed: {err}"));
                return ServiceReadyOutcome::Failed;
            }
        }

        // Wait up to 12 seconds for the updated service to finish starting and answer Ping.
        for _ in 0..48 {
            let cancel_wait = Arc::clone(&self.connect_cancel);
            let cancelled = tokio::select! {
                () = tokio::time::sleep(Duration::from_millis(250)) => false,
                () = cancel_wait.wait_cancelled() => true,
            };
            if cancelled {
                return ServiceReadyOutcome::Cancelled;
            }
            let cancel_poll = Arc::clone(&self.connect_cancel);
            let probe_res = tokio::select! {
                ok = self.probe_service_async() => Some(ok),
                () = cancel_poll.wait_cancelled() => None,
            };
            let Some(ok) = probe_res else {
                return ServiceReadyOutcome::Cancelled;
            };
            if ok && self.service_protocol_version == Some(twine_win::IPC_PROTOCOL_VERSION) {
                self.last_tunnel_transition = Some(Instant::now());
                self.set_connect_phase(true, false, "Connecting...");
                return ServiceReadyOutcome::Ready;
            }
        }

        let err = format_service_readiness_error(
            self.service_running,
            self.service_protocol_version,
            twine_win::IPC_PROTOCOL_VERSION,
        );
        self.fail_connect(err);
        ServiceReadyOutcome::Failed
    }

    pub(super) async fn handle_set_inbound_mode(&mut self, idx: i32) {
        let mode = match idx {
            1 => InboundMode::Tun,
            2 => InboundMode::Mixed,
            _ => InboundMode::SystemProxy,
        };
        if self.settings.inbound_mode == mode {
            return;
        }
        if matches!(mode, InboundMode::Tun | InboundMode::Mixed)
            && self.settings.core_mode == CoreMode::Xray
        {
            let prev_idx = match self.settings.inbound_mode {
                InboundMode::Tun => 1,
                InboundMode::Mixed => 2,
                InboundMode::SystemProxy => 0,
            };
            let _ = self.ui.upgrade_in_event_loop(move |win| {
                win.global::<AppData>().set_inbound_mode(prev_idx);
            });
            self.set_error_banner(
                "TUN / Mixed mode requires sing-box frontend; switch Core Engine to Auto or sing-box first.",
            );
            return;
        }
        self.settings.inbound_mode = mode;
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<AppData>().set_inbound_mode(idx);
        });
        let _ = self.store.save_settings(&self.settings);
        if matches!(mode, InboundMode::Tun | InboundMode::Mixed) {
            let _ = self.probe_service_async().await;
        } else {
            self.sync_service_ui();
        }
        self.refresh_raw_preview();
        self.reconnect_if_running().await;
    }

    pub(super) async fn handle_set_tun_dns_mode(&mut self, idx: i32) {
        let mode = if idx == 1 {
            TunDnsMode::FakeIp
        } else {
            TunDnsMode::RealIp
        };
        if self.settings.dns.tun_dns_mode == mode {
            return;
        }
        self.settings.dns.tun_dns_mode = mode;
        let _ = self.store.save_settings(&self.settings);
        self.sync_service_ui();
        self.refresh_raw_preview();
        self.reconnect_if_running().await;
    }

    pub(super) async fn handle_install_service(&mut self) {
        self.set_error_banner("");
        self.push_app_log("Setting up TwineService...");
        let res = tokio::task::spawn_blocking(install_service_elevated).await;
        match res {
            Ok(Ok(())) => {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                let ready = self.probe_service_async().await;
                if ready {
                    self.push_app_log("TwineService installed and running.");
                } else {
                    self.push_app_log(
                        "Installer launched — click 'Check' once Windows finishes starting the service.",
                    );
                }
            }
            Ok(Err(err)) => {
                self.set_error_banner(format!("Service installation failed: {err}"));
            }
            Err(err) => {
                self.set_error_banner(format!("Service installation task failed: {err}"));
            }
        }
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) async fn handle_uninstall_service(&mut self) {
        if self.using_service {
            self.disconnect().await;
        }
        self.push_app_log("Requesting UAC elevation to uninstall TwineService...");
        let res = tokio::task::spawn_blocking(uninstall_service_elevated).await;
        match res {
            Ok(Ok(())) => {
                tokio::time::sleep(Duration::from_millis(1200)).await;
                let _ = self.probe_service_async().await;
                self.set_settings_notice("TwineService uninstall launched");
            }
            Ok(Err(err)) => self.set_error_banner(format!("Service uninstall failed: {err}")),
            Err(err) => self.set_error_banner(format!("Service uninstall task failed: {err}")),
        }
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) async fn handle_scan_network_traces(&mut self) {
        self.set_cleanup_busy(true);
        let data_dir = self.data_dir.clone();
        let cores_dir = self.cores_dir.clone();
        let report = tokio::task::spawn_blocking(move || {
            scan_network_traces(&data_dir, cores_dir.as_deref())
        })
        .await
        .unwrap_or_default();

        let status = if report.cleanable.is_empty() {
            "Clean — no leftover proxy or Twine traces found.".to_owned()
        } else {
            format!("Found {} item(s) ready to clean.", report.cleanable.len())
        };
        self.push_cleanup_report(status, report.cleanable, report.external_notes);
        self.set_cleanup_busy(false);
    }

    pub(super) async fn handle_clean_network_traces(&mut self) {
        self.set_cleanup_busy(true);
        if self.is_connected() {
            self.disconnect().await;
        }
        let data_dir = self.data_dir.clone();
        let cores_dir = self.cores_dir.clone();
        let report = tokio::task::spawn_blocking(move || {
            clean_network_traces(&data_dir, cores_dir.as_deref())
        })
        .await
        .unwrap_or_default();

        let lines = report.cleaned;
        let summary = if lines.is_empty() {
            "System already clean.".to_owned()
        } else {
            format!("Cleaned {} item(s).", lines.len())
        };
        self.push_app_log(format!("Network cleanup complete: {summary}"));
        for line in &lines {
            self.push_app_log(format!("  - {line}"));
        }
        for note in &report.notes {
            self.push_app_log(format!("  note: {note}"));
        }
        let _ = self.probe_service_async().await;
        self.push_cleanup_report(summary, lines, report.notes);
        self.set_cleanup_busy(false);
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) fn set_cleanup_busy(&self, busy: bool) {
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<AppData>().set_cleanup_busy(busy);
        });
    }

    pub(super) fn push_cleanup_report(
        &self,
        status: String,
        findings: Vec<String>,
        external_notes: Vec<String>,
    ) {
        let f_model: Vec<SharedString> = findings.into_iter().map(SharedString::from).collect();
        let e_model: Vec<SharedString> =
            external_notes.into_iter().map(SharedString::from).collect();
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_cleanup_status(status.into());
            data.set_cleanup_findings(ModelRc::new(VecModel::from(f_model)));
            data.set_cleanup_external_notes(ModelRc::new(VecModel::from(e_model)));
        });
    }

    pub(super) async fn handle_refresh_service_status(&mut self) {
        let ready = self.probe_service_async().await;
        self.push_app_log(if ready {
            "TwineService is reachable over Named Pipe."
        } else {
            "TwineService is not running."
        });
        push_logs_to_ui(&self.ui, &self.logs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_clear_twine_sysproxy_only_in_pure_tun_mode() {
        assert!(should_clear_twine_sysproxy_before_tun(InboundMode::Tun));
        assert!(!should_clear_twine_sysproxy_before_tun(
            InboundMode::SystemProxy
        ));
        assert!(!should_clear_twine_sysproxy_before_tun(InboundMode::Mixed));
    }

    #[test]
    fn service_readiness_error_distinguishes_protocol_mismatch_from_timeout() {
        let mismatch = format_service_readiness_error(true, Some(0), 2);
        assert!(mismatch.contains("protocol"), "got: {mismatch}");
        assert!(
            mismatch.contains('0') && mismatch.contains('2'),
            "got: {mismatch}"
        );
        assert!(mismatch.contains("twine-svc.exe"), "got: {mismatch}");

        let unreachable = format_service_readiness_error(false, None, 2);
        assert!(
            unreachable.contains("did not respond"),
            "got: {unreachable}"
        );
    }

    #[test]
    fn connect_cancel_state_ignores_cancel_when_idle_and_resets_on_finish() {
        let state = ConnectCancelState::default();
        assert!(!state.request_cancel());
        assert!(!state.is_cancelled());

        state.begin();
        assert!(!state.is_cancelled());
        assert!(state.request_cancel());
        assert!(state.is_cancelled());

        state.finish();
        assert!(!state.is_cancelled());
        assert!(!state.request_cancel());
    }

    #[tokio::test]
    async fn connect_cancel_state_wakes_waiter_immediately() {
        let state = Arc::new(ConnectCancelState::default());
        state.begin();
        let waiter = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            waiter.wait_cancelled().await;
        });
        tokio::task::yield_now().await;
        assert!(state.request_cancel());
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("waiter must wake immediately")
            .expect("task must not panic");
    }
}
