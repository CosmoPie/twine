//! Controller submodule: `probe` (non-blocking background ping & speed test runners).

use super::*;

impl Controller {
    pub(super) fn effective_ping_config(&self, sub: Option<&Subscription>) -> EffectivePingConfig {
        let ping_type = sub
            .and_then(|s| s.ping_type)
            .unwrap_or(self.settings.ping_type);
        let proxy_mode = sub
            .and_then(|s| s.proxy_ping_mode)
            .unwrap_or(self.settings.proxy_ping_mode);
        let raw_url = sub
            .and_then(|s| s.ping_url.as_deref())
            .filter(|u| !u.trim().is_empty())
            .unwrap_or(&self.settings.ping_url);
        let conc = sub
            .and_then(|s| s.ping_concurrency)
            .unwrap_or(self.settings.ping_concurrency)
            .clamp(1, 64) as usize;
        EffectivePingConfig {
            ping_type,
            proxy_mode,
            ping_url: raw_url.to_owned(),
            concurrency: conc,
        }
    }

    pub(super) fn effective_speed_config(
        &self,
        sub: Option<&Subscription>,
    ) -> (SpeedTestProvider, bool, String) {
        let provider = sub
            .and_then(|s| s.speed_test_provider)
            .unwrap_or(self.settings.speed_test_provider);
        let with_ping = sub
            .and_then(|s| s.speed_test_with_ping)
            .unwrap_or(self.settings.speed_test_with_ping);
        let ping_url = sub
            .and_then(|s| s.ping_url.as_deref())
            .filter(|u| !u.trim().is_empty())
            .unwrap_or(&self.settings.ping_url)
            .to_owned();
        (provider, with_ping, ping_url)
    }

    #[allow(clippy::cast_precision_loss)]
    pub(super) fn push_probe_banner(&self, text: &str, progress: f32) {
        let owned = text.to_owned();
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_probe_status_text(owned.into());
            data.set_probe_progress(progress);
        });
    }

    pub(super) fn begin_probe_cancel(&self) -> watch::Receiver<bool> {
        // Cancel any previously running probe cleanly before starting a new one.
        if let Ok(mut guard) = self.probe_cancel.lock() {
            if let Some(prev) = guard.take() {
                let _ = prev.send(true);
            }
            let (tx, rx) = watch::channel(false);
            *guard = Some(tx);
            rx
        } else {
            let (_tx, rx) = watch::channel(false);
            rx
        }
    }

    pub(super) fn end_probe_cancel(&self) {
        if let Ok(mut guard) = self.probe_cancel.lock() {
            *guard = None;
        }
    }

    /// Spawns a non-blocking background ping task across one or more subscription groups,
    /// streaming ticks back to `Controller` so server selection & connect remain instant.
    #[allow(clippy::too_many_lines)]
    fn start_probe_groups(&mut self, groups: Vec<(Uuid, Vec<Node>, EffectivePingConfig)>) {
        if groups.is_empty() {
            return;
        }
        let needs_cores = groups.iter().any(|(_, _, cfg)| {
            matches!(
                cfg.ping_type,
                PingType::ViaProxyGet | PingType::ViaProxyHead
            )
        });
        let cores_dir = self.cores_dir.clone();
        if needs_cores && cores_dir.is_none() {
            self.set_error_banner("Core binaries not found for via-proxy ping.");
            return;
        }

        let cancel = self.begin_probe_cancel();
        self.probe_gen = self.probe_gen.wrapping_add(1);
        let gen_id = self.probe_gen;
        self.set_probing(true);
        self.last_probe_ui_sync = Instant::now();
        let cmd_tx = self.cmd_tx.clone();

        tokio::spawn(async move {
            let mut cancelled = false;
            for (sub_id, nodes, cfg) in groups {
                if *cancel.borrow() {
                    cancelled = true;
                    break;
                }
                let total = nodes.len();
                let label = match cfg.ping_type {
                    PingType::Tcp => "TCP ping",
                    PingType::Icmp => "ICMP ping",
                    PingType::ViaProxyHead => "Proxy HEAD ping",
                    PingType::ViaProxyGet => "Proxy GET ping",
                }
                .to_owned();

                let _ = cmd_tx.send(UiCommand::ProbeSubStart {
                    gen_id,
                    sub_id,
                    total,
                    label: label.clone(),
                });

                let tx_tick = cmd_tx.clone();
                let lbl = label.clone();
                let cancel_sub = cancel.clone();
                match cfg.ping_type {
                    PingType::Tcp => {
                        let _ = probe_tcp_batch_with_cancel(
                            &nodes,
                            Duration::from_secs(3),
                            cfg.concurrency,
                            cancel_sub,
                            move |done, tot, (node_id, ms)| {
                                let _ = tx_tick.send(UiCommand::ProbeTick {
                                    gen_id,
                                    sub_id,
                                    node_id,
                                    ms,
                                    done,
                                    total: tot,
                                    label: lbl.clone(),
                                });
                            },
                        )
                        .await;
                    }
                    PingType::Icmp => {
                        let _ = probe_icmp_batch_with_cancel(
                            &nodes,
                            Duration::from_secs(2),
                            cfg.concurrency,
                            cancel_sub,
                            move |done, tot, (node_id, ms)| {
                                let _ = tx_tick.send(UiCommand::ProbeTick {
                                    gen_id,
                                    sub_id,
                                    node_id,
                                    ms,
                                    done,
                                    total: tot,
                                    label: lbl.clone(),
                                });
                            },
                        )
                        .await;
                    }
                    PingType::ViaProxyGet | PingType::ViaProxyHead => {
                        if let Some(ref cdir) = cores_dir {
                            let is_head = cfg.ping_type == PingType::ViaProxyHead;
                            let keepalive = cfg.proxy_mode == ProxyPingMode::KeepAlive;
                            let _ = probe_url_delay_batched_with_cancel(
                                cdir,
                                &nodes,
                                &cfg.ping_url,
                                is_head,
                                keepalive,
                                Duration::from_secs(6),
                                cfg.concurrency,
                                cancel_sub,
                                move |done, tot, (node_id, ms)| {
                                    let _ = tx_tick.send(UiCommand::ProbeTick {
                                        gen_id,
                                        sub_id,
                                        node_id,
                                        ms,
                                        done,
                                        total: tot,
                                        label: lbl.clone(),
                                    });
                                },
                            )
                            .await;
                        }
                    }
                }

                let _ = cmd_tx.send(UiCommand::ProbeSubEnd { gen_id, sub_id });
                if *cancel.borrow() {
                    cancelled = true;
                    break;
                }
            }
            let _ = cmd_tx.send(UiCommand::ProbeAllDone { gen_id, cancelled });
        });
    }

    pub(super) fn handle_probe_sub_start(
        &mut self,
        gen_id: u64,
        sub_id: Uuid,
        total: usize,
        label: &str,
    ) {
        if gen_id != self.probe_gen || !self.subscriptions.iter().any(|s| s.id == sub_id) {
            return;
        }
        self.probing_subs.insert(sub_id);
        self.sub_progress.insert(sub_id, (0, total));
        self.push_app_log(format!("Running {label} across {total} node(s)..."));
        self.push_probe_banner(&format!("{label} · 0 / {total}"), 0.0);
        self.sync_full_ui();
    }

    #[allow(clippy::cast_precision_loss, clippy::too_many_arguments)]
    pub(super) fn handle_probe_tick(
        &mut self,
        gen_id: u64,
        sub_id: Uuid,
        node_id: Uuid,
        ms: Option<u32>,
        done: usize,
        total: usize,
        label: &str,
    ) {
        if gen_id != self.probe_gen || !self.subscriptions.iter().any(|s| s.id == sub_id) {
            return;
        }
        self.node_pings.insert(node_id, PingStatus::from(ms));
        self.sub_progress.insert(sub_id, (done, total));
        let ratio = if total > 0 {
            (done as f32 / total as f32).clamp(0.0, 1.0)
        } else {
            -1.0
        };
        self.push_probe_banner(&format!("{label} · {done} / {total}"), ratio);
        if done == total || self.last_probe_ui_sync.elapsed() >= Duration::from_millis(220) {
            self.sync_full_ui();
            self.last_probe_ui_sync = Instant::now();
        }
    }

    pub(super) fn handle_probe_sub_end(&mut self, gen_id: u64, sub_id: Uuid) {
        if gen_id != self.probe_gen {
            return;
        }
        self.probing_subs.remove(&sub_id);
        self.sub_progress.remove(&sub_id);
    }

    pub(super) fn handle_probe_all_done(&mut self, gen_id: u64, cancelled: bool) {
        if gen_id != self.probe_gen {
            return;
        }
        self.end_probe_cancel();
        self.probing_subs.clear();
        self.sub_progress.clear();
        self.set_probing(false);
        self.push_probe_banner("", -1.0);
        self.sync_full_ui();
        if cancelled {
            self.set_sub_notice("Ping stopped");
        }
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) fn handle_probe_node_by_id(&mut self, node_id_str: &str) {
        let Ok(node_uuid) = Uuid::parse_str(node_id_str) else {
            return;
        };
        let Some((sub_uuid, node, cfg)) = self.subscriptions.iter().find_map(|s| {
            s.nodes
                .iter()
                .find(|n| n.id == node_uuid)
                .map(|n| (s.id, n.clone(), self.effective_ping_config(Some(s))))
        }) else {
            return;
        };
        self.start_probe_groups(vec![(sub_uuid, vec![node], cfg)]);
    }

    pub(super) fn handle_probe_sub_by_id(&mut self, id_str: &str) {
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        let Some((nodes, excluded_count, cfg)) =
            self.subscriptions.iter().find(|s| s.id == uuid).map(|s| {
                let filtered: Vec<Node> = s
                    .nodes
                    .iter()
                    .filter(|n| {
                        !s.is_node_archived(n) && !s.ping_excluded.contains(&node_exclusion_key(n))
                    })
                    .cloned()
                    .collect();
                let excl = s.nodes.len().saturating_sub(filtered.len());
                (filtered, excl, self.effective_ping_config(Some(s)))
            })
        else {
            return;
        };
        if nodes.is_empty() {
            if excluded_count > 0 {
                self.set_sub_notice("All servers are excluded from ping");
            }
            return;
        }
        self.start_probe_groups(vec![(uuid, nodes, cfg)]);
    }

    pub(super) fn handle_speed_test_sub_by_id(&mut self, id_str: &str) {
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        let Some((nodes, excluded_count, (provider, with_ping, ping_url))) =
            self.subscriptions.iter().find(|s| s.id == uuid).map(|s| {
                let filtered: Vec<Node> = s
                    .nodes
                    .iter()
                    .filter(|n| {
                        !s.is_node_archived(n) && !s.speed_excluded.contains(&node_exclusion_key(n))
                    })
                    .cloned()
                    .collect();
                let excl = s.nodes.len().saturating_sub(filtered.len());
                (filtered, excl, self.effective_speed_config(Some(s)))
            })
        else {
            return;
        };
        if nodes.is_empty() {
            if excluded_count > 0 {
                self.set_sub_notice("All servers are excluded from speed test");
            }
            return;
        }
        let Some(cores_dir) = self.cores_dir.clone() else {
            self.set_error_banner("Core binaries not found for speed test.");
            return;
        };
        let cancel = self.begin_probe_cancel();
        self.probe_gen = self.probe_gen.wrapping_add(1);
        let gen_id = self.probe_gen;
        let total = nodes.len();
        self.speed_testing_subs.insert(uuid);
        self.sub_progress.insert(uuid, (0, total));
        self.sync_full_ui();
        self.push_probe_banner(&format!("Speed test · 0 / {total}"), 0.0);
        self.push_app_log(format!(
            "Running speed test across {total} node(s) via {provider:?} (with_ping={with_ping})..."
        ));

        let cmd_tx = self.cmd_tx.clone();
        tokio::spawn(async move {
            let tx_tick = cmd_tx.clone();
            let cancel_task = cancel.clone();
            let _ = probe_speed_provider_batched_with_cancel(
                &cores_dir,
                &nodes,
                provider,
                Duration::from_secs(15),
                with_ping,
                &ping_url,
                cancel_task,
                move |done, tot, (node_id, speed, ping_ms)| {
                    let _ = tx_tick.send(UiCommand::SpeedTick {
                        gen_id,
                        sub_id: uuid,
                        node_id,
                        speed,
                        ping_ms,
                        with_ping,
                        done,
                        total: tot,
                    });
                },
            )
            .await;
            let cancelled = *cancel.borrow();
            let _ = cmd_tx.send(UiCommand::SpeedDone {
                gen_id,
                sub_id: uuid,
                cancelled,
            });
        });
    }

    #[allow(clippy::cast_precision_loss, clippy::too_many_arguments)]
    pub(super) fn handle_speed_tick(
        &mut self,
        gen_id: u64,
        sub_id: Uuid,
        node_id: Uuid,
        speed: SpeedResult,
        ping_ms: Option<u32>,
        with_ping: bool,
        done: usize,
        total: usize,
    ) {
        if gen_id != self.probe_gen || !self.subscriptions.iter().any(|s| s.id == sub_id) {
            return;
        }
        if speed.download_mbps.is_some() || speed.upload_mbps.is_some() {
            self.node_speeds.insert(node_id, speed);
        }
        if with_ping {
            self.node_pings.insert(node_id, PingStatus::from(ping_ms));
        }
        self.sub_progress.insert(sub_id, (done, total));
        let ratio = if total > 0 {
            (done as f32 / total as f32).clamp(0.0, 1.0)
        } else {
            -1.0
        };
        self.push_probe_banner(&format!("Speed test · {done} / {total}"), ratio);
        self.sync_full_ui();
    }

    pub(super) fn handle_speed_done(&mut self, gen_id: u64, sub_id: Uuid, cancelled: bool) {
        if gen_id != self.probe_gen {
            return;
        }
        self.end_probe_cancel();
        self.speed_testing_subs.remove(&sub_id);
        self.sub_progress.remove(&sub_id);
        self.push_probe_banner("", -1.0);
        self.sync_full_ui();
        self.set_sub_notice(if cancelled {
            "Speed test stopped"
        } else {
            "Speed test complete"
        });
        push_logs_to_ui(&self.ui, &self.logs);
    }

    pub(super) fn handle_probe_tcp_all(&mut self) {
        let groups: Vec<(Uuid, Vec<Node>, EffectivePingConfig)> = self
            .subscriptions
            .iter()
            .filter_map(|s| {
                let filtered: Vec<Node> = s
                    .nodes
                    .iter()
                    .filter(|n| {
                        !s.is_node_archived(n) && !s.ping_excluded.contains(&node_exclusion_key(n))
                    })
                    .cloned()
                    .collect();
                (!filtered.is_empty())
                    .then(|| (s.id, filtered, self.effective_ping_config(Some(s))))
            })
            .collect();
        self.start_probe_groups(groups);
    }

    pub(super) fn handle_probe_url_all(&mut self) {
        let groups: Vec<(Uuid, Vec<Node>, EffectivePingConfig)> = self
            .subscriptions
            .iter()
            .filter_map(|s| {
                let filtered: Vec<Node> = s
                    .nodes
                    .iter()
                    .filter(|n| {
                        !s.is_node_archived(n) && !s.ping_excluded.contains(&node_exclusion_key(n))
                    })
                    .cloned()
                    .collect();
                if filtered.is_empty() {
                    return None;
                }
                let mut cfg = self.effective_ping_config(Some(s));
                if !matches!(
                    cfg.ping_type,
                    PingType::ViaProxyGet | PingType::ViaProxyHead
                ) {
                    cfg.ping_type = PingType::ViaProxyGet;
                }
                Some((s.id, filtered, cfg))
            })
            .collect();
        self.start_probe_groups(groups);
    }

    pub(super) fn set_probing(&self, probing: bool) {
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<AppData>().set_is_probing(probing);
        });
    }
}
