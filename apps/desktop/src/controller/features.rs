//! Controller submodule: `features` — `ThemeMode` (Dark/OLED/Light), `WindowMaterial` (Mica),
//! Floating Toasts, On-demand Exit IP verification, Favorites, Offline Route Tester,
//! 1-Click connection rules, By-App traffic breakdown, and Command Palette (`Ctrl+K`).

use super::*;
use crate::textures::render_halftone_bg_ex;
use crate::{AppTrafficItem, PaletteItem, ToastOverlay, TrafficBar};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use twine_core::builder::match_route;
use twine_core::model::{ThemeMode, WindowMaterial};
use twine_core::probe::{ExitIpInfo, check_exit_ip};
use twine_win::{configure_tray_flyout_hwnd_ex, set_window_material};

fn hwnd_of<T: ComponentHandle>(win: &T) -> Option<isize> {
    let handle = win.window().window_handle();
    let raw = handle.window_handle().ok()?;
    let RawWindowHandle::Win32(w) = raw.as_raw() else {
        return None;
    };
    Some(w.hwnd.get())
}

/// Builds a rolling 40-bar sparkline normalized against the window peak (minimum 8 KB/s floor
/// so tiny keepalive ticks stay visually calm).
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub(super) fn build_traffic_bars(hist: &TrafficHistory) -> Vec<TrafficBar> {
    const MAX_BARS: usize = 40;
    let all: Vec<TrafficSample> = hist.iter().copied().collect();
    let start = all.len().saturating_sub(MAX_BARS);
    let slice = &all[start..];
    let peak = slice
        .iter()
        .map(|s| s.down_bytes_per_sec.max(s.up_bytes_per_sec))
        .max()
        .unwrap_or(0)
        .max(8 * 1024) as f32;

    let mut out = Vec::with_capacity(MAX_BARS);
    for _ in slice.len()..MAX_BARS {
        out.push(TrafficBar {
            down_ratio: 0.0,
            up_ratio: 0.0,
        });
    }
    for s in slice {
        out.push(TrafficBar {
            down_ratio: (s.down_bytes_per_sec as f32 / peak).clamp(0.0, 1.0),
            up_ratio: (s.up_bytes_per_sec as f32 / peak).clamp(0.0, 1.0),
        });
    }
    out
}

/// Aggregates live sockets by `.exe` process name into [`AppTrafficItem`] rows sorted by bytes.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub(super) fn build_app_traffic_data(
    conns: &[ActiveConnection],
    filter_needle: &str,
) -> Vec<(String, i32, i32, i32, String, f32)> {
    let mut map: HashMap<String, (i32, i32, i32, u64)> = HashMap::new();
    let mut grand_total: u64 = 0;

    for c in conns {
        if !filter_needle.is_empty()
            && !c.process.to_ascii_lowercase().contains(filter_needle)
            && !c.host.to_ascii_lowercase().contains(filter_needle)
            && !c.rule.to_ascii_lowercase().contains(filter_needle)
            && !c.outbound.to_ascii_lowercase().contains(filter_needle)
        {
            continue;
        }
        let key = if c.process.trim().is_empty() {
            "Unknown".to_owned()
        } else {
            c.process.trim().to_owned()
        };
        let bytes = c.download_bytes.saturating_add(c.upload_bytes);
        grand_total = grand_total.saturating_add(bytes);
        let entry = map.entry(key).or_insert((0, 0, 0, 0));
        entry.0 += 1;
        if c.outbound.eq_ignore_ascii_case("direct") {
            entry.2 += 1;
        } else if !c.outbound.eq_ignore_ascii_case("block") {
            entry.1 += 1;
        }
        entry.3 = entry.3.saturating_add(bytes);
    }

    let mut rows: Vec<(String, i32, i32, i32, u64)> = map
        .into_iter()
        .map(|(proc_name, (sockets, proxy_c, direct_c, bytes))| {
            (proc_name, sockets, proxy_c, direct_c, bytes)
        })
        .collect();
    rows.sort_by(|a, b| b.4.cmp(&a.4).then_with(|| b.1.cmp(&a.1)));
    let denom = grand_total.max(1) as f32;

    rows.into_iter()
        .take(80)
        .map(|(proc_name, sockets, proxy_c, direct_c, bytes)| {
            let ratio = (bytes as f32 / denom).clamp(0.0, 1.0);
            (
                proc_name,
                sockets,
                proxy_c,
                direct_c,
                format_bytes(bytes),
                ratio,
            )
        })
        .collect()
}

pub(super) fn materialize_app_traffic_items(
    rows: Vec<(String, i32, i32, i32, String, f32)>,
    icons: Vec<Option<IconRgba>>,
) -> Vec<AppTrafficItem> {
    rows.into_iter()
        .zip(icons)
        .map(
            |(
                (process, socket_count, proxy_count, direct_count, traffic_text, share_ratio),
                icon_opt,
            )| {
                let (has_icon, icon) = if let Some((w, h, rgba)) = icon_opt {
                    let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&rgba, w, h);
                    (true, Image::from_rgba8(buf))
                } else {
                    (false, Image::default())
                };
                AppTrafficItem {
                    process: SharedString::from(process),
                    icon,
                    has_icon,
                    socket_count,
                    proxy_count,
                    direct_count,
                    traffic_text: SharedString::from(traffic_text),
                    share_ratio,
                }
            },
        )
        .collect()
}

impl Controller {
    pub(super) fn show_toast(&self, kind: i32, msg: impl Into<String>) {
        let message = msg.into();
        if message.trim().is_empty() {
            return;
        }
        let gen_id = self.toast_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let ttl = if kind >= 3 {
            Duration::from_millis(4500)
        } else {
            Duration::from_millis(2800)
        };
        let ui_set = self.ui.clone();
        let _ = ui_set.upgrade_in_event_loop(move |win| {
            let toast = win.global::<ToastOverlay>();
            toast.set_kind(kind);
            toast.set_message(message.into());
            toast.set_seq(toast.get_seq() + 1);
            toast.set_open(true);
        });
        let gens = Arc::clone(&self.toast_gen);
        let ui_clear = self.ui.clone();
        tokio::spawn(async move {
            tokio::time::sleep(ttl).await;
            if gens.load(Ordering::SeqCst) == gen_id {
                let _ = ui_clear.upgrade_in_event_loop(move |win| {
                    win.global::<ToastOverlay>().set_open(false);
                });
            }
        });
    }

    pub(super) fn handle_theme_mode_changed(&mut self, idx: i32) {
        let mode = ThemeMode::from_index(idx);
        let dark = mode.is_dark();
        let oled = mode.is_oled();
        self.theme_mode = mode;
        self.dark_mode = dark;
        self.settings.theme_mode = Some(mode);
        self.settings.theme_dark = Some(dark);
        let _ = self.store.save_settings(&self.settings);

        let accent_rgb = self.accent_rgb();
        let is_connected = self.is_connected();
        let dial_state = if is_connected {
            DialState::Connected
        } else {
            DialState::Disconnected
        };
        let mode_idx = mode.to_index();
        let material_idx = self.settings.window_material.to_index();
        let accent_idx = self.settings.accent_color.to_index();
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let theme = win.global::<crate::Theme>();
            theme.set_theme_mode(mode_idx);
            theme.set_dark_mode(dark);
            if let Some(hwnd) = hwnd_of(&win) {
                set_window_material(hwnd, material_idx, dark, oled);
            }
            let scale = win.window().scale_factor().max(1.0);
            let data = win.global::<AppData>();
            let (img, exact_w, exact_h) = render_halftone_bg_ex(600.0, 640.0, scale, dark, oled);
            data.set_halftone_bg(img);
            data.set_halftone_logical_w(exact_w);
            data.set_halftone_logical_h(exact_h);
            data.set_dial_ticks(render_dial_ticks(dial_state, dark, accent_rgb, scale));
        });
        let _ = self.tray.upgrade_in_event_loop(move |tray| {
            let theme = tray.global::<crate::Theme>();
            theme.set_theme_mode(mode_idx);
            theme.set_dark_mode(dark);
            theme.set_accent_idx(accent_idx);
            if let Some(hwnd) = hwnd_of(&tray) {
                configure_tray_flyout_hwnd_ex(hwnd, dark, oled);
            }
        });
        self.refresh_accent_visuals();
    }

    pub(super) fn handle_window_material_changed(&mut self, idx: i32) {
        let material = WindowMaterial::from_index(idx);
        self.settings.window_material = material;
        let _ = self.store.save_settings(&self.settings);
        let dark = self.dark_mode;
        let oled = self.theme_mode.is_oled();
        let mat_idx = material.to_index();
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<crate::Theme>().set_window_material(mat_idx);
            if let Some(hwnd) = hwnd_of(&win) {
                set_window_material(hwnd, mat_idx, dark, oled);
            }
        });
        let _ = self.tray.upgrade_in_event_loop(move |tray| {
            tray.global::<crate::Theme>().set_window_material(mat_idx);
        });
        let label = match material {
            WindowMaterial::Solid => "Window material: Solid",
            WindowMaterial::Mica => "Window material: Mica (Win11)",
            WindowMaterial::MicaAlt => "Window material: Mica Alt (Win11)",
            WindowMaterial::Acrylic => "Window material: Acrylic (Win11)",
        };
        self.show_toast(0, label);
    }

    pub(super) fn handle_check_exit_ip(&self) {
        if !self.is_connected() {
            self.show_toast(2, "Connect first to verify Exit IP");
            return;
        }
        let socks_port = match self.settings.inbound_mode {
            InboundMode::SystemProxy | InboundMode::Mixed => Some(self.settings.mixed_port),
            InboundMode::Tun => None,
        };
        let _ = self.ui.upgrade_in_event_loop(|win| {
            let data = win.global::<AppData>();
            data.set_exit_ip_checking(true);
            data.set_exit_ip_error("".into());
        });
        let tx = self.cmd_tx.clone();
        tokio::spawn(async move {
            let result = check_exit_ip(socks_port).await;
            let _ = tx.send(UiCommand::ExitIpDone(result));
        });
    }

    pub(super) fn handle_clear_exit_ip(&self) {
        let _ = self.ui.upgrade_in_event_loop(|win| {
            let data = win.global::<AppData>();
            data.set_exit_ip_checking(false);
            data.set_exit_ip_address("".into());
            data.set_exit_ip_country_code("".into());
            data.set_exit_ip_location("".into());
            data.set_exit_ip_latency("".into());
            data.set_exit_ip_error("".into());
        });
    }

    pub(super) fn handle_set_show_traffic_sparkline(&mut self, enabled: bool) {
        self.settings.show_traffic_sparkline = enabled;
        let _ = self.store.save_settings(&self.settings);
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<AppData>()
                .set_settings_show_traffic_sparkline(enabled);
        });
    }

    pub(super) fn handle_set_show_exit_ip_pill(&mut self, enabled: bool) {
        self.settings.show_exit_ip_pill = enabled;
        let _ = self.store.save_settings(&self.settings);
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_settings_show_exit_ip_pill(enabled);
            if !enabled {
                data.set_exit_ip_checking(false);
                data.set_exit_ip_address("".into());
                data.set_exit_ip_country_code("".into());
                data.set_exit_ip_location("".into());
                data.set_exit_ip_latency("".into());
                data.set_exit_ip_error("".into());
            }
        });
    }

    pub(super) fn handle_exit_ip_done(&self, result: Result<ExitIpInfo, String>) {
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_exit_ip_checking(false);
            match result {
                Ok(info) => {
                    data.set_exit_ip_address(info.ip.into());
                    data.set_exit_ip_country_code(info.country_code.clone().into());
                    data.set_exit_ip_flag(render_country_flag(&info.country_code));
                    data.set_exit_ip_location(info.city.into());
                    data.set_exit_ip_latency(format!("{} ms", info.latency_ms).into());
                    data.set_exit_ip_error("".into());
                }
                Err(_) => {
                    data.set_exit_ip_error("IP check failed".into());
                }
            }
        });
    }

    pub(super) fn handle_toggle_favorite_node(&mut self, sub_id_str: &str, node_id_str: &str) {
        let (Ok(sub_id), Ok(node_id)) = (Uuid::parse_str(sub_id_str), Uuid::parse_str(node_id_str))
        else {
            return;
        };
        let Some(sub) = self.subscriptions.iter_mut().find(|s| s.id == sub_id) else {
            return;
        };
        let Some(node) = sub.nodes.iter().find(|n| n.id == node_id) else {
            return;
        };
        let key = node_exclusion_key(node);
        let name = node.name.clone();
        let added = if let Some(pos) = sub.favorite_nodes.iter().position(|k| k == &key) {
            sub.favorite_nodes.remove(pos);
            false
        } else {
            sub.favorite_nodes.push(key);
            true
        };
        let _ = self.store.save_subscriptions(&self.subscriptions);
        self.sync_full_ui();
        if added {
            self.show_toast(1, format!("Added to Favorites: {name}"));
        } else {
            self.show_toast(0, format!("Removed from Favorites: {name}"));
        }
    }

    pub(super) fn handle_toggle_favorites_collapsed(&mut self) {
        self.favorites_collapsed = !self.favorites_collapsed;
        let collapsed = self.favorites_collapsed;
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<AppData>().set_favorites_collapsed(collapsed);
        });
    }

    pub(super) fn handle_test_route(&self, raw_query: &str) {
        let query = raw_query.trim();
        if query.is_empty() {
            let _ = self.ui.upgrade_in_event_loop(|win| {
                let data = win.global::<AppData>();
                data.set_route_test_result("".into());
                data.set_route_test_action("".into());
                data.set_route_test_rule_id("".into());
            });
            return;
        }
        let Some(profile) = self.routing_profiles.get(self.active_routing_index()) else {
            return;
        };
        let m = match_route(profile, self.settings.proxy_mode, query);
        let action_label = match m.action {
            RuleAction::Proxy => "PROXY",
            RuleAction::Direct => "DIRECT",
            RuleAction::Block => "BLOCK",
        };
        let action_pretty = match m.action {
            RuleAction::Proxy => "Proxy",
            RuleAction::Direct => "Direct",
            RuleAction::Block => "Block",
        };
        let summary = if m.matched_entry.is_empty() {
            format!("→ {action_pretty} · {}", m.matched_rule_name)
        } else {
            format!(
                "→ {action_pretty} · {} ({})",
                m.matched_rule_name, m.matched_entry
            )
        };
        let rule_id = m
            .matched_rule_id
            .map_or_else(String::new, |id| id.to_string());
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            let data = win.global::<AppData>();
            data.set_route_test_result(summary.into());
            data.set_route_test_action(action_label.into());
            data.set_route_test_rule_id(rule_id.into());
        });
    }

    pub(super) async fn handle_quick_add_conn_rule(
        &mut self,
        kind: &str,
        raw_value: &str,
        action_idx: i32,
    ) {
        let action = match action_idx {
            1 => RuleAction::Direct,
            2 => RuleAction::Block,
            _ => RuleAction::Proxy,
        };
        let action_label = match action {
            RuleAction::Proxy => "Proxy",
            RuleAction::Direct => "Direct",
            RuleAction::Block => "Block",
        };
        let clean_value = if kind == "suffix" {
            let trimmed = raw_value.trim();
            // Strip `:port` from IPv4/domain destinations (leave IPv6 untouched if bracketless).
            let stripped = trimmed
                .rsplit_once(':')
                .map_or(trimmed, |(h, p)| {
                    if p.chars().all(|c| c.is_ascii_digit()) {
                        h
                    } else {
                        trimmed
                    }
                })
                .trim_matches(['[', ']'])
                .trim_start_matches('.')
                .to_ascii_lowercase();
            if stripped.is_empty() {
                return;
            }
            stripped
        } else {
            let v = raw_value.trim().to_owned();
            if v.is_empty() || v == "—" || v == "Unknown" {
                return;
            }
            v
        };

        let is_ip = clean_value.parse::<IpAddr>().is_ok();
        let entry_kind = if kind == "process" {
            "process"
        } else if is_ip {
            "ip/cidr"
        } else {
            "suffix"
        };

        let rule_name = format!("Quick Rules ({action_label})");
        let prof_idx = self.active_routing_index();
        let Some(profile) = self.routing_profiles.get_mut(prof_idx) else {
            return;
        };
        let target_pos = if let Some(pos) = profile
            .rules
            .iter()
            .position(|r| r.name == rule_name && r.action == action)
        {
            pos
        } else {
            let new_rule = RoutingRule::new(rule_name, action);
            profile.rules.insert(0, new_rule);
            0
        };
        let rule = &mut profile.rules[target_pos];
        let target_vec = match entry_kind {
            "process" => &mut rule.process_names,
            "ip/cidr" => &mut rule.ip_cidrs,
            _ => &mut rule.domain_suffixes,
        };
        let already = target_vec
            .iter()
            .any(|v| v.eq_ignore_ascii_case(&clean_value));
        if !already {
            target_vec.push(clean_value.clone());
        }

        let _ = self.store.save_routing_profiles(&self.routing_profiles);
        self.sync_full_ui();
        if already {
            self.show_toast(0, format!("Already routed → {action_label}: {clean_value}"));
        } else {
            self.show_toast(1, format!("Added rule: {clean_value} → {action_label}"));
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
        }
    }

    pub(super) fn build_favorite_node_rows(&self, active_id: Option<Uuid>) -> Vec<NodeRowData> {
        let mut out = Vec::new();
        for sub in &self.subscriptions {
            for n in &sub.nodes {
                if sub.is_node_archived(n) || !sub.is_node_favorite(n) {
                    continue;
                }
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
                out.push(NodeRowData {
                    id: n.id.to_string(),
                    sub_id: sub.id.to_string(),
                    name: clean_name,
                    country_code: country_code.unwrap_or_default(),
                    server: format!("{}:{}", n.server, n.port),
                    badge: format_happ_badge(n),
                    is_tandem: n.requires_xray(),
                    selected: active_id == Some(n.id),
                    favorite: true,
                    ping_text,
                    ping_tier,
                    speed_text,
                });
            }
        }
        out
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn handle_refresh_command_palette(&self, raw_query: &str) {
        let q = raw_query.trim().to_ascii_lowercase();
        let mut items: Vec<PaletteItem> = Vec::new();

        let is_connected = self.is_connected();
        let actions: [(&str, &str, &str, &str, bool); 15] = [
            (
                "act:connect",
                if is_connected {
                    "Disconnect"
                } else {
                    "Connect"
                },
                "Toggle active VPN/proxy tunnel",
                "Ctrl+Shift+C",
                is_connected,
            ),
            (
                "act:ping",
                "Ping all servers",
                "Run latency check across subscriptions",
                "",
                false,
            ),
            (
                "act:ip",
                "Verify Exit IP",
                "Check current public IP and location",
                "",
                false,
            ),
            (
                "act:mode:rule",
                "Routing mode: Rule",
                "Evaluate profile rules & presets",
                "",
                self.settings.proxy_mode == ProxyMode::Rule,
            ),
            (
                "act:mode:global",
                "Routing mode: Global",
                "Proxy all non-private traffic",
                "",
                self.settings.proxy_mode == ProxyMode::Global,
            ),
            (
                "act:mode:direct",
                "Routing mode: Direct",
                "Bypass proxy for all traffic",
                "",
                self.settings.proxy_mode == ProxyMode::Direct,
            ),
            (
                "act:in:proxy",
                "Inbound: System Proxy",
                "Windows WinINet HTTP/SOCKS5 proxy",
                "",
                self.settings.inbound_mode == InboundMode::SystemProxy,
            ),
            (
                "act:in:tun",
                "Inbound: TUN",
                "Full system-wide IPv4 + IPv6 interface",
                "",
                self.settings.inbound_mode == InboundMode::Tun,
            ),
            (
                "act:in:mixed",
                "Inbound: Mixed Port",
                "Local SOCKS5/HTTP without touching system proxy",
                "",
                self.settings.inbound_mode == InboundMode::Mixed,
            ),
            (
                "act:theme:dark",
                "Theme: Dark",
                "Neutral charcoal dark surfaces",
                "",
                self.theme_mode == ThemeMode::Dark,
            ),
            (
                "act:theme:oled",
                "Theme: OLED Dark",
                "Pure #000000 black surfaces",
                "",
                self.theme_mode == ThemeMode::Oled,
            ),
            (
                "act:theme:light",
                "Theme: Light",
                "Clean neutral light surfaces",
                "",
                self.theme_mode == ThemeMode::Light,
            ),
            (
                "act:mat:solid",
                "Material: Solid",
                "Opaque surfaces (default)",
                "",
                self.settings.window_material == WindowMaterial::Solid,
            ),
            (
                "act:mat:mica",
                "Material: Mica",
                "Windows 11 wallpaper-tinted backdrop",
                "",
                self.settings.window_material == WindowMaterial::Mica,
            ),
            (
                "act:mat:acrylic",
                "Material: Acrylic",
                "Windows 11 frosted glass translucency",
                "",
                self.settings.window_material == WindowMaterial::Acrylic,
            ),
        ];

        for (id, label, subtitle, badge, active) in actions {
            if q.is_empty()
                || label.to_ascii_lowercase().contains(&q)
                || subtitle.to_ascii_lowercase().contains(&q)
            {
                items.push(PaletteItem {
                    id: id.into(),
                    kind: "action".into(),
                    label: label.into(),
                    subtitle: subtitle.into(),
                    badge: if active {
                        "ACTIVE".into()
                    } else {
                        badge.into()
                    },
                    active,
                });
            }
        }

        let active_prof_id = self
            .routing_profiles
            .get(self.active_routing_index())
            .map(|p| p.id);
        for prof in &self.routing_profiles {
            if q.is_empty() || prof.name.to_ascii_lowercase().contains(&q) {
                let active = Some(prof.id) == active_prof_id;
                items.push(PaletteItem {
                    id: format!("prof:{}", prof.id).into(),
                    kind: "profile".into(),
                    label: SharedString::from(&prof.name),
                    subtitle: "Switch active routing profile".into(),
                    badge: if active { "ACTIVE".into() } else { "".into() },
                    active,
                });
            }
        }

        let active_id = self.settings.active_node_id;
        for sub in &self.subscriptions {
            for n in &sub.nodes {
                if sub.is_node_archived(n) {
                    continue;
                }
                let (clean, _) = split_flag_code(&n.name);
                let sub_title = sub.custom_name.as_deref().unwrap_or(&sub.name);
                if q.is_empty()
                    || clean.to_ascii_lowercase().contains(&q)
                    || n.name.to_ascii_lowercase().contains(&q)
                    || n.server.to_ascii_lowercase().contains(&q)
                {
                    let (ping_text, _) = self
                        .node_pings
                        .get(&n.id)
                        .copied()
                        .unwrap_or(PingStatus::Untested)
                        .display();
                    let active = self.active_auto.is_none() && active_id == Some(n.id);
                    items.push(PaletteItem {
                        id: format!("node:{}", n.id).into(),
                        kind: "server".into(),
                        label: SharedString::from(clean),
                        subtitle: SharedString::from(format!(
                            "{sub_title} · {}",
                            format_happ_badge(n)
                        )),
                        badge: if active && ping_text.is_empty() {
                            "ACTIVE".into()
                        } else {
                            SharedString::from(ping_text)
                        },
                        active,
                    });
                }
            }
        }

        items.truncate(60);
        let _ = self.ui.upgrade_in_event_loop(move |win| {
            win.global::<AppData>()
                .set_cmd_palette_items(ModelRc::new(VecModel::from(items)));
        });
    }

    pub(super) async fn handle_run_command_palette(&mut self, id: &str) {
        if let Some(node_id) = id.strip_prefix("node:") {
            self.handle_select_node(node_id).await;
            return;
        }
        if let Some(prof_id) = id.strip_prefix("prof:") {
            self.handle_activate_routing_profile(prof_id).await;
            return;
        }
        match id {
            "act:connect" => self.handle_toggle_connect().await,
            "act:ping" => self.handle_probe_url_all(),
            "act:ip" => self.handle_check_exit_ip(),
            "act:mode:rule" => self.handle_set_proxy_mode(0).await,
            "act:mode:global" => self.handle_set_proxy_mode(1).await,
            "act:mode:direct" => self.handle_set_proxy_mode(2).await,
            "act:in:proxy" => self.handle_set_inbound_mode(0).await,
            "act:in:tun" => self.handle_set_inbound_mode(1).await,
            "act:in:mixed" => self.handle_set_inbound_mode(2).await,
            "act:theme:dark" => self.apply_theme_from_palette(0),
            "act:theme:oled" => self.apply_theme_from_palette(1),
            "act:theme:light" => self.apply_theme_from_palette(2),
            "act:mat:solid" => self.handle_window_material_changed(0),
            "act:mat:mica" => self.handle_window_material_changed(1),
            "act:mat:acrylic" => self.handle_window_material_changed(3),
            _ => {}
        }
    }

    fn apply_theme_from_palette(&mut self, mode_idx: i32) {
        self.handle_theme_mode_changed(mode_idx);
        let label = match mode_idx {
            1 => "Theme: OLED Dark",
            2 => "Theme: Light",
            _ => "Theme: Dark",
        };
        self.show_toast(0, label);
    }
}
