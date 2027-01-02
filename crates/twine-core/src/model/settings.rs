//! Top-level application settings persisted only on explicit user actions.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{AutoSelectGroup, AutoSelectIcon, AutoSelectListMode, DnsConfig, ProxyMode};

/// User-selectable proxy core strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoreMode {
    /// Automatic selection: `sing-box` standalone for compatible nodes, `sing-box -> xray` tandem for `xhttp`/Xray-only nodes.
    #[default]
    Auto,
    /// Force `sing-box` only (warn on incompatible `xhttp` nodes).
    SingBox,
    /// Force pure `Xray-core` only.
    Xray,
}

/// Local traffic capture mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundMode {
    /// Windows System Proxy (`mixed` HTTP+SOCKS5 inbound on `127.0.0.1`).
    #[default]
    SystemProxy,
    /// System-wide TUN interface (via `twine-svc.exe` on Windows 11).
    Tun,
    /// Local `mixed` HTTP+SOCKS5 inbound on `127.0.0.1` without modifying Windows System Proxy or TUN.
    Mixed,
}

/// TCP/TLS packet fragmentation settings (Xray `freedom` fragment + `sing-box` native `tls.fragment`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentConfig {
    /// Enable packet fragmentation.
    #[serde(default)]
    pub enabled: bool,
    /// Target packet selector (`"1-3"`, `"tlshello"`, `"1-2"`, `"1-5"`).
    #[serde(default = "default_fragment_packets")]
    pub packets: String,
    /// Fragment chunk size range in bytes (e.g. `"50-100"`).
    #[serde(default = "default_fragment_length")]
    pub length: String,
    /// Delay range between fragments in milliseconds (e.g. `"10-20"`).
    #[serde(default = "default_fragment_interval")]
    pub interval: String,
    /// Maximum split count/range per packet sequence (e.g. `"100-200"`).
    #[serde(default = "default_fragment_max_split")]
    pub max_split: String,
}

fn default_fragment_packets() -> String {
    "1-3".to_owned()
}

fn default_fragment_length() -> String {
    "50-100".to_owned()
}

fn default_fragment_interval() -> String {
    "10-20".to_owned()
}

fn default_fragment_max_split() -> String {
    "100-200".to_owned()
}

impl Default for FragmentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            packets: default_fragment_packets(),
            length: default_fragment_length(),
            interval: default_fragment_interval(),
            max_split: default_fragment_max_split(),
        }
    }
}

/// UDP/packet noise injection settings (Xray `freedom` `noises` via `dialerProxy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoiseConfig {
    /// Enable decoy noise packets.
    #[serde(default)]
    pub enabled: bool,
    /// Noise payload generator (`"rand"`, `"str"`, `"base64"`, `"hex"`).
    #[serde(default = "default_noise_type")]
    pub noise_type: String,
    /// Noise packet size range (`"10-20"` for `rand`) or literal payload (`str`/`base64`/`hex`).
    #[serde(default = "default_noise_packet")]
    pub packet: String,
    /// Delay range between noise bursts in milliseconds (e.g. `"10-16"`).
    #[serde(default = "default_noise_delay")]
    pub delay: String,
    /// Target address family (`"ip"`, `"ipv4"`, `"ipv6"`).
    #[serde(default = "default_noise_apply_to")]
    pub apply_to: String,
}

fn default_noise_type() -> String {
    "rand".to_owned()
}

fn default_noise_packet() -> String {
    "10-20".to_owned()
}

fn default_noise_delay() -> String {
    "10-16".to_owned()
}

fn default_noise_apply_to() -> String {
    "ip".to_owned()
}

impl Default for NoiseConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            noise_type: default_noise_type(),
            packet: default_noise_packet(),
            delay: default_noise_delay(),
            apply_to: default_noise_apply_to(),
        }
    }
}

/// Server list sorting strategy displayed on the Servers screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerSortOrder {
    /// Keep the provider's original order.
    #[default]
    Default,
    /// Alphabetical by server display name.
    Name,
    /// Lowest latency first (unprobed / timed-out nodes last).
    Ping,
    /// Highest download throughput first (untested nodes last).
    Speed,
}

/// Latency probing strategy (matching Happ options).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PingType {
    /// End-to-end HTTP GET through proxy core (`sing-box` / `xray`).
    #[default]
    ViaProxyGet,
    /// End-to-end HTTP HEAD through proxy core (`sing-box` / `xray`).
    ViaProxyHead,
    /// Direct TCP handshake RTT to server host:port.
    Tcp,
    /// Direct ICMP echo RTT to server IP/host.
    Icmp,
}

/// Request strategy used for `via Proxy` ping modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyPingMode {
    /// Two requests over the same kept-alive TLS session (best result).
    #[default]
    KeepAlive,
    /// Two requests with `Connection: close` (second benefits from DNS cache).
    Double,
}

/// Visual theme surface mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    /// Neutral charcoal dark surfaces (`#171717`).
    #[default]
    Dark,
    /// Pure black OLED dark surfaces (`#000000`).
    Oled,
    /// Clean neutral light surfaces (`#F3F3F3`).
    Light,
}

impl ThemeMode {
    /// Converts a UI selector index (`0 = Dark`, `1 = OLED Dark`, `2 = Light`) into [`ThemeMode`].
    #[must_use]
    pub const fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::Oled,
            2 => Self::Light,
            _ => Self::Dark,
        }
    }

    /// Returns the UI selector index (`0 = Dark`, `1 = OLED Dark`, `2 = Light`).
    #[must_use]
    pub const fn to_index(self) -> i32 {
        match self {
            Self::Dark => 0,
            Self::Oled => 1,
            Self::Light => 2,
        }
    }

    /// Returns `true` for dark-spectrum themes (`Dark` and `Oled`).
    #[must_use]
    pub const fn is_dark(self) -> bool {
        !matches!(self, Self::Light)
    }

    /// Returns `true` for `Oled`.
    #[must_use]
    pub const fn is_oled(self) -> bool {
        matches!(self, Self::Oled)
    }
}

/// Optional Windows 11 DWM window material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowMaterial {
    /// Standard opaque surfaces (default).
    #[default]
    Solid,
    /// Windows 11 Mica translucent wallpaper-tinted backdrop.
    Mica,
    /// Windows 11 Mica Alt (tabbed) translucent backdrop.
    MicaAlt,
    /// Windows 11 Acrylic frosted glass translucent backdrop.
    Acrylic,
}

impl WindowMaterial {
    /// Converts a UI selector index (`0 = Solid`, `1 = Mica`, `2 = Mica Alt`, `3 = Acrylic`) into [`WindowMaterial`].
    #[must_use]
    pub const fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::Mica,
            2 => Self::MicaAlt,
            3 => Self::Acrylic,
            _ => Self::Solid,
        }
    }

    /// Returns the UI selector index (`0 = Solid`, `1 = Mica`, `2 = Mica Alt`, `3 = Acrylic`).
    #[must_use]
    pub const fn to_index(self) -> i32 {
        match self {
            Self::Solid => 0,
            Self::Mica => 1,
            Self::MicaAlt => 2,
            Self::Acrylic => 3,
        }
    }
}

/// Curated accent palette persisted across themes (defaults to crimson/raspberry red).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccentColor {
    /// Rich raspberry-crimson red (default Twine brand accent).
    #[default]
    Crimson,
    /// Pure vermilion-ruby red.
    Ruby,
    /// Neutral emerald green.
    Emerald,
    /// Clean cobalt blue.
    Cobalt,
    /// Architectural violet.
    Violet,
    /// Warm studio amber.
    Amber,
}

impl AccentColor {
    /// Converts a UI swatch index (`0..=5`) into an [`AccentColor`].
    #[must_use]
    pub const fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::Ruby,
            2 => Self::Emerald,
            3 => Self::Cobalt,
            4 => Self::Violet,
            5 => Self::Amber,
            _ => Self::Crimson,
        }
    }

    /// Returns the UI swatch index (`0..=5`) for this accent color.
    #[must_use]
    pub const fn to_index(self) -> i32 {
        match self {
            Self::Crimson => 0,
            Self::Ruby => 1,
            Self::Emerald => 2,
            Self::Cobalt => 3,
            Self::Violet => 4,
            Self::Amber => 5,
        }
    }

    /// Returns the `(r, g, b)` accent color tuned for dark or light surfaces.
    #[must_use]
    pub const fn rgb(self, dark: bool) -> (u8, u8, u8) {
        match (self, dark) {
            (Self::Crimson, true) => (225, 54, 92),
            (Self::Crimson, false) => (196, 30, 71),
            (Self::Ruby, true) => (224, 72, 62),
            (Self::Ruby, false) => (194, 45, 37),
            (Self::Emerald, true) => (58, 185, 120),
            (Self::Emerald, false) => (31, 138, 84),
            (Self::Cobalt, true) => (76, 139, 245),
            (Self::Cobalt, false) => (37, 99, 235),
            (Self::Violet, true) => (155, 109, 255),
            (Self::Violet, false) => (124, 58, 237),
            (Self::Amber, true) => (229, 154, 46),
            (Self::Amber, false) => (180, 105, 14),
        }
    }
}

/// Built-in speed test download/upload providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeedTestProvider {
    /// Cloudflare 5 MB download + 2 MB upload probe.
    #[default]
    Cloudflare5Mb,
    /// Cloudflare 10 MB download + 4 MB upload probe.
    Cloudflare10Mb,
    /// `CacheFly` 10 MB download probe (capped read, download only).
    CacheFly10Mb,
    /// Speedtest by Ookla (auto-discovers nearest HTTPS server through the proxy for down + up).
    Ookla,
}

impl SpeedTestProvider {
    /// Returns `(download_url, max_download_bytes, upload_url, upload_bytes)`.
    #[must_use]
    pub const fn endpoints(self) -> (&'static str, usize, Option<&'static str>, usize) {
        match self {
            Self::Cloudflare5Mb => (
                "https://speed.cloudflare.com/__down?bytes=5000000",
                5_000_000,
                Some("https://speed.cloudflare.com/__up"),
                2_000_000,
            ),
            Self::Cloudflare10Mb => (
                "https://speed.cloudflare.com/__down?bytes=10000000",
                10_000_000,
                Some("https://speed.cloudflare.com/__up"),
                4_000_000,
            ),
            Self::CacheFly10Mb => (
                "https://cachefly.cachefly.net/10mb.test",
                8_000_000,
                None,
                0,
            ),
            Self::Ookla => (
                "https://www.speedtest.net/api/js/servers?engine=js&https_functional=true&limit=1",
                5_000_000,
                None,
                2_000_000,
            ),
        }
    }

    /// Returns the download URL and byte cap for this provider.
    #[must_use]
    pub const fn endpoint(self) -> (&'static str, usize) {
        let (dl, cap, _, _) = self.endpoints();
        (dl, cap)
    }
}

/// Configuration for the optional global auto-select strip shown above all subscriptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalAutoSelectConfig {
    /// Display the global auto-select strip above all subscriptions (`false` by default).
    #[serde(default)]
    pub enabled: bool,
    /// User-configurable global auto-select groups (custom name, icon, Include/Exclude list, keywords).
    #[serde(default)]
    pub groups: Vec<AutoSelectGroup>,
    /// Tracks whether legacy `std`/`lte` fields have already been migrated into `groups`.
    #[serde(default)]
    pub groups_migrated: bool,
    // Legacy read-only fields migrated once on load (never written back).
    #[serde(default, skip_serializing)]
    std_enabled: Option<bool>,
    #[serde(default, skip_serializing)]
    lte_enabled: Option<bool>,
    #[serde(default, skip_serializing)]
    excluded_std: Vec<String>,
    #[serde(default, skip_serializing)]
    excluded_lte: Vec<String>,
}

impl GlobalAutoSelectConfig {
    /// Migrates legacy `std`/`lte` global auto-select settings into `groups` once.
    ///
    /// Returns `true` if `groups` was modified and should be persisted.
    pub fn migrate_legacy(&mut self, has_lte_nodes: bool) -> bool {
        if self.groups_migrated {
            return false;
        }
        self.groups_migrated = true;
        if !self.groups.is_empty() {
            self.std_enabled = None;
            self.lte_enabled = None;
            self.excluded_std.clear();
            self.excluded_lte.clear();
            return true;
        }
        let mut auto =
            AutoSelectGroup::new("Auto", AutoSelectIcon::Compass, AutoSelectListMode::Exclude);
        auto.enabled = self.std_enabled.unwrap_or(true);
        auto.keys = std::mem::take(&mut self.excluded_std);
        self.groups.push(auto);

        let had_lte_excl = !self.excluded_lte.is_empty();
        if had_lte_excl || (self.lte_enabled == Some(true) && has_lte_nodes) {
            let mut lte =
                AutoSelectGroup::new("LTE", AutoSelectIcon::Signal, AutoSelectListMode::Include);
            lte.enabled = self.lte_enabled.unwrap_or(true);
            if had_lte_excl {
                lte.mode = AutoSelectListMode::Exclude;
                lte.keys = std::mem::take(&mut self.excluded_lte);
            } else {
                lte.keywords = vec!["lte".to_owned()];
            }
            self.groups.push(lte);
        }
        self.std_enabled = None;
        self.lte_enabled = None;
        true
    }

    /// Removes all stored global keys belonging to a deleted subscription across all groups.
    pub fn prune_subscription(&mut self, sub_id: Uuid) {
        for group in &mut self.groups {
            group.prune_subscription(sub_id);
        }
    }
}

impl Default for GlobalAutoSelectConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            groups: vec![AutoSelectGroup::default_auto()],
            groups_migrated: true,
            std_enabled: None,
            lte_enabled: None,
            excluded_std: Vec::new(),
            excluded_lte: Vec::new(),
        }
    }
}

/// Persistent user settings for Twine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    /// Selected core execution strategy.
    #[serde(default)]
    pub core_mode: CoreMode,
    /// Selected routing mode (`Rule` / `Global` / `Direct`).
    #[serde(default)]
    pub proxy_mode: ProxyMode,
    /// Traffic capture mode (`SystemProxy` / `Tun`).
    #[serde(default)]
    pub inbound_mode: InboundMode,
    /// Preferred local port for the `mixed` inbound in System Proxy mode.
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    /// DNS configuration.
    #[serde(default)]
    pub dns: DnsConfig,
    /// Traffic fragmentation settings.
    #[serde(default)]
    pub fragment: FragmentConfig,
    /// Packet noise injection settings.
    #[serde(default)]
    pub noise: NoiseConfig,
    /// Currently selected proxy node ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node_id: Option<Uuid>,
    /// Currently selected routing profile ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_routing_profile_id: Option<Uuid>,
    /// Minimize to the system tray on window close.
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    /// Optional user-configured `User-Agent` header for subscription fetches (`None` uses Twine's default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_user_agent: Option<String>,
    /// Whether to include a persistent per-install UUID in `X-HWID` when fetching subscriptions (`false` = disabled by default).
    #[serde(default)]
    pub send_hwid: bool,
    /// Stable random installation ID used only when `send_hwid` is explicitly enabled (never reads hardware serials).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_id: Option<Uuid>,
    /// Server list sorting order (`Default` / `Name` / `Ping` / `Speed` stub).
    #[serde(default)]
    pub server_sort_order: ServerSortOrder,
    /// Automatically refresh remote subscriptions when Twine starts.
    #[serde(default)]
    pub sub_auto_update_on_start: bool,
    /// Automatically TCP-ping servers when Twine starts.
    #[serde(default)]
    pub sub_auto_ping_on_start: bool,
    /// Global periodic auto-update interval in hours (`0` = disabled).
    #[serde(default)]
    pub sub_auto_update_interval_hours: u32,
    /// Default HTTP timeout in seconds when fetching subscriptions.
    #[serde(default = "default_sub_timeout_secs")]
    pub sub_timeout_secs: u64,
    /// Default latency probing method inherited by subscriptions.
    #[serde(default)]
    pub ping_type: PingType,
    /// Default `via Proxy` request mode (`KeepAlive` / `Double`).
    #[serde(default)]
    pub proxy_ping_mode: ProxyPingMode,
    /// Default URL used for `via Proxy` latency tests.
    #[serde(default = "default_ping_url")]
    pub ping_url: String,
    /// Default number of servers probed concurrently (`1..=64`).
    #[serde(default = "default_ping_concurrency")]
    pub ping_concurrency: u32,
    /// Default speed test download provider.
    #[serde(default)]
    pub speed_test_provider: SpeedTestProvider,
    /// Whether speed tests also measure latency by default.
    #[serde(default = "default_true")]
    pub speed_test_with_ping: bool,
    /// Selected UI accent color (defaults to raspberry-crimson).
    #[serde(default)]
    pub accent_color: AccentColor,
    /// Optional explicit dark/light theme override (`None` follows Windows system theme).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_dark: Option<bool>,
    /// Optional explicit 3-way theme mode (`Dark` / `Oled` / `Light`). Falls back to `theme_dark` if unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_mode: Option<ThemeMode>,
    /// Optional Windows 11 DWM backdrop material (`Solid` by default, `Mica`, `MicaAlt`).
    #[serde(default)]
    pub window_material: WindowMaterial,
    /// Enable high-FPS animation pacing (1 ms OS timer resolution while window is visible).
    #[serde(default = "default_true")]
    pub high_refresh_rate: bool,
    /// Show the optional live traffic sparkline under speed metrics on the Hero screen (`false` by default).
    #[serde(default)]
    pub show_traffic_sparkline: bool,
    /// Show the optional on-demand Exit IP verification pill on the Hero screen (`false` by default).
    #[serde(default)]
    pub show_exit_ip_pill: bool,
    /// Optional global auto-select strip shown above all subscriptions (disabled by default).
    #[serde(default)]
    pub global_auto_select: GlobalAutoSelectConfig,
    /// Launch Twine automatically when Windows starts (`HKCU\...\Run`).
    #[serde(default)]
    pub autostart_enabled: bool,
    /// Start hidden in the system tray when launched via autostart / `--minimized`.
    #[serde(default)]
    pub start_minimized: bool,
    /// Automatically connect to the last selected server on application launch.
    #[serde(default)]
    pub auto_connect_on_start: bool,
    /// Register `twine://`, `vless://`, `happ://` protocol handlers under `HKCU`.
    #[serde(default)]
    pub deep_links_enabled: bool,
    /// Enable optional TUN Kill Switch (keep strict routing / block leak on unexpected core drop).
    #[serde(default)]
    pub kill_switch_enabled: bool,
    /// Enable global `Ctrl+Alt+T` Connect / Disconnect hotkey.
    #[serde(default)]
    pub global_hotkey_enabled: bool,
}

const fn default_mixed_port() -> u16 {
    2080
}

const fn default_true() -> bool {
    true
}

const fn default_sub_timeout_secs() -> u64 {
    20
}

fn default_ping_url() -> String {
    "https://www.gstatic.com/generate_204".to_owned()
}

const fn default_ping_concurrency() -> u32 {
    10
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            core_mode: CoreMode::Auto,
            proxy_mode: ProxyMode::Rule,
            inbound_mode: InboundMode::SystemProxy,
            mixed_port: default_mixed_port(),
            dns: DnsConfig::default(),
            fragment: FragmentConfig::default(),
            noise: NoiseConfig::default(),
            active_node_id: None,
            active_routing_profile_id: None,
            minimize_to_tray: true,
            subscription_user_agent: None,
            send_hwid: false,
            install_id: None,
            server_sort_order: ServerSortOrder::Default,
            sub_auto_update_on_start: false,
            sub_auto_ping_on_start: false,
            sub_auto_update_interval_hours: 0,
            sub_timeout_secs: default_sub_timeout_secs(),
            ping_type: PingType::default(),
            proxy_ping_mode: ProxyPingMode::default(),
            ping_url: default_ping_url(),
            ping_concurrency: default_ping_concurrency(),
            speed_test_provider: SpeedTestProvider::default(),
            speed_test_with_ping: true,
            accent_color: AccentColor::default(),
            theme_dark: None,
            theme_mode: None,
            window_material: WindowMaterial::Solid,
            high_refresh_rate: true,
            show_traffic_sparkline: false,
            show_exit_ip_pill: false,
            global_auto_select: GlobalAutoSelectConfig::default(),
            autostart_enabled: false,
            start_minimized: false,
            auto_connect_on_start: false,
            deep_links_enabled: false,
            kill_switch_enabled: false,
            global_hotkey_enabled: false,
        }
    }
}

impl AppSettings {
    /// Resolves the effective [`ThemeMode`], honoring `theme_mode`, legacy `theme_dark`, and OS default.
    #[must_use]
    pub const fn resolved_theme_mode(&self, system_dark: bool) -> ThemeMode {
        if let Some(mode) = self.theme_mode {
            return mode;
        }
        match self.theme_dark {
            Some(true) => ThemeMode::Dark,
            None if system_dark => ThemeMode::Dark,
            Some(false) | None => ThemeMode::Light,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_accent_is_crimson_and_high_fps_is_enabled() {
        let s = AppSettings::default();
        assert_eq!(s.accent_color, AccentColor::Crimson);
        assert_eq!(s.accent_color.to_index(), 0);
        assert!(s.high_refresh_rate);
        assert!(!s.show_traffic_sparkline);
        assert!(!s.show_exit_ip_pill);
        assert_eq!(s.theme_dark, None);
        assert!(!s.global_auto_select.enabled);
        assert_eq!(s.global_auto_select.groups.len(), 1);
        assert_eq!(s.global_auto_select.groups[0].name, "Auto");
        assert!(s.global_auto_select.groups[0].enabled);

        // Legacy JSON without new fields deserializes cleanly to Crimson + high_refresh_rate=true + global auto off.
        let mut legacy: AppSettings =
            serde_json::from_str("{}").expect("deserialize empty settings");
        assert_eq!(legacy.accent_color, AccentColor::Crimson);
        assert!(legacy.high_refresh_rate);
        assert!(!legacy.global_auto_select.enabled);
        assert!(!legacy.global_auto_select.migrate_legacy(false));
        assert_eq!(legacy.global_auto_select.groups.len(), 1);
        assert_eq!(legacy.global_auto_select.groups[0].name, "Auto");
    }

    #[test]
    fn global_auto_select_prunes_only_deleted_subscription() {
        let sub_a = Uuid::new_v4();
        let sub_b = Uuid::new_v4();
        let mut g1 =
            AutoSelectGroup::new("Main", AutoSelectIcon::Compass, AutoSelectListMode::Exclude);
        g1.keys = vec![
            format!("{sub_a}|FI|1.1.1.1|443"),
            format!("{sub_b}|DE|2.2.2.2|443"),
        ];
        let mut g2 =
            AutoSelectGroup::new("Custom", AutoSelectIcon::Bolt, AutoSelectListMode::Include);
        g2.keys = vec![format!("{sub_a}|FAST|3.3.3.3|443")];
        let mut cfg = GlobalAutoSelectConfig {
            enabled: true,
            groups: vec![g1, g2],
            groups_migrated: true,
            ..GlobalAutoSelectConfig::default()
        };
        cfg.prune_subscription(sub_a);
        assert_eq!(cfg.groups[0].keys, vec![format!("{sub_b}|DE|2.2.2.2|443")]);
        assert_eq!(cfg.groups[1].keys, Vec::<String>::new());
    }

    #[test]
    fn global_auto_select_migrates_legacy_std_and_lte_fields() {
        let raw = r#"{
            "enabled": true,
            "std_enabled": true,
            "lte_enabled": true,
            "excluded_std": ["sub|A|1.1.1.1|443"],
            "excluded_lte": ["sub|B|2.2.2.2|443"]
        }"#;
        let mut cfg: GlobalAutoSelectConfig = serde_json::from_str(raw).expect("parse legacy");
        assert!(cfg.migrate_legacy(true));
        assert_eq!(cfg.groups.len(), 2);
        assert_eq!(cfg.groups[0].name, "Auto");
        assert_eq!(cfg.groups[0].keys, vec!["sub|A|1.1.1.1|443"]);
        assert_eq!(cfg.groups[1].name, "LTE");
        assert_eq!(cfg.groups[1].keys, vec!["sub|B|2.2.2.2|443"]);
        assert!(!cfg.migrate_legacy(true));
    }

    #[test]
    fn accent_index_roundtrips() {
        for idx in 0..=5 {
            assert_eq!(AccentColor::from_index(idx).to_index(), idx);
        }
    }

    #[test]
    fn theme_mode_and_material_roundtrip_and_legacy_fallback() {
        for idx in 0..=2 {
            assert_eq!(ThemeMode::from_index(idx).to_index(), idx);
        }
        for idx in 0..=3 {
            assert_eq!(WindowMaterial::from_index(idx).to_index(), idx);
        }
        assert!(ThemeMode::Dark.is_dark());
        assert!(ThemeMode::Oled.is_dark());
        assert!(ThemeMode::Oled.is_oled());
        assert!(!ThemeMode::Light.is_dark());

        let legacy: AppSettings = serde_json::from_str(r#"{"theme_dark": false}"#).unwrap();
        assert_eq!(legacy.resolved_theme_mode(true), ThemeMode::Light);
        assert_eq!(legacy.window_material, WindowMaterial::Solid);

        let oled: AppSettings =
            serde_json::from_str(r#"{"theme_mode": "oled", "window_material": "mica_alt"}"#)
                .unwrap();
        assert_eq!(oled.resolved_theme_mode(false), ThemeMode::Oled);
        assert_eq!(oled.window_material, WindowMaterial::MicaAlt);
    }
}
