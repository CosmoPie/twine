//! Versioned full configuration backup & restore (zero background disk writes).

use serde::{Deserialize, Serialize};

use crate::model::{
    AccentColor, AppSettings, CoreMode, DnsConfig, FragmentConfig, InboundMode, NoiseConfig,
    PingType, ProxyMode, ProxyPingMode, RoutingProfile, ServerSortOrder, SpeedTestProvider,
    Subscription,
};

/// Settings-only portable JSON envelope (strictly ZERO user data: no subscriptions,
/// servers, routing profiles, active node IDs, or install UUID).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwineSettingsExportV1 {
    /// Schema version (`1`).
    pub schema_version: u32,
    pub core_mode: CoreMode,
    pub proxy_mode: ProxyMode,
    pub inbound_mode: InboundMode,
    pub mixed_port: u16,
    pub dns: DnsConfig,
    pub fragment: FragmentConfig,
    pub noise: NoiseConfig,
    pub minimize_to_tray: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_user_agent: Option<String>,
    pub send_hwid: bool,
    pub server_sort_order: ServerSortOrder,
    pub sub_auto_update_on_start: bool,
    pub sub_auto_ping_on_start: bool,
    pub sub_auto_update_interval_hours: u32,
    pub sub_timeout_secs: u64,
    pub ping_type: PingType,
    pub proxy_ping_mode: ProxyPingMode,
    pub ping_url: String,
    pub ping_concurrency: u32,
    pub speed_test_provider: SpeedTestProvider,
    pub speed_test_with_ping: bool,
    pub accent_color: AccentColor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_dark: Option<bool>,
    pub high_refresh_rate: bool,
    pub autostart_enabled: bool,
    pub start_minimized: bool,
    pub auto_connect_on_start: bool,
    pub deep_links_enabled: bool,
    pub kill_switch_enabled: bool,
    pub global_hotkey_enabled: bool,
}

impl TwineSettingsExportV1 {
    /// Current settings-export schema version.
    pub const CURRENT_VERSION: u32 = 1;

    /// Extracts only non-sensitive app preferences from `settings`.
    #[must_use]
    pub fn from_settings(s: &AppSettings) -> Self {
        Self {
            schema_version: Self::CURRENT_VERSION,
            core_mode: s.core_mode,
            proxy_mode: s.proxy_mode,
            inbound_mode: s.inbound_mode,
            mixed_port: s.mixed_port,
            dns: s.dns.clone(),
            fragment: s.fragment.clone(),
            noise: s.noise.clone(),
            minimize_to_tray: s.minimize_to_tray,
            subscription_user_agent: s.subscription_user_agent.clone(),
            send_hwid: s.send_hwid,
            server_sort_order: s.server_sort_order,
            sub_auto_update_on_start: s.sub_auto_update_on_start,
            sub_auto_ping_on_start: s.sub_auto_ping_on_start,
            sub_auto_update_interval_hours: s.sub_auto_update_interval_hours,
            sub_timeout_secs: s.sub_timeout_secs,
            ping_type: s.ping_type,
            proxy_ping_mode: s.proxy_ping_mode,
            ping_url: s.ping_url.clone(),
            ping_concurrency: s.ping_concurrency,
            speed_test_provider: s.speed_test_provider,
            speed_test_with_ping: s.speed_test_with_ping,
            accent_color: s.accent_color,
            theme_dark: s.theme_dark,
            high_refresh_rate: s.high_refresh_rate,
            autostart_enabled: s.autostart_enabled,
            start_minimized: s.start_minimized,
            auto_connect_on_start: s.auto_connect_on_start,
            deep_links_enabled: s.deep_links_enabled,
            kill_switch_enabled: s.kill_switch_enabled,
            global_hotkey_enabled: s.global_hotkey_enabled,
        }
    }

    /// Applies these preferences onto `target` while leaving all user data intact
    /// (`active_node_id`, `active_routing_profile_id`, `install_id`, `global_auto_select`).
    pub fn apply_into(&self, target: &mut AppSettings) {
        target.core_mode = self.core_mode;
        target.proxy_mode = self.proxy_mode;
        target.inbound_mode = self.inbound_mode;
        target.mixed_port = self.mixed_port;
        target.dns = self.dns.clone();
        target.fragment = self.fragment.clone();
        target.noise = self.noise.clone();
        target.minimize_to_tray = self.minimize_to_tray;
        target
            .subscription_user_agent
            .clone_from(&self.subscription_user_agent);
        target.send_hwid = self.send_hwid;
        target.server_sort_order = self.server_sort_order;
        target.sub_auto_update_on_start = self.sub_auto_update_on_start;
        target.sub_auto_ping_on_start = self.sub_auto_ping_on_start;
        target.sub_auto_update_interval_hours = self.sub_auto_update_interval_hours;
        target.sub_timeout_secs = self.sub_timeout_secs;
        target.ping_type = self.ping_type;
        target.proxy_ping_mode = self.proxy_ping_mode;
        target.ping_url.clone_from(&self.ping_url);
        target.ping_concurrency = self.ping_concurrency;
        target.speed_test_provider = self.speed_test_provider;
        target.speed_test_with_ping = self.speed_test_with_ping;
        target.accent_color = self.accent_color;
        target.theme_dark = self.theme_dark;
        target.high_refresh_rate = self.high_refresh_rate;
        target.autostart_enabled = self.autostart_enabled;
        target.start_minimized = self.start_minimized;
        target.auto_connect_on_start = self.auto_connect_on_start;
        target.deep_links_enabled = self.deep_links_enabled;
        target.kill_switch_enabled = self.kill_switch_enabled;
        target.global_hotkey_enabled = self.global_hotkey_enabled;
    }

    /// Serializes this settings-only export to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Parses and semantically validates/sanitizes a settings-only JSON string.
    pub fn from_json(raw: &str) -> Result<Self, String> {
        let mut parsed: Self = serde_json::from_str(raw.trim())
            .map_err(|err| format!("Invalid settings JSON: {err}"))?;
        if parsed.schema_version != Self::CURRENT_VERSION {
            return Err(format!(
                "Unsupported settings schema version: {}",
                parsed.schema_version
            ));
        }
        parsed.sanitize();
        Ok(parsed)
    }

    /// Clamps numeric bounds and rejects unsafe/non-HTTP(S) URLs on untrusted imported settings.
    pub fn sanitize(&mut self) {
        self.mixed_port = self.mixed_port.max(1024);
        self.sub_timeout_secs = self.sub_timeout_secs.clamp(3, 120);
        self.ping_concurrency = self.ping_concurrency.clamp(1, 64);
        self.sub_auto_update_interval_hours = self.sub_auto_update_interval_hours.min(720);
        if crate::parser::fetcher::validate_remote_url_static(&self.ping_url, false).is_err() {
            crate::probe::DEFAULT_URL_TEST_TARGET.clone_into(&mut self.ping_url);
        }
        if self.dns.remote_server.trim().is_empty() {
            "1.1.1.1".clone_into(&mut self.dns.remote_server);
        }
        if self.dns.direct_server.trim().is_empty() {
            "1.1.1.1".clone_into(&mut self.dns.direct_server);
        }
    }
}

/// Portable JSON backup envelope capturing Twine's full user state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwineBackupV1 {
    /// Schema version (`1`).
    pub schema_version: u32,
    /// Top-level application settings.
    pub settings: AppSettings,
    /// All subscriptions (including archived servers, exclusions, and custom auto-select groups).
    pub subscriptions: Vec<Subscription>,
    /// All routing profiles.
    pub routing_profiles: Vec<RoutingProfile>,
}

impl TwineBackupV1 {
    /// Current backup schema version.
    pub const CURRENT_VERSION: u32 = 1;

    /// Creates a new version-1 backup snapshot.
    #[must_use]
    pub const fn new(
        settings: AppSettings,
        subscriptions: Vec<Subscription>,
        routing_profiles: Vec<RoutingProfile>,
    ) -> Self {
        Self {
            schema_version: Self::CURRENT_VERSION,
            settings,
            subscriptions,
            routing_profiles,
        }
    }

    /// Serializes this backup into pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Parses and semantically validates/sanitizes a backup JSON string.
    pub fn from_json(raw: &str) -> Result<Self, String> {
        let mut parsed: Self = serde_json::from_str(raw.trim())
            .map_err(|err| format!("Invalid backup JSON: {err}"))?;
        if parsed.schema_version != Self::CURRENT_VERSION {
            return Err(format!(
                "Unsupported backup schema version: {}",
                parsed.schema_version
            ));
        }
        parsed.sanitize()?;
        Ok(parsed)
    }

    /// Clamps settings bounds, validates URLs against SSRF schemes, and checks routing CIDRs.
    pub fn sanitize(&mut self) -> Result<(), String> {
        self.settings.mixed_port = self.settings.mixed_port.max(1024);
        self.settings.sub_timeout_secs = self.settings.sub_timeout_secs.clamp(3, 120);
        self.settings.ping_concurrency = self.settings.ping_concurrency.clamp(1, 64);
        self.settings.sub_auto_update_interval_hours =
            self.settings.sub_auto_update_interval_hours.min(720);
        if crate::parser::fetcher::validate_remote_url_static(&self.settings.ping_url, false)
            .is_err()
        {
            crate::probe::DEFAULT_URL_TEST_TARGET.clone_into(&mut self.settings.ping_url);
        }
        for sub in &mut self.subscriptions {
            if let Some(ref u) = sub.url
                && crate::parser::fetcher::validate_remote_url_static(u, false).is_err()
            {
                sub.url = None;
            }
            if let Some(ref p) = sub.ping_url
                && crate::parser::fetcher::validate_remote_url_static(p, false).is_err()
            {
                sub.ping_url = None;
            }
        }
        for profile in &mut self.routing_profiles {
            for rule in &profile.rules {
                if rule.enabled {
                    rule.validate_cidrs()?;
                }
            }
            for url_opt in [
                &mut profile.geo_sources.adblock_srs_url,
                &mut profile.geo_sources.geosite_ru_srs_url,
                &mut profile.geo_sources.geoip_ru_srs_url,
                &mut profile.geo_sources.geosite_private_srs_url,
                &mut profile.geo_sources.geosite_dat_url,
                &mut profile.geo_sources.geoip_dat_url,
            ] {
                if let Some(u) = url_opt.as_deref()
                    && crate::parser::fetcher::validate_remote_url_static(u, true).is_err()
                {
                    *url_opt = None;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_round_trips_cleanly() {
        let b = TwineBackupV1::new(
            AppSettings::default(),
            Vec::new(),
            vec![RoutingProfile::default()],
        );
        let raw = b.to_json_pretty().expect("serialize backup");
        let back = TwineBackupV1::from_json(&raw).expect("deserialize backup");
        assert_eq!(back.schema_version, 1);
        assert_eq!(back.routing_profiles.len(), 1);
        assert!(
            TwineBackupV1::from_json(
                r#"{"schema_version":99,"settings":{},"subscriptions":[],"routing_profiles":[]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn settings_export_excludes_all_user_data() {
        let s = AppSettings {
            active_node_id: Some(uuid::Uuid::new_v4()),
            active_routing_profile_id: Some(uuid::Uuid::new_v4()),
            install_id: Some(uuid::Uuid::new_v4()),
            accent_color: AccentColor::Cobalt,
            theme_dark: Some(false),
            ..AppSettings::default()
        };

        let exp = TwineSettingsExportV1::from_settings(&s);
        let json = exp.to_json_pretty().expect("serialize settings export");
        assert!(!json.contains("subscriptions"));
        assert!(!json.contains("routing_profiles"));
        assert!(!json.contains("active_node_id"));
        assert!(!json.contains("active_routing_profile_id"));
        assert!(!json.contains("install_id"));
        assert!(!json.contains("global_auto_select"));

        let parsed = TwineSettingsExportV1::from_json(&json).expect("parse settings export");
        let mut target = AppSettings::default();
        let kept_node = Some(uuid::Uuid::new_v4());
        target.active_node_id = kept_node;
        parsed.apply_into(&mut target);
        assert_eq!(target.accent_color, AccentColor::Cobalt);
        assert_eq!(target.theme_dark, Some(false));
        assert_eq!(target.active_node_id, kept_node);
    }
}
