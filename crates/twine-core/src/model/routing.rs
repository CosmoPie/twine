//! Core-agnostic routing rules, presets, and local rule-set references.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// High-level routing mode switchable from the GUI and system tray.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    /// Evaluate user routing rules and presets (`proxy` / `direct` / `block`).
    #[default]
    Rule,
    /// Send all non-private traffic through the active proxy node.
    Global,
    /// Bypass the proxy for all traffic (`direct`).
    Direct,
}

/// Action taken when a [`RoutingRule`] matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// Route traffic through the active proxy outbound (or tandem `xray-tandem`).
    Proxy,
    /// Route traffic directly to the local network / ISP.
    Direct,
    /// Reject / drop matching traffic.
    Block,
}

/// On-disk binary format of a local rule database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSetFormat {
    /// Compiled `sing-box` rule-set (`.srs`), always referenced as `"type": "local"`.
    Srs,
    /// `V2Ray` / Xray `geosite.dat` or `geoip.dat` file.
    Dat,
}

/// Reference to a local rule-set file managed by Twine (zero remote cache writes by cores).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetRef {
    /// Tag referenced inside routing rules (e.g. `"geosite-category-ads-all"`).
    pub tag: String,
    /// Binary format (`Srs` for `sing-box`, `Dat` for pure `Xray`).
    pub format: RuleSetFormat,
    /// Local path on disk (updated only on explicit user action or scheduled refresh).
    pub local_path: PathBuf,
}

/// A single prioritized routing rule in Twine's internal model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingRule {
    /// Stable identifier for UI reordering and toggling.
    pub id: Uuid,
    /// Human-readable rule label.
    pub name: String,
    /// Whether this rule is active.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Routing decision when matched.
    pub action: RuleAction,
    /// Exact domain matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Domain suffix matches (e.g. `"ru"`, `"local"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_suffixes: Vec<String>,
    /// Domain keyword substrings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_keywords: Vec<String>,
    /// IP / CIDR prefixes (e.g. `"10.0.0.0/8"`, `"192.168.0.0/16"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_cidrs: Vec<String>,
    /// Local `.srs` rule-set tags (used by `sing-box`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_sets: Vec<String>,
    /// Windows/desktop process names (e.g. `"chrome.exe"`, `"steam.exe"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_names: Vec<String>,
    /// Full executable paths (e.g. `"C:\\Program Files\\...\\app.exe"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_paths: Vec<String>,
    /// Android package names (e.g. `"org.telegram.messenger"`) reserved for future Android port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub android_packages: Vec<String>,
    /// `geosite:` tags used in pure `Xray` mode (e.g. `"category-ads-all"`, `"cn"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub geosite_tags: Vec<String>,
    /// `geoip:` tags used in pure `Xray` mode (e.g. `"private"`, `"ru"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub geoip_tags: Vec<String>,
}

const fn default_true() -> bool {
    true
}

impl RoutingRule {
    /// Creates an empty enabled routing rule with the given name and action.
    #[must_use]
    pub fn new(name: impl Into<String>, action: RuleAction) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            enabled: true,
            action,
            domains: Vec::new(),
            domain_suffixes: Vec::new(),
            domain_keywords: Vec::new(),
            ip_cidrs: Vec::new(),
            rule_sets: Vec::new(),
            process_names: Vec::new(),
            process_paths: Vec::new(),
            android_packages: Vec::new(),
            geosite_tags: Vec::new(),
            geoip_tags: Vec::new(),
        }
    }

    /// Returns `true` if the rule has at least one `sing-box` matcher populated.
    #[must_use]
    pub fn has_singbox_matchers(&self) -> bool {
        !self.domains.is_empty()
            || !self.domain_suffixes.is_empty()
            || !self.domain_keywords.is_empty()
            || !self.ip_cidrs.is_empty()
            || !self.rule_sets.is_empty()
            || !self.geosite_tags.is_empty()
            || !self.geoip_tags.is_empty()
            || !self.process_names.is_empty()
            || !self.process_paths.is_empty()
            || !self.android_packages.is_empty()
    }

    /// Returns `true` if the rule has at least one pure `Xray` matcher populated.
    #[must_use]
    pub fn has_xray_matchers(&self) -> bool {
        !self.domains.is_empty()
            || !self.domain_suffixes.is_empty()
            || !self.domain_keywords.is_empty()
            || !self.ip_cidrs.is_empty()
            || !self.geosite_tags.is_empty()
            || !self.geoip_tags.is_empty()
    }

    /// Validates all configured IP/CIDR prefixes using [`ipnet::IpNet`].
    pub fn validate_cidrs(&self) -> Result<(), String> {
        for raw in &self.ip_cidrs {
            if raw.parse::<ipnet::IpNet>().is_err() && raw.parse::<std::net::IpAddr>().is_err() {
                return Err(format!("invalid IP or CIDR prefix '{raw}'"));
            }
        }
        Ok(())
    }
}

/// Built-in high-level routing presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingPreset {
    /// Always bypass private/LAN IP ranges (`ip_is_private` / `geoip:private`).
    BypassLan,
    /// Direct routing for common `.ru` / `.su` / `.rf` domains.
    BypassRuCis,
    /// Block common ad domains via local rule-set if available.
    AdBlock,
}

/// Official default `sing-box` `AdBlock` rule-set (`.srs`).
pub const DEFAULT_ADBLOCK_SRS_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs";

/// Official default `sing-box` RU domains rule-set (`.srs`).
pub const DEFAULT_GEOSITE_RU_SRS_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs";

/// Official default `sing-box` RU IP ranges rule-set (`.srs`).
pub const DEFAULT_GEOIP_RU_SRS_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs";

/// Official default `sing-box` private domains rule-set (`.srs`).
pub const DEFAULT_GEOSITE_PRIVATE_SRS_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-private.srs";

/// Official `AntiZapret` compiled `sing-box` rule-set (`.srs`).
pub const DEFAULT_ANTIZAPRET_SRS_URL: &str = "https://github.com/savely-krasovsky/antizapret-sing-box/releases/latest/download/antizapret.srs";

/// Official `sing-box` `YouTube` rule-set (`.srs`).
pub const DEFAULT_GEOSITE_YOUTUBE_SRS_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-youtube.srs";

/// Official `sing-box` Discord rule-set (`.srs`).
pub const DEFAULT_GEOSITE_DISCORD_SRS_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-discord.srs";

/// Official `RoscomVPN` direct IP ranges rule-set (`.srs`).
pub const DEFAULT_ROSCOMVPN_GEOIP_DIRECT_SRS_URL: &str = "https://raw.githubusercontent.com/hydraponique/roscomvpn-geoip/master/release/sing-box/direct.srs";

/// Official `RoscomVPN` direct domains rule-set (`.srs`).
pub const DEFAULT_ROSCOMVPN_GEOSITE_RU_SRS_URL: &str = "https://raw.githubusercontent.com/hydraponique/roscomvpn-geosite/master/release/sing-box/category-ru.srs";

/// Official default Xray `geosite.dat` release URL.
pub const DEFAULT_GEOSITE_DAT_URL: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat";

/// Official default Xray `geoip.dat` release URL.
pub const DEFAULT_GEOIP_DAT_URL: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat";

/// Optional custom GitHub / HTTPS download URLs for a routing profile's local geo databases.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GeoSources {
    /// Custom URL for `geosite-category-ads-all.srs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adblock_srs_url: Option<String>,
    /// Custom URL for `geosite-ru.srs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geosite_ru_srs_url: Option<String>,
    /// Custom URL for `geoip-ru.srs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_ru_srs_url: Option<String>,
    /// Custom URL for `geosite-private.srs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geosite_private_srs_url: Option<String>,
    /// Custom URL for Xray `geosite.dat`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geosite_dat_url: Option<String>,
    /// Custom URL for Xray `geoip.dat`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_dat_url: Option<String>,
}

impl GeoSources {
    /// Returns recommended live GitHub defaults for every geo source.
    #[must_use]
    pub fn with_recommended_defaults() -> Self {
        Self {
            adblock_srs_url: Some(DEFAULT_ADBLOCK_SRS_URL.to_owned()),
            geosite_ru_srs_url: Some(DEFAULT_GEOSITE_RU_SRS_URL.to_owned()),
            geoip_ru_srs_url: Some(DEFAULT_GEOIP_RU_SRS_URL.to_owned()),
            geosite_private_srs_url: Some(DEFAULT_GEOSITE_PRIVATE_SRS_URL.to_owned()),
            geosite_dat_url: Some(DEFAULT_GEOSITE_DAT_URL.to_owned()),
            geoip_dat_url: Some(DEFAULT_GEOIP_DAT_URL.to_owned()),
        }
    }

    /// Returns the URL configured for a curated rule asset `tag`, if any.
    #[must_use]
    pub fn url_for(&self, tag: &str) -> Option<&str> {
        match tag {
            "geosite-category-ads-all" => self.adblock_srs_url.as_deref(),
            "geosite-ru" => self.geosite_ru_srs_url.as_deref(),
            "geoip-ru" => self.geoip_ru_srs_url.as_deref(),
            "geosite-private" => self.geosite_private_srs_url.as_deref(),
            "geosite-dat" => self.geosite_dat_url.as_deref(),
            "geoip-dat" => self.geoip_dat_url.as_deref(),
            _ => None,
        }
    }

    /// Returns the effective URL for `tag`, falling back to the built-in GitHub default.
    #[must_use]
    pub fn effective_url_for(&self, tag: &str) -> Option<&str> {
        self.url_for(tag).or(match tag {
            "geosite-category-ads-all" => Some(DEFAULT_ADBLOCK_SRS_URL),
            "geosite-ru" => Some(DEFAULT_GEOSITE_RU_SRS_URL),
            "geoip-ru" => Some(DEFAULT_GEOIP_RU_SRS_URL),
            "geosite-private" => Some(DEFAULT_GEOSITE_PRIVATE_SRS_URL),
            "geosite-dat" => Some(DEFAULT_GEOSITE_DAT_URL),
            "geoip-dat" => Some(DEFAULT_GEOIP_DAT_URL),
            _ => None,
        })
    }

    /// Returns `true` if `tag` points to a non-default custom URL.
    #[must_use]
    pub fn is_custom(&self, tag: &str) -> bool {
        let Some(current) = self.url_for(tag) else {
            return false;
        };
        let default = match tag {
            "geosite-category-ads-all" => DEFAULT_ADBLOCK_SRS_URL,
            "geosite-ru" => DEFAULT_GEOSITE_RU_SRS_URL,
            "geoip-ru" => DEFAULT_GEOIP_RU_SRS_URL,
            "geosite-private" => DEFAULT_GEOSITE_PRIVATE_SRS_URL,
            "geosite-dat" => DEFAULT_GEOSITE_DAT_URL,
            "geoip-dat" => DEFAULT_GEOIP_DAT_URL,
            _ => return true,
        };
        current != default
    }

    /// Counts how many geo URLs differ from the recommended GitHub defaults.
    #[must_use]
    pub fn custom_count(&self) -> usize {
        [
            "geosite-category-ads-all",
            "geosite-ru",
            "geoip-ru",
            "geosite-private",
            "geosite-dat",
            "geoip-dat",
        ]
        .into_iter()
        .filter(|tag| self.is_custom(tag))
        .count()
    }
}

/// Complete ordered routing configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingProfile {
    /// Stable profile identifier.
    pub id: Uuid,
    /// Profile display name.
    pub name: String,
    /// Ordered list of user rules (first match wins).
    #[serde(default)]
    pub rules: Vec<RoutingRule>,
    /// Local `.srs` / `.dat` rule-set definitions referenced by rules.
    #[serde(default)]
    pub rule_sets: Vec<RuleSetRef>,
    /// Active built-in presets.
    #[serde(default)]
    pub presets: Vec<RoutingPreset>,
    /// Default fallback action when no rule matches (`Proxy` or `Direct`).
    #[serde(default = "default_fallback_action")]
    pub final_action: RuleAction,
    /// GitHub / HTTPS URLs for downloading local `.srs` / `.dat` databases.
    #[serde(default = "GeoSources::with_recommended_defaults")]
    pub geo_sources: GeoSources,
    /// Persistent map of lowercase `.exe` name -> last known full path for reliable process icons.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub process_icon_hints: BTreeMap<String, PathBuf>,
}

const fn default_fallback_action() -> RuleAction {
    RuleAction::Proxy
}

impl Default for RoutingProfile {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: "Default".to_owned(),
            rules: Vec::new(),
            rule_sets: Vec::new(),
            presets: vec![RoutingPreset::BypassLan],
            final_action: RuleAction::Proxy,
            geo_sources: GeoSources::with_recommended_defaults(),
            process_icon_hints: BTreeMap::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_profile_process_icon_hints_backward_compat_and_roundtrip() {
        let legacy = r#"{
            "id": "7fb58276-d245-4681-9c65-edc3490670be",
            "name": "Legacy",
            "rules": [],
            "presets": ["bypass_lan"],
            "final_action": "proxy"
        }"#;
        let mut profile: RoutingProfile = serde_json::from_str(legacy).expect("parse legacy");
        assert!(profile.process_icon_hints.is_empty());

        profile.process_icon_hints.insert(
            "discord.exe".to_owned(),
            PathBuf::from(r"C:\Apps\Discord.exe"),
        );
        let encoded = serde_json::to_string(&profile).expect("serialize");
        let decoded: RoutingProfile = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(
            decoded.process_icon_hints.get("discord.exe"),
            Some(&PathBuf::from(r"C:\Apps\Discord.exe"))
        );
    }
}
