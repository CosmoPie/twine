//! User-configurable auto-select group models (no rigid Standard/LTE split).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::Node;

const fn default_true() -> bool {
    true
}

/// Curated monochrome icons selectable for any custom auto-select button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoSelectIcon {
    /// Compass emblem (`auto-std.svg`).
    #[default]
    Compass,
    /// Cellular signal bars (`auto-lte.svg`).
    Signal,
    /// Lightning bolt (`auto-bolt.svg`).
    Bolt,
    /// Globe (`servers.svg`).
    Globe,
    /// Shield (`auto-shield.svg`).
    Shield,
    /// Speed gauge (`gauge.svg`).
    Gauge,
    /// Star (`auto-star.svg`).
    Star,
    /// Layered stack (`auto-layers.svg`).
    Layers,
}

impl AutoSelectIcon {
    /// Converts a UI picker index (`0..=7`) into an [`AutoSelectIcon`].
    #[must_use]
    pub const fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::Signal,
            2 => Self::Bolt,
            3 => Self::Globe,
            4 => Self::Shield,
            5 => Self::Gauge,
            6 => Self::Star,
            7 => Self::Layers,
            _ => Self::Compass,
        }
    }

    /// Returns the UI picker index (`0..=7`) for this icon.
    #[must_use]
    pub const fn to_index(self) -> i32 {
        match self {
            Self::Compass => 0,
            Self::Signal => 1,
            Self::Bolt => 2,
            Self::Globe => 3,
            Self::Shield => 4,
            Self::Gauge => 5,
            Self::Star => 6,
            Self::Layers => 7,
        }
    }
}

/// Membership rule for a custom auto-select group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoSelectListMode {
    /// Include every server except those listed in `keys` or matched by `keywords`.
    #[default]
    Exclude,
    /// Include only servers listed in `keys` or matched by `keywords`.
    Include,
}

impl AutoSelectListMode {
    /// Converts a UI segmented control index (`0 = Exclude`, `1 = Include`).
    #[must_use]
    pub const fn from_index(idx: i32) -> Self {
        if idx == 1 {
            Self::Include
        } else {
            Self::Exclude
        }
    }

    /// Returns the UI segmented control index (`0 = Exclude`, `1 = Include`).
    #[must_use]
    pub const fn to_index(self) -> i32 {
        match self {
            Self::Exclude => 0,
            Self::Include => 1,
        }
    }
}

/// A customizable auto-select button usable both globally and per subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoSelectGroup {
    /// Stable local identifier.
    pub id: Uuid,
    /// User-defined button title shown on the Servers screen.
    pub name: String,
    /// User-selected icon glyph.
    #[serde(default)]
    pub icon: AutoSelectIcon,
    /// Whether this button is displayed on the Servers screen.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Whether `keys` and `keywords` act as an exclude list or an include allowlist.
    #[serde(default)]
    pub mode: AutoSelectListMode,
    /// Stable node keys (`node_exclusion_key` for subscription groups,
    /// `global_node_exclusion_key` for global groups).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    /// Optional case-insensitive name substrings automatically applied in `mode`
    /// (auto-excluded in `Exclude` mode, auto-included in `Include` mode).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
}

/// Deterministic ID for the initial default `"Auto"` group so `AppSettings::default()` is stable.
const DEFAULT_AUTO_GROUP_ID: Uuid = Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0001);

impl AutoSelectGroup {
    /// Creates the default single `"Auto"` exclude-all-none group (no rigid LTE split).
    #[must_use]
    pub fn default_auto() -> Self {
        Self {
            id: DEFAULT_AUTO_GROUP_ID,
            name: "Auto".to_owned(),
            icon: AutoSelectIcon::Compass,
            enabled: true,
            mode: AutoSelectListMode::Exclude,
            keys: Vec::new(),
            keywords: Vec::new(),
        }
    }

    /// Creates a new custom group with sensible defaults.
    #[must_use]
    pub fn new(name: impl Into<String>, icon: AutoSelectIcon, mode: AutoSelectListMode) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            icon,
            enabled: true,
            mode,
            keys: Vec::new(),
            keywords: Vec::new(),
        }
    }

    /// Returns `true` if any configured keyword matches `node.name` (case-insensitive).
    #[must_use]
    pub fn matches_keyword(&self, node: &Node) -> bool {
        if self.keywords.is_empty() {
            return false;
        }
        let lower = node.name.to_lowercase();
        self.keywords.iter().any(|kw| {
            let trimmed = kw.trim();
            !trimmed.is_empty() && lower.contains(&trimmed.to_lowercase())
        })
    }

    /// Returns `true` if `node` (with stable `key`) belongs to this group's active pool.
    #[must_use]
    pub fn includes_node(&self, node: &Node, key: &str) -> bool {
        let in_keys = self.keys.iter().any(|k| k == key);
        let in_kw = self.matches_keyword(node);
        match self.mode {
            AutoSelectListMode::Exclude => !in_keys && !in_kw,
            AutoSelectListMode::Include => in_keys || in_kw,
        }
    }

    /// Removes all global keys belonging to a deleted subscription.
    pub fn prune_subscription(&mut self, sub_id: Uuid) {
        let prefix = format!("{sub_id}|");
        self.keys.retain(|k| !k.starts_with(&prefix));
    }

    /// Returns a concise English summary for list rows.
    #[must_use]
    pub fn summary_label(&self) -> String {
        if !self.enabled {
            return "Disabled".to_owned();
        }
        let n_keys = self.keys.len();
        let n_kw = self.keywords.len();
        match self.mode {
            AutoSelectListMode::Exclude => match (n_keys, n_kw) {
                (0, 0) => "Exclude · All".to_owned(),
                (k, 0) => format!("Exclude · {k} off"),
                (0, r) => format!("Exclude · {r} filter{}", if r == 1 { "" } else { "s" }),
                (k, r) => format!(
                    "Exclude · {k} off, {r} filter{}",
                    if r == 1 { "" } else { "s" }
                ),
            },
            AutoSelectListMode::Include => match (n_keys, n_kw) {
                (0, 0) => "Include · Empty".to_owned(),
                (k, 0) => format!("Include · {k} picked"),
                (0, r) => format!("Include · {r} filter{}", if r == 1 { "" } else { "s" }),
                (k, r) => {
                    format!(
                        "Include · {k} picked, {r} filter{}",
                        if r == 1 { "" } else { "s" }
                    )
                }
            },
        }
    }

    /// Formats `keywords` as a comma-separated string for editing.
    #[must_use]
    pub fn format_keywords(&self) -> String {
        self.keywords.join(", ")
    }
}

/// Parses a comma/semicolon/newline-separated keyword list, trimming and deduplicating entries.
#[must_use]
pub fn parse_keywords(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in raw.split([',', ';', '\n']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_lowercase();
        if !out.iter().any(|existing| existing.to_lowercase() == lower) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Protocol, Security, Transport};

    fn test_node(name: &str) -> Node {
        Node {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            server: "example.com".to_owned(),
            port: 443,
            protocol: Protocol::Shadowsocks {
                method: "aes-128-gcm".to_owned(),
                password: "secret".to_owned(),
                plugin: None,
                plugin_opts: None,
            },
            transport: Transport::Tcp {
                header_type: None,
                host: None,
                path: None,
            },
            security: Security::None,
            raw_uri: None,
        }
    }

    #[test]
    fn exclude_and_include_modes_respect_keys_and_keywords() {
        let fi = test_node("Finland");
        let de = test_node("Germany LTE");
        let us = test_node("USA");

        let mut excl =
            AutoSelectGroup::new("Main", AutoSelectIcon::Compass, AutoSelectListMode::Exclude);
        excl.keys.push("usa".to_owned());
        excl.keywords = parse_keywords("lte, trial, LTE");
        assert_eq!(excl.keywords, vec!["lte", "trial"]);
        assert!(excl.includes_node(&fi, "fi"));
        assert!(!excl.includes_node(&de, "de"));
        assert!(!excl.includes_node(&us, "usa"));

        let mut incl = AutoSelectGroup::new(
            "Whitelist",
            AutoSelectIcon::Signal,
            AutoSelectListMode::Include,
        );
        incl.keys.push("fi".to_owned());
        incl.keywords = parse_keywords("lte");
        assert!(incl.includes_node(&fi, "fi"));
        assert!(incl.includes_node(&de, "de"));
        assert!(!incl.includes_node(&us, "usa"));
    }

    #[test]
    fn icon_and_mode_indices_roundtrip() {
        for idx in 0..=7 {
            assert_eq!(AutoSelectIcon::from_index(idx).to_index(), idx);
        }
        for idx in 0..=1 {
            assert_eq!(AutoSelectListMode::from_index(idx).to_index(), idx);
        }
    }
}
