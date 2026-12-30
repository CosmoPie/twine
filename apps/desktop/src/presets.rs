//! Opt-in community routing preset templates (nothing is enabled by default).

use twine_core::model::{GeoSources, RoutingPreset, RoutingProfile, RoutingRule, RuleAction};
use uuid::Uuid;

/// Descriptor for an opt-in downloadable routing preset shown in `Routing / Presets`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingPresetTemplate {
    /// Stable identifier passed from UI to controller.
    pub id: &'static str,
    /// Display name of the created routing profile.
    pub title: &'static str,
    /// Short neutral explanation of how traffic is split.
    pub description: &'static str,
    /// Source repository and approximate payload metadata.
    pub source: &'static str,
    /// Local `.srs` asset tags from `CURATED_RULE_ASSETS` downloaded when adding this preset.
    pub required_assets: &'static [&'static str],
}

/// Verified opt-in presets sourced from real HTTP-200 GitHub releases.
pub const ROUTING_PRESET_TEMPLATES: &[RoutingPresetTemplate] = &[
    RoutingPresetTemplate {
        id: "antizapret",
        title: "AntiZapret (Split)",
        description: "Proxy only blocked domains; all other traffic goes direct.",
        source: "savely-krasovsky/antizapret-sing-box · .srs · ~7 MB",
        required_assets: &["antizapret"],
    },
    RoutingPresetTemplate {
        id: "roscomvpn",
        title: "RoscomVPN (Split)",
        description: "Route direct RU/BY domains & CIDRs via RoscomVPN rule-sets; rest via VPN.",
        source: "hydraponique/roscomvpn-geoip & roscomvpn-geosite · .srs",
        required_assets: &["roscomvpn-geoip-direct", "roscomvpn-geosite-ru"],
    },
    RoutingPresetTemplate {
        id: "regional_geo_split",
        title: "Geo-Split (Domains & IP)",
        description: "Route regional domains and IPs direct; everything else via VPN.",
        source: "SagerNet/sing-geosite & sing-geoip · .srs",
        required_assets: &["geosite-ru", "geoip-ru"],
    },
    RoutingPresetTemplate {
        id: "local_tld_split",
        title: "Local TLD Bypass",
        description: "Direct for .ru, .su, and .xn--p1ai domains; rest via VPN.",
        source: "Built-in rules · instant (no download)",
        required_assets: &[],
    },
    RoutingPresetTemplate {
        id: "adblock_privacy",
        title: "AdBlock & Privacy",
        description: "Proxy by default while blocking known ad & tracker domains.",
        source: "SagerNet/sing-geosite · .srs",
        required_assets: &["geosite-category-ads-all"],
    },
    RoutingPresetTemplate {
        id: "media_voice_only",
        title: "YouTube & Discord Only",
        description: "Proxy only YouTube & Discord; all other sites go direct.",
        source: "SagerNet/sing-geosite · .srs",
        required_assets: &["geosite-youtube", "geosite-discord"],
    },
];

/// Builds a fresh [`RoutingProfile`] corresponding to `template_id`.
#[must_use]
pub fn build_profile_from_template(template_id: &str) -> Option<RoutingProfile> {
    let profile = match template_id {
        "antizapret" => {
            let mut rule = RoutingRule::new("AntiZapret", RuleAction::Proxy);
            rule.rule_sets = vec!["antizapret".to_owned()];
            RoutingProfile {
                id: Uuid::new_v4(),
                name: "AntiZapret".to_owned(),
                rules: vec![rule],
                rule_sets: Vec::new(),
                presets: vec![RoutingPreset::BypassLan],
                final_action: RuleAction::Direct,
                geo_sources: GeoSources::with_recommended_defaults(),
                process_icon_hints: std::collections::BTreeMap::new(),
            }
        }
        "roscomvpn" => {
            let mut rule = RoutingRule::new("RoscomVPN direct", RuleAction::Direct);
            rule.rule_sets = vec![
                "roscomvpn-geoip-direct".to_owned(),
                "roscomvpn-geosite-ru".to_owned(),
            ];
            RoutingProfile {
                id: Uuid::new_v4(),
                name: "RoscomVPN".to_owned(),
                rules: vec![rule],
                rule_sets: Vec::new(),
                presets: vec![RoutingPreset::BypassLan],
                final_action: RuleAction::Proxy,
                geo_sources: GeoSources::with_recommended_defaults(),
                process_icon_hints: std::collections::BTreeMap::new(),
            }
        }
        "regional_geo_split" => {
            let mut rule = RoutingRule::new("Regional direct", RuleAction::Direct);
            rule.rule_sets = vec!["geosite-ru".to_owned(), "geoip-ru".to_owned()];
            RoutingProfile {
                id: Uuid::new_v4(),
                name: "Geo-Split".to_owned(),
                rules: vec![rule],
                rule_sets: Vec::new(),
                presets: vec![RoutingPreset::BypassLan],
                final_action: RuleAction::Proxy,
                geo_sources: GeoSources::with_recommended_defaults(),
                process_icon_hints: std::collections::BTreeMap::new(),
            }
        }
        "local_tld_split" => {
            let mut rule = RoutingRule::new("Local TLDs", RuleAction::Direct);
            rule.domain_suffixes = vec!["ru".to_owned(), "su".to_owned(), "xn--p1ai".to_owned()];
            RoutingProfile {
                id: Uuid::new_v4(),
                name: "Local TLD Bypass".to_owned(),
                rules: vec![rule],
                rule_sets: Vec::new(),
                presets: vec![RoutingPreset::BypassLan],
                final_action: RuleAction::Proxy,
                geo_sources: GeoSources::with_recommended_defaults(),
                process_icon_hints: std::collections::BTreeMap::new(),
            }
        }
        "adblock_privacy" => RoutingProfile {
            id: Uuid::new_v4(),
            name: "AdBlock & Privacy".to_owned(),
            rules: Vec::new(),
            rule_sets: Vec::new(),
            presets: vec![RoutingPreset::BypassLan, RoutingPreset::AdBlock],
            final_action: RuleAction::Proxy,
            geo_sources: GeoSources::with_recommended_defaults(),
            process_icon_hints: std::collections::BTreeMap::new(),
        },
        "media_voice_only" => {
            let mut rule = RoutingRule::new("YouTube & Discord", RuleAction::Proxy);
            rule.rule_sets = vec!["geosite-youtube".to_owned(), "geosite-discord".to_owned()];
            RoutingProfile {
                id: Uuid::new_v4(),
                name: "YouTube & Discord".to_owned(),
                rules: vec![rule],
                rule_sets: Vec::new(),
                presets: vec![RoutingPreset::BypassLan],
                final_action: RuleAction::Direct,
                geo_sources: GeoSources::with_recommended_defaults(),
                process_icon_hints: std::collections::BTreeMap::new(),
            }
        }
        _ => return None,
    };
    Some(profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_template_builds_valid_profile() {
        for tpl in ROUTING_PRESET_TEMPLATES {
            let profile = build_profile_from_template(tpl.id).expect("template builds");
            assert_ne!(profile.name, "");
            assert!(profile.presets.contains(&RoutingPreset::BypassLan));
        }
        assert!(build_profile_from_template("unknown").is_none());
    }
}
