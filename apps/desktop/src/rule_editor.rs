//! Typed rule entry classification, editing, and adaptive suggestions for Routing Rules.

use std::path::{Path, PathBuf};

use twine_core::model::{RoutingRule, RuleAction};
use twine_core::runtime::RunningProcess;
use twine_core::storage::CURATED_RULE_ASSETS;

/// Send-safe rule entry payload converted into Slint `RuleEntryItem` on the UI thread.
#[derive(Debug, Clone)]
pub struct RuleEntryData {
    pub kind: String,
    pub value: String,
    pub is_path: bool,
    pub icon_path: Option<PathBuf>,
}

/// Send-safe suggestion payload converted into Slint `RuleSuggestionItem` on the UI thread.
#[derive(Debug, Clone)]
pub struct RuleSuggestionData {
    pub kind: String,
    pub value: String,
    pub subtitle: String,
    pub is_path: bool,
    pub icon_path: Option<PathBuf>,
}

/// Curated `geoip:` tags shown in the adaptive dropdown when `geoip` is selected.
const GEOIP_SUGGESTIONS: &[(&str, &str)] = &[
    ("private", "LAN & loopback addresses"),
    ("ru", "Russia IP ranges"),
    ("cn", "China IP ranges"),
    ("us", "United States"),
    ("de", "Germany"),
    ("nl", "Netherlands"),
    ("fi", "Finland"),
    ("gb", "United Kingdom"),
    ("fr", "France"),
    ("jp", "Japan"),
    ("telegram", "Telegram servers"),
    ("cloudflare", "Cloudflare network"),
    ("google", "Google IP ranges"),
    ("netflix", "Netflix IP ranges"),
    ("twitter", "X / Twitter IP ranges"),
];

/// Curated `geosite:` tags shown in the adaptive dropdown when `geosite` is selected.
const GEOSITE_SUGGESTIONS: &[(&str, &str)] = &[
    ("category-ads-all", "Ads & trackers"),
    ("category-ru", "Russian domains"),
    ("private", "Local / private domains"),
    ("youtube", "YouTube"),
    ("google", "Google services"),
    ("telegram", "Telegram"),
    ("discord", "Discord"),
    ("twitch", "Twitch"),
    ("github", "GitHub"),
    ("steam", "Steam"),
    ("openai", "OpenAI / ChatGPT"),
    ("netflix", "Netflix"),
    ("twitter", "X / Twitter"),
    ("instagram", "Instagram"),
    ("facebook", "Facebook"),
];

/// Common CIDR blocks shown in the adaptive dropdown when `ip/cidr` is selected.
const CIDR_SUGGESTIONS: &[(&str, &str)] = &[
    ("192.168.0.0/16", "Home / office LAN"),
    ("10.0.0.0/8", "Private class A"),
    ("172.16.0.0/12", "Private class B"),
    ("127.0.0.0/8", "Localhost loopback"),
    ("100.64.0.0/10", "CGNAT / Tailscale"),
];

/// Common domain suffixes shown when `suffix` is selected.
const SUFFIX_SUGGESTIONS: &[(&str, &str)] = &[
    ("youtube.com", "YouTube & subdomains"),
    ("discord.com", "Discord"),
    ("twitch.tv", "Twitch"),
    ("github.com", "GitHub"),
    ("ru", "All .ru domains"),
    ("su", "All .su domains"),
    ("rf", "All .rf domains"),
];

/// All supported typed rule entry categories inside a single [`RoutingRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Suffix,
    Domain,
    Keyword,
    IpCidr,
    Process,
    Path,
    GeoSite,
    GeoIp,
    RuleSet,
}

impl EntryKind {
    /// Returns the short UI label stored in Slint models.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Suffix => "suffix",
            Self::Domain => "domain",
            Self::Keyword => "keyword",
            Self::IpCidr => "ip/cidr",
            Self::Process => "process",
            Self::Path => "path",
            Self::GeoSite => "geosite",
            Self::GeoIp => "geoip",
            Self::RuleSet => "ruleset",
        }
    }

    /// Parses a UI label or shorthand prefix into an [`EntryKind`].
    #[must_use]
    pub fn from_label(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "suffix" => Some(Self::Suffix),
            "domain" | "full" => Some(Self::Domain),
            "keyword" | "kw" => Some(Self::Keyword),
            "ip/cidr" | "ip" | "cidr" => Some(Self::IpCidr),
            "process" | "proc" => Some(Self::Process),
            "path" | "process_path" => Some(Self::Path),
            "geosite" => Some(Self::GeoSite),
            "geoip" => Some(Self::GeoIp),
            "ruleset" | "rule-set" | "srs" => Some(Self::RuleSet),
            _ => None,
        }
    }
}

fn is_valid_ip_or_cidr(raw: &str) -> bool {
    let mut probe = RoutingRule::new("_", RuleAction::Direct);
    probe.ip_cidrs.push(raw.to_owned());
    probe.validate_cidrs().is_ok()
}

/// Resolves an input token using `default_kind` unless an explicit prefix overrides it.
#[must_use]
pub fn parse_typed_entry(default_kind: EntryKind, raw: &str) -> Option<(EntryKind, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Do not misread Windows drive letters like `C:\Program Files\...` as a prefix.
    if let Some((prefix, rest)) = trimmed.split_once(':')
        && prefix.len() > 1
        && let Some(kind) = EntryKind::from_label(prefix)
    {
        let value = rest.trim();
        if !value.is_empty() {
            return Some((kind, value.to_owned()));
        }
    }

    let cleaned = match default_kind {
        EntryKind::Suffix => trimmed
            .strip_prefix("*.")
            .or_else(|| trimmed.strip_prefix('.'))
            .unwrap_or(trimmed),
        _ => trimmed,
    };
    if cleaned.is_empty() {
        return None;
    }
    Some((default_kind, cleaned.to_owned()))
}

/// Adds a typed entry to `rule` if not already present (validating IP/CIDR syntax).
pub fn push_entry(rule: &mut RoutingRule, kind: EntryKind, value: &str) -> Result<bool, String> {
    let trimmed = value.trim().to_owned();
    if trimmed.is_empty() {
        return Ok(false);
    }

    if kind == EntryKind::IpCidr && !is_valid_ip_or_cidr(&trimmed) {
        return Err(format!("invalid IP or CIDR prefix '{trimmed}'"));
    }

    let target = field_mut(rule, kind);
    if target
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(&trimmed))
    {
        return Ok(false);
    }
    target.push(trimmed);
    Ok(true)
}

/// Removes a typed entry from `rule`.
pub fn remove_entry(rule: &mut RoutingRule, kind: EntryKind, value: &str) {
    field_mut(rule, kind).retain(|existing| !existing.eq_ignore_ascii_case(value));
}

fn field_mut(rule: &mut RoutingRule, kind: EntryKind) -> &mut Vec<String> {
    match kind {
        EntryKind::Suffix => &mut rule.domain_suffixes,
        EntryKind::Domain => &mut rule.domains,
        EntryKind::Keyword => &mut rule.domain_keywords,
        EntryKind::IpCidr => &mut rule.ip_cidrs,
        EntryKind::Process => &mut rule.process_names,
        EntryKind::Path => &mut rule.process_paths,
        EntryKind::GeoSite => &mut rule.geosite_tags,
        EntryKind::GeoIp => &mut rule.geoip_tags,
        EntryKind::RuleSet => &mut rule.rule_sets,
    }
}

/// Flattens a [`RoutingRule`] into typed badge rows (with optional exe icon path) for the Slint editor.
#[must_use]
pub fn collect_entries(rule: &RoutingRule) -> Vec<RuleEntryData> {
    let mut out = Vec::new();
    let push_all = |dst: &mut Vec<RuleEntryData>, kind: EntryKind, items: &[String]| {
        for val in items {
            dst.push(RuleEntryData {
                kind: kind.label().to_owned(),
                value: val.clone(),
                is_path: kind == EntryKind::Path,
                icon_path: None,
            });
        }
    };
    push_all(&mut out, EntryKind::Process, &rule.process_names);
    push_all(&mut out, EntryKind::Path, &rule.process_paths);
    push_all(&mut out, EntryKind::Suffix, &rule.domain_suffixes);
    push_all(&mut out, EntryKind::Domain, &rule.domains);
    push_all(&mut out, EntryKind::Keyword, &rule.domain_keywords);
    push_all(&mut out, EntryKind::IpCidr, &rule.ip_cidrs);
    push_all(&mut out, EntryKind::GeoSite, &rule.geosite_tags);
    push_all(&mut out, EntryKind::GeoIp, &rule.geoip_tags);
    push_all(&mut out, EntryKind::RuleSet, &rule.rule_sets);
    out
}

/// Counts total matcher entries inside a [`RoutingRule`].
#[must_use]
pub fn count_entries(rule: &RoutingRule) -> i32 {
    let count = rule.process_names.len()
        + rule.process_paths.len()
        + rule.domain_suffixes.len()
        + rule.domains.len()
        + rule.domain_keywords.len()
        + rule.ip_cidrs.len()
        + rule.geosite_tags.len()
        + rule.geoip_tags.len()
        + rule.rule_sets.len();
    i32::try_from(count).unwrap_or(i32::MAX)
}

/// Builds adaptive clickable suggestions strictly matching the selected `kind` and `query`.
#[must_use]
pub fn build_typed_suggestions(
    kind: EntryKind,
    draft: &str,
    processes: &[RunningProcess],
    installed_tags: &[String],
) -> Vec<RuleSuggestionData> {
    let query = draft
        .split([',', ';', '\n'])
        .next_back()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    match kind {
        EntryKind::Process => build_process_suggestions(&query, processes),
        EntryKind::Path => build_path_suggestions(&query, processes),
        EntryKind::GeoSite => build_static_suggestions(kind, &query, GEOSITE_SUGGESTIONS),
        EntryKind::GeoIp => build_static_suggestions(kind, &query, GEOIP_SUGGESTIONS),
        EntryKind::IpCidr => build_static_suggestions(kind, &query, CIDR_SUGGESTIONS),
        EntryKind::Suffix => build_static_suggestions(kind, &query, SUFFIX_SUGGESTIONS),
        EntryKind::RuleSet => CURATED_RULE_ASSETS
            .iter()
            .filter(|a| {
                query.is_empty()
                    || a.tag.to_ascii_lowercase().contains(&query)
                    || a.title.to_ascii_lowercase().contains(&query)
            })
            .map(|a| {
                let state = if installed_tags.iter().any(|t| t == a.tag) {
                    "Installed"
                } else {
                    "Not downloaded"
                };
                RuleSuggestionData {
                    kind: EntryKind::RuleSet.label().to_owned(),
                    value: a.tag.to_owned(),
                    subtitle: format!("{} · {state}", a.title),
                    is_path: false,
                    icon_path: None,
                }
            })
            .collect(),
        EntryKind::Domain | EntryKind::Keyword => Vec::new(),
    }
}

fn build_static_suggestions(
    kind: EntryKind,
    query: &str,
    items: &[(&str, &str)],
) -> Vec<RuleSuggestionData> {
    items
        .iter()
        .filter(|(val, desc)| {
            query.is_empty()
                || val.to_ascii_lowercase().contains(query)
                || desc.to_ascii_lowercase().contains(query)
        })
        .take(20)
        .map(|(val, desc)| RuleSuggestionData {
            kind: kind.label().to_owned(),
            value: (*val).to_owned(),
            subtitle: (*desc).to_owned(),
            is_path: false,
            icon_path: None,
        })
        .collect()
}

fn build_process_suggestions(query: &str, processes: &[RunningProcess]) -> Vec<RuleSuggestionData> {
    processes
        .iter()
        .filter(|p| {
            query.is_empty()
                || p.name.to_ascii_lowercase().contains(query)
                || p.path
                    .as_ref()
                    .is_some_and(|path| path.to_string_lossy().to_ascii_lowercase().contains(query))
        })
        .take(40)
        .map(|p| RuleSuggestionData {
            kind: EntryKind::Process.label().to_owned(),
            value: p.name.clone(),
            subtitle: p
                .path
                .as_ref()
                .map(|pb| pb.to_string_lossy().into_owned())
                .unwrap_or_default(),
            is_path: false,
            icon_path: p.path.clone(),
        })
        .collect()
}

fn build_path_suggestions(query: &str, processes: &[RunningProcess]) -> Vec<RuleSuggestionData> {
    processes
        .iter()
        .filter_map(|p| {
            let full = p.path.as_ref()?.to_string_lossy().into_owned();
            if !query.is_empty()
                && !full.to_ascii_lowercase().contains(query)
                && !p.name.to_ascii_lowercase().contains(query)
            {
                return None;
            }
            let file = Path::new(&full)
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_default();
            Some(RuleSuggestionData {
                kind: EntryKind::Path.label().to_owned(),
                value: full,
                subtitle: file,
                is_path: true,
                icon_path: None,
            })
        })
        .take(40)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_typed_entries_including_windows_paths() {
        assert_eq!(
            parse_typed_entry(EntryKind::Path, r"C:\Program Files\App\app.exe"),
            Some((EntryKind::Path, r"C:\Program Files\App\app.exe".to_owned()))
        );
        assert_eq!(
            parse_typed_entry(EntryKind::GeoIp, "ru"),
            Some((EntryKind::GeoIp, "ru".to_owned()))
        );
        assert_eq!(
            parse_typed_entry(EntryKind::Suffix, "*.youtube.com"),
            Some((EntryKind::Suffix, "youtube.com".to_owned()))
        );
        assert_eq!(
            parse_typed_entry(EntryKind::Suffix, "process:chrome.exe"),
            Some((EntryKind::Process, "chrome.exe".to_owned()))
        );
    }

    #[test]
    fn push_remove_and_geo_suggestions_work() {
        let mut rule = RoutingRule::new("Test", RuleAction::Proxy);
        assert_eq!(push_entry(&mut rule, EntryKind::GeoIp, "ru"), Ok(true));
        assert_eq!(push_entry(&mut rule, EntryKind::GeoIp, "RU"), Ok(false));
        assert_eq!(
            push_entry(&mut rule, EntryKind::Path, r"C:\Games\game.exe"),
            Ok(true)
        );
        assert!(push_entry(&mut rule, EntryKind::IpCidr, "999.0.0.0/8").is_err());
        assert_eq!(count_entries(&rule), 2);

        remove_entry(&mut rule, EntryKind::GeoIp, "ru");
        assert_eq!(count_entries(&rule), 1);

        let geo = build_typed_suggestions(EntryKind::GeoIp, "pr", &[], &[]);
        assert_eq!(geo.len(), 1);
        assert_eq!(geo[0].value.as_str(), "private");
    }
}
