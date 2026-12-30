//! Typed rule entry classification, editing, and adaptive suggestions for Routing Rules.

use std::path::{Path, PathBuf};

use twine_core::model::{RoutingRule, RuleAction};
use twine_core::runtime::RunningProcess;
use twine_core::storage::{CURATED_RULE_ASSETS, GeoTagSummary};

/// Loaded tag catalogs read from local `geosite.dat` and `geoip.dat` databases.
#[derive(Debug, Clone, Default)]
pub struct GeoCatalog {
    pub geosite: Vec<GeoTagSummary>,
    pub geoip: Vec<GeoTagSummary>,
}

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

/// Maximum suggestion rows pushed into the compact autocomplete popover.
const MAX_GEO_SUGGESTIONS: usize = 80;

/// Builds adaptive clickable suggestions strictly matching the selected `kind` and `query`.
///
/// Returns `(suggestions, total_catalog_count)`. `total_catalog_count` is non-zero for
/// database-backed pickers (`geosite`, `geoip`) so the popover header displays the full DB size.
#[must_use]
pub fn build_typed_suggestions(
    kind: EntryKind,
    draft: &str,
    processes: &[RunningProcess],
    installed_tags: &[String],
    geo_catalog: &GeoCatalog,
) -> (Vec<RuleSuggestionData>, usize) {
    let query = draft
        .split([',', ';', '\n'])
        .next_back()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    match kind {
        EntryKind::Process => (build_process_suggestions(&query, processes), 0),
        EntryKind::Path => (build_path_suggestions(&query, processes), 0),
        EntryKind::GeoSite => build_geo_suggestions(
            kind,
            &query,
            &geo_catalog.geosite,
            GEOSITE_SUGGESTIONS,
            false,
        ),
        EntryKind::GeoIp => {
            build_geo_suggestions(kind, &query, &geo_catalog.geoip, GEOIP_SUGGESTIONS, true)
        }
        EntryKind::IpCidr => (build_static_suggestions(kind, &query, CIDR_SUGGESTIONS), 0),
        EntryKind::Suffix => (
            build_static_suggestions(kind, &query, SUFFIX_SUGGESTIONS),
            0,
        ),
        EntryKind::RuleSet => {
            let mut items: Vec<RuleSuggestionData> = CURATED_RULE_ASSETS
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
                .collect();
            for tag in installed_tags {
                if tag.starts_with("geosite-dat-")
                    || tag.starts_with("geoip-dat-")
                    || CURATED_RULE_ASSETS.iter().any(|a| a.tag == tag)
                {
                    continue;
                }
                if query.is_empty() || tag.to_ascii_lowercase().contains(&query) {
                    items.push(RuleSuggestionData {
                        kind: EntryKind::RuleSet.label().to_owned(),
                        value: tag.clone(),
                        subtitle: "Local .srs · Installed".to_owned(),
                        is_path: false,
                        icon_path: None,
                    });
                }
            }
            (items, 0)
        }
        EntryKind::Domain | EntryKind::Keyword => (Vec::new(), 0),
    }
}

fn build_geo_suggestions(
    kind: EntryKind,
    query: &str,
    catalog: &[GeoTagSummary],
    fallback: &[(&str, &str)],
    is_geoip: bool,
) -> (Vec<RuleSuggestionData>, usize) {
    if catalog.is_empty() {
        return (
            build_static_suggestions(kind, query, fallback),
            fallback.len(),
        );
    }

    let total = catalog.len();
    let unit = if is_geoip { "CIDRs" } else { "domains" };
    let mut ranked: Vec<(u8, usize, &GeoTagSummary, String)> = Vec::new();

    for entry in catalog {
        let desc = geo_entry_description(&entry.tag, is_geoip);
        let desc_lower = desc.map(str::to_ascii_lowercase);
        let popular_pos = fallback
            .iter()
            .position(|(tag, _)| tag.eq_ignore_ascii_case(&entry.tag));

        let tier = if query.is_empty() {
            if popular_pos.is_some() { 0 } else { 2 }
        } else if entry.tag == query {
            0
        } else if entry.tag.starts_with(query) {
            1
        } else if entry.tag.contains(query) {
            2
        } else if desc_lower.as_deref().is_some_and(|d| d.contains(query)) {
            3
        } else {
            continue;
        };

        let subtitle = match desc {
            Some(label) => format!("{label} · {} {unit}", entry.count),
            None => format!("{} {unit}", entry.count),
        };
        ranked.push((tier, popular_pos.unwrap_or(usize::MAX), entry, subtitle));
    }

    ranked.sort_by(|a, b| (a.0, a.1, a.2.tag.as_str()).cmp(&(b.0, b.1, b.2.tag.as_str())));
    ranked.truncate(MAX_GEO_SUGGESTIONS);

    let items = ranked
        .into_iter()
        .map(|(_, _, entry, subtitle)| RuleSuggestionData {
            kind: kind.label().to_owned(),
            value: entry.tag.clone(),
            subtitle,
            is_path: false,
            icon_path: None,
        })
        .collect();
    (items, total)
}

fn geo_entry_description(tag: &str, is_geoip: bool) -> Option<&'static str> {
    if is_geoip {
        if let Some((_, desc)) = GEOIP_SUGGESTIONS.iter().find(|(t, _)| *t == tag) {
            return Some(*desc);
        }
        country_name_for_code(tag)
    } else {
        if let Some((_, desc)) = GEOSITE_SUGGESTIONS.iter().find(|(t, _)| *t == tag) {
            return Some(*desc);
        }
        geosite_extra_description(tag)
    }
}

fn geosite_extra_description(tag: &str) -> Option<&'static str> {
    match tag {
        "category-gov-ru" => Some("Russian government sites"),
        "category-media-ru" => Some("Russian media"),
        "category-ecommerce-ru" => Some("Russian e-commerce"),
        "category-bank-ru" => Some("Russian banks"),
        "category-games" => Some("Gaming platforms"),
        "category-ai-!cn" | "category-ai-chat-!cn" => Some("AI & LLM services"),
        "category-dev" => Some("Developer tools"),
        "category-social-media-!cn" => Some("Social media"),
        "category-porn" => Some("Adult sites"),
        "category-scholar-!cn" => Some("Academic & research"),
        "category-cryptocurrency" => Some("Crypto services"),
        "geolocation-!cn" => Some("Non-China domains"),
        "geolocation-cn" | "cn" => Some("China domains"),
        "gfw" => Some("GFW blocked list"),
        "anthropic" => Some("Anthropic / Claude"),
        "google-gemini" | "google-deepmind" => Some("Google Gemini"),
        "reddit" => Some("Reddit"),
        "tiktok" => Some("TikTok"),
        "spotify" => Some("Spotify"),
        "cloudflare" => Some("Cloudflare"),
        "microsoft" => Some("Microsoft"),
        "apple" => Some("Apple"),
        "amazon" => Some("Amazon / AWS"),
        "linkedin" => Some("LinkedIn"),
        "notion" => Some("Notion"),
        "figma" => Some("Figma"),
        "adobe" => Some("Adobe"),
        "whatsapp" => Some("WhatsApp"),
        "signal" => Some("Signal"),
        "zoom" => Some("Zoom"),
        "roblox" => Some("Roblox"),
        "epicgames" => Some("Epic Games"),
        "blizzard" => Some("Blizzard / Battle.net"),
        "ea" => Some("Electronic Arts"),
        "ubisoft" => Some("Ubisoft"),
        "wikipedia" | "wikimedia" => Some("Wikipedia / Wikimedia"),
        "docker" => Some("Docker Hub"),
        "jetbrains" => Some("JetBrains"),
        "gitlab" => Some("GitLab"),
        "dropbox" => Some("Dropbox"),
        "onedrive" => Some("Microsoft OneDrive"),
        "icloud" => Some("Apple iCloud"),
        "pinterest" => Some("Pinterest"),
        "pornhub" => Some("Pornhub"),
        "yandex" => Some("Yandex"),
        "vk" => Some("VKontakte"),
        "mailru" => Some("Mail.ru"),
        "sberbank" => Some("Sberbank"),
        "tbank" | "tinkoff" => Some("T-Bank"),
        "ozon" => Some("Ozon"),
        "wildberries" => Some("Wildberries"),
        "avito" => Some("Avito"),
        "kinopoisk" => Some("Kinopoisk"),
        "rutube" => Some("RuTube"),
        _ => None,
    }
}

#[allow(clippy::too_many_lines)]
fn country_name_for_code(code: &str) -> Option<&'static str> {
    match code {
        "ad" => Some("Andorra"),
        "ae" => Some("United Arab Emirates"),
        "af" => Some("Afghanistan"),
        "al" => Some("Albania"),
        "am" => Some("Armenia"),
        "ar" => Some("Argentina"),
        "at" => Some("Austria"),
        "au" => Some("Australia"),
        "az" => Some("Azerbaijan"),
        "ba" => Some("Bosnia & Herzegovina"),
        "bd" => Some("Bangladesh"),
        "be" => Some("Belgium"),
        "bg" => Some("Bulgaria"),
        "bh" => Some("Bahrain"),
        "br" => Some("Brazil"),
        "by" => Some("Belarus"),
        "ca" => Some("Canada"),
        "ch" => Some("Switzerland"),
        "cl" => Some("Chile"),
        "cn" => Some("China"),
        "co" => Some("Colombia"),
        "cy" => Some("Cyprus"),
        "cz" => Some("Czechia"),
        "de" => Some("Germany"),
        "dk" => Some("Denmark"),
        "dz" => Some("Algeria"),
        "ec" => Some("Ecuador"),
        "ee" => Some("Estonia"),
        "eg" => Some("Egypt"),
        "es" => Some("Spain"),
        "fi" => Some("Finland"),
        "fr" => Some("France"),
        "gb" => Some("United Kingdom"),
        "ge" => Some("Georgia"),
        "gr" => Some("Greece"),
        "hk" => Some("Hong Kong"),
        "hr" => Some("Croatia"),
        "hu" => Some("Hungary"),
        "id" => Some("Indonesia"),
        "ie" => Some("Ireland"),
        "il" => Some("Israel"),
        "in" => Some("India"),
        "iq" => Some("Iraq"),
        "ir" => Some("Iran"),
        "is" => Some("Iceland"),
        "it" => Some("Italy"),
        "jp" => Some("Japan"),
        "kg" => Some("Kyrgyzstan"),
        "kh" => Some("Cambodia"),
        "kr" => Some("South Korea"),
        "kz" => Some("Kazakhstan"),
        "lt" => Some("Lithuania"),
        "lu" => Some("Luxembourg"),
        "lv" => Some("Latvia"),
        "ma" => Some("Morocco"),
        "md" => Some("Moldova"),
        "me" => Some("Montenegro"),
        "mk" => Some("North Macedonia"),
        "mn" => Some("Mongolia"),
        "mo" => Some("Macau"),
        "mx" => Some("Mexico"),
        "my" => Some("Malaysia"),
        "ng" => Some("Nigeria"),
        "nl" => Some("Netherlands"),
        "no" => Some("Norway"),
        "nz" => Some("New Zealand"),
        "om" => Some("Oman"),
        "pe" => Some("Peru"),
        "ph" => Some("Philippines"),
        "pk" => Some("Pakistan"),
        "pl" => Some("Poland"),
        "pt" => Some("Portugal"),
        "qa" => Some("Qatar"),
        "ro" => Some("Romania"),
        "rs" => Some("Serbia"),
        "ru" => Some("Russia"),
        "sa" => Some("Saudi Arabia"),
        "se" => Some("Sweden"),
        "sg" => Some("Singapore"),
        "si" => Some("Slovenia"),
        "sk" => Some("Slovakia"),
        "th" => Some("Thailand"),
        "tj" => Some("Tajikistan"),
        "tm" => Some("Turkmenistan"),
        "tr" => Some("Turkey"),
        "tw" => Some("Taiwan"),
        "ua" => Some("Ukraine"),
        "us" => Some("United States"),
        "uz" => Some("Uzbekistan"),
        "vn" => Some("Vietnam"),
        "za" => Some("South Africa"),
        "apple" => Some("Apple IP ranges"),
        "cloudfront" => Some("AWS CloudFront"),
        "facebook" => Some("Meta / Facebook IP ranges"),
        "fastly" => Some("Fastly CDN"),
        "tor" => Some("Tor exit nodes"),
        "blacklist-ru" => Some("Russia blacklist"),
        "blacklist-ir" => Some("Iran blacklist"),
        "doh" => Some("Public DoH servers"),
        _ => None,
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

        let (geo, total) =
            build_typed_suggestions(EntryKind::GeoIp, "pr", &[], &[], &GeoCatalog::default());
        assert_eq!(geo.len(), 1);
        assert_eq!(geo[0].value.as_str(), "private");
        assert_eq!(total, GEOIP_SUGGESTIONS.len());
    }

    #[test]
    fn geo_suggestions_use_full_catalog_and_rank_prefix_first() {
        let mut geosite = vec![
            GeoTagSummary {
                tag: "alpha-discord-mirror".to_owned(),
                count: 5,
            },
            GeoTagSummary {
                tag: "digitalocean".to_owned(),
                count: 14,
            },
            GeoTagSummary {
                tag: "discord".to_owned(),
                count: 28,
            },
        ];
        for i in 0..120 {
            geosite.push(GeoTagSummary {
                tag: format!("service-{i:03}"),
                count: i + 1,
            });
        }
        let geoip = vec![
            GeoTagSummary {
                tag: "ru".to_owned(),
                count: 25_537,
            },
            GeoTagSummary {
                tag: "uz".to_owned(),
                count: 420,
            },
        ];
        let catalog = GeoCatalog { geosite, geoip };

        let (items, total) = build_typed_suggestions(EntryKind::GeoSite, "d", &[], &[], &catalog);
        assert_eq!(total, 123);
        assert_eq!(items[0].value, "discord");
        assert_eq!(items[1].value, "digitalocean");
        assert_eq!(items[2].value, "alpha-discord-mirror");

        let (all_items, all_total) =
            build_typed_suggestions(EntryKind::GeoSite, "", &[], &[], &catalog);
        assert_eq!(all_total, 123);
        assert_eq!(all_items.len(), MAX_GEO_SUGGESTIONS);

        let (ip_items, ip_total) =
            build_typed_suggestions(EntryKind::GeoIp, "uz", &[], &[], &catalog);
        assert_eq!(ip_total, 2);
        assert_eq!(ip_items[0].subtitle, "Uzbekistan · 420 CIDRs");
    }
}
