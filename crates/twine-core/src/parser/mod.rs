//! Omnivorous subscription and proxy URI parser (Base64, plain URI, Clash YAML, sing-box JSON, HTTP headers).

pub mod clash;
pub mod fetcher;
pub mod headers;
pub mod singbox;
pub mod uri;
pub mod uri_encode;
pub mod xray_json;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

use crate::error::ParseError;
use crate::model::Node;

pub use fetcher::{
    FetchError, fetch_subscription_url, fetch_subscription_url_with_options,
    fetch_subscription_url_with_timeout, fetch_subscription_url_with_ua,
};
pub use headers::{
    merge_subscription_meta, parse_subscription_body_comments, parse_subscription_headers,
};
pub use uri::parse_uri;
pub use uri_encode::node_to_uri;

/// Maximum subscription text payload size accepted by [`parse_subscription`] (4 MiB).
const MAX_PARSE_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of proxy nodes parsed from a single subscription payload.
const MAX_SUBSCRIPTION_NODES: usize = 2_000;

/// Auto-detects the subscription format and parses all supported proxy nodes.
///
/// Supported formats:
/// - `sing-box` JSON (`{"outbounds": [...]}`)
/// - Clash / Mihomo YAML (`proxies: [...]`)
/// - Plain-text newline-separated proxy URIs (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `hysteria2://`, `tuic://`)
/// - Base64-encoded payloads (standard or URL-safe, padded or unpadded) wrapping any of the above.
pub fn parse_subscription(payload: &str) -> Result<Vec<Node>, ParseError> {
    if payload.len() > MAX_PARSE_PAYLOAD_BYTES {
        return Err(ParseError::InvalidBase64(
            "subscription payload exceeds 4 MiB safety limit".to_owned(),
        ));
    }
    let trimmed = payload.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err(ParseError::EmptyPayload);
    }

    if let Some(mut nodes) = try_parse_structured(trimmed) {
        nodes.truncate(MAX_SUBSCRIPTION_NODES);
        return Ok(nodes);
    }

    let mut plain_nodes = parse_uri_lines(trimmed);
    if !plain_nodes.is_empty() {
        plain_nodes.truncate(MAX_SUBSCRIPTION_NODES);
        return Ok(plain_nodes);
    }

    if let Ok(decoded) = decode_base64_utf8(trimmed) {
        if decoded.len() > MAX_PARSE_PAYLOAD_BYTES {
            return Err(ParseError::InvalidBase64(
                "decoded subscription exceeds 4 MiB safety limit".to_owned(),
            ));
        }
        let decoded_trimmed = decoded.trim().trim_start_matches('\u{feff}');
        if let Some(mut nodes) = try_parse_structured(decoded_trimmed) {
            nodes.truncate(MAX_SUBSCRIPTION_NODES);
            return Ok(nodes);
        }
        let mut decoded_nodes = parse_uri_lines(decoded_trimmed);
        if !decoded_nodes.is_empty() {
            decoded_nodes.truncate(MAX_SUBSCRIPTION_NODES);
            return Ok(decoded_nodes);
        }
    }

    Err(ParseError::EmptyPayload)
}

/// Returns `true` if a parsed node is actually a provider info/banner placeholder
/// (like `localhost:80` "Осталось: 64 дня", `t.me/...`, "Остаток трафика LTE: ..."),
/// matching how Happ and modern clients separate subscription metadata from servers.
#[must_use]
pub fn is_info_placeholder_node(node: &Node) -> bool {
    let host = node
        .server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let is_dummy_ip = host.parse::<std::net::IpAddr>().is_ok_and(|ip| match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
    });
    let is_dummy_host = is_dummy_ip
        || matches!(host.as_str(), "localhost" | "invalid" | "none" | "")
        || host.ends_with(".localhost");

    if is_dummy_host {
        return true;
    }

    let name_lower = node.name.trim().to_ascii_lowercase();
    name_lower.contains("t.me/")
        || name_lower.contains("tg://")
        || name_lower.starts_with("осталось:")
        || name_lower.starts_with("остаток трафика")
        || name_lower.starts_with("истекает:")
        || name_lower.starts_with("traffic:")
        || name_lower.starts_with("expire:")
}

/// Splits parsed nodes into `(real_servers, info_notices)`.
///
/// Deduplicates info notices while preserving their original order.
#[must_use]
pub fn split_info_nodes(nodes: Vec<Node>) -> (Vec<Node>, Vec<String>) {
    let mut real = Vec::with_capacity(nodes.len());
    let mut notices = Vec::new();

    for node in nodes {
        if is_info_placeholder_node(&node) {
            let text = node.name.trim().to_owned();
            if !text.is_empty() && !notices.contains(&text) {
                notices.push(text);
            }
        } else {
            real.push(node);
        }
    }

    (real, notices)
}

/// Extracts an optional 2-letter ISO country code from Unicode Regional Indicator flag emojis
/// (e.g. `"Финляндия🇫🇮"` → `("Финляндия", Some("FI"))`), preventing raw two-letter tofu text on Windows.
#[must_use]
pub fn split_flag_code(name: &str) -> (String, Option<String>) {
    let chars: Vec<char> = name.chars().collect();
    let mut cleaned = String::with_capacity(name.len());
    let mut flag_code: Option<String> = None;
    let mut i = 0;

    while i < chars.len() {
        if i + 1 < chars.len()
            && let (Some(a), Some(b)) = (
                regional_indicator_to_ascii(chars[i]),
                regional_indicator_to_ascii(chars[i + 1]),
            )
        {
            if flag_code.is_none() {
                let mut code = String::with_capacity(2);
                code.push(a);
                code.push(b);
                flag_code = Some(code);
            }
            i += 2;
            continue;
        }
        cleaned.push(chars[i]);
        i += 1;
    }

    let normalized = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let final_name = if normalized.is_empty() {
        name.trim().to_owned()
    } else {
        normalized
    };
    let inferred = flag_code.or_else(|| infer_country_code_from_name(&final_name));
    (final_name, inferred)
}

fn infer_country_code_from_name(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let map: &[(&[&str], &str)] = &[
        (&["финляндия", "finland"], "FI"),
        (
            &[
                "англия",
                "великобритания",
                "британ",
                "united kingdom",
                "uk",
                "london",
            ],
            "GB",
        ),
        (&["армения", "armenia"], "AM"),
        (&["ирландия", "ireland"], "IE"),
        (
            &["нидерланды", "голландия", "netherlands", "amsterdam"],
            "NL",
        ),
        (&["германия", "germany", "frankfurt", "berlin"], "DE"),
        (&["франция", "france", "paris"], "FR"),
        (&["швеция", "sweden", "stockholm"], "SE"),
        (&["норвегия", "norway", "oslo"], "NO"),
        (&["дания", "denmark"], "DK"),
        (&["польша", "poland", "warsaw"], "PL"),
        (&["швейцария", "switzerland", "zurich"], "CH"),
        (&["австрия", "austria", "vienna"], "AT"),
        (&["италия", "italy", "milan"], "IT"),
        (&["испания", "spain", "madrid"], "ES"),
        (&["португалия", "portugal"], "PT"),
        (&["чехия", "czech"], "CZ"),
        (&["латвия", "latvia", "riga"], "LV"),
        (&["литва", "lithuania"], "LT"),
        (&["эстония", "estonia", "tallinn"], "EE"),
        (&["украина", "ukraine"], "UA"),
        (&["россия", "russia", "moscow", "москва"], "RU"),
        (&["казахстан", "kazakhstan"], "KZ"),
        (&["турция", "turkey", "istanbul"], "TR"),
        (&["сша", "usa", "united states", "america"], "US"),
        (&["канада", "canada"], "CA"),
        (&["япония", "japan", "tokyo"], "JP"),
        (&["сингапур", "singapore"], "SG"),
        (&["гонконг", "hong kong"], "HK"),
        (&["грузия", "georgia"], "GE"),
        (&["азербайджан", "azerbaijan"], "AZ"),
        (&["израиль", "israel"], "IL"),
        (&["оаэ", "uae", "dubai"], "AE"),
        (&["индия", "india"], "IN"),
        (&["греция", "greece"], "GR"),
        (&["бразилия", "brazil"], "BR"),
        (&["бельгия", "belgium"], "BE"),
        (&["румыния", "romania"], "RO"),
        (&["болгария", "bulgaria"], "BG"),
        (&["венгрия", "hungary"], "HU"),
        (&["исландия", "iceland"], "IS"),
    ];
    for (keywords, code) in map {
        if keywords.iter().any(|kw| lower.contains(kw)) {
            return Some((*code).to_owned());
        }
    }
    None
}

fn regional_indicator_to_ascii(ch: char) -> Option<char> {
    let code = u32::from(ch);
    if (0x1F1E6..=0x1F1FF).contains(&code) {
        let offset = u8::try_from(code - 0x1F1E6).ok()?;
        Some(char::from(b'A' + offset))
    } else {
        None
    }
}

fn try_parse_structured(input: &str) -> Option<Vec<Node>> {
    if input.starts_with('{') {
        if let Ok(nodes) = singbox::parse_singbox_json(input)
            && !nodes.is_empty()
        {
            return Some(nodes);
        }
        if let Ok(nodes) = xray_json::parse_xray_json(input)
            && !nodes.is_empty()
        {
            return Some(nodes);
        }
    }

    if input.starts_with('[')
        && let Ok(nodes) = xray_json::parse_xray_json(input)
        && !nodes.is_empty()
    {
        return Some(nodes);
    }

    if input.contains("proxies:")
        && let Ok(nodes) = clash::parse_clash_yaml(input)
        && !nodes.is_empty()
    {
        return Some(nodes);
    }

    None
}

fn parse_uri_lines(input: &str) -> Vec<Node> {
    input
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && line.contains("://"))
        .filter_map(|line| uri::parse_uri(line).ok())
        .collect()
}

/// Decodes a Base64 string (standard or URL-safe, with or without padding) into UTF-8 text.
pub(crate) fn decode_base64_utf8(input: &str) -> Result<String, ParseError> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(ParseError::InvalidBase64("empty input".to_owned()));
    }

    let bytes = STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .map_err(|err| ParseError::InvalidBase64(err.to_string()))?;

    String::from_utf8(bytes).map_err(|err| ParseError::InvalidBase64(err.to_string()))
}
