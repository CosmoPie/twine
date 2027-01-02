//! Offline routing rule simulator matching domains, URLs, IPs, and process names
//! against a [`RoutingProfile`] in exact priority order (mirroring `sing-box` evaluation).

use std::net::IpAddr;

use ipnet::IpNet;
use uuid::Uuid;

use crate::model::{ProxyMode, RoutingPreset, RoutingProfile, RoutingRule, RuleAction};

/// Result of simulating a single destination or process through a [`RoutingProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMatchResult {
    /// Matched user rule ID, if the decision came from a rule in `profile.rules`.
    pub matched_rule_id: Option<Uuid>,
    /// Human-readable rule or preset label.
    pub matched_rule_name: String,
    /// Specific matcher expression that hit (e.g. `"suffix: discord.gg"`).
    pub matched_entry: String,
    /// Final routing action.
    pub action: RuleAction,
}

/// Evaluates `raw_query` (URL, domain, IP, `.exe` name, or full path) against `profile`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn match_route(
    profile: &RoutingProfile,
    proxy_mode: ProxyMode,
    raw_query: &str,
) -> RouteMatchResult {
    let query = raw_query.trim();
    if query.is_empty() {
        return RouteMatchResult {
            matched_rule_id: None,
            matched_rule_name: "Default".to_owned(),
            matched_entry: String::new(),
            action: profile.final_action,
        };
    }

    match proxy_mode {
        ProxyMode::Direct => {
            return RouteMatchResult {
                matched_rule_id: None,
                matched_rule_name: "Direct Mode".to_owned(),
                matched_entry: "global override".to_owned(),
                action: RuleAction::Direct,
            };
        }
        ProxyMode::Global => {
            if let Some(ip) = parse_query_ip(query)
                && is_private_ip(ip)
                && profile.presets.contains(&RoutingPreset::BypassLan)
            {
                return RouteMatchResult {
                    matched_rule_id: None,
                    matched_rule_name: "Bypass LAN preset".to_owned(),
                    matched_entry: format!("private IP: {ip}"),
                    action: RuleAction::Direct,
                };
            }
            return RouteMatchResult {
                matched_rule_id: None,
                matched_rule_name: "Global Mode".to_owned(),
                matched_entry: "all traffic".to_owned(),
                action: RuleAction::Proxy,
            };
        }
        ProxyMode::Rule => {}
    }

    let ip_opt = parse_query_ip(query);
    let is_win_path = query.contains('\\') || (query.len() > 2 && query.as_bytes()[1] == b':');
    let is_exe = is_win_path || query.to_ascii_lowercase().ends_with(".exe");
    let domain_opt = if ip_opt.is_none() && !is_exe {
        extract_domain(query)
    } else {
        None
    };
    let lower_query = query.to_ascii_lowercase();
    let lower_proc_name = lower_query
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&lower_query);

    for rule in &profile.rules {
        if !rule.enabled {
            continue;
        }
        if let Some(entry) = match_single_rule(
            rule,
            &lower_query,
            lower_proc_name,
            is_exe,
            domain_opt.as_deref(),
            ip_opt,
        ) {
            return RouteMatchResult {
                matched_rule_id: Some(rule.id),
                matched_rule_name: rule.name.clone(),
                matched_entry: entry,
                action: rule.action,
            };
        }
    }

    if let Some(ip) = ip_opt
        && is_private_ip(ip)
        && profile.presets.contains(&RoutingPreset::BypassLan)
    {
        return RouteMatchResult {
            matched_rule_id: None,
            matched_rule_name: "Bypass LAN preset".to_owned(),
            matched_entry: format!("ip_is_private: {ip}"),
            action: RuleAction::Direct,
        };
    }

    if let Some(ref domain) = domain_opt
        && profile.presets.contains(&RoutingPreset::BypassRuCis)
        && is_ru_cis_domain(domain)
    {
        return RouteMatchResult {
            matched_rule_id: None,
            matched_rule_name: "Bypass RU/CIS preset".to_owned(),
            matched_entry: format!("suffix: {domain}"),
            action: RuleAction::Direct,
        };
    }

    RouteMatchResult {
        matched_rule_id: None,
        matched_rule_name: "Everything else".to_owned(),
        matched_entry: "default fallback".to_owned(),
        action: profile.final_action,
    }
}

fn match_single_rule(
    rule: &RoutingRule,
    lower_query: &str,
    lower_proc_name: &str,
    is_exe: bool,
    domain: Option<&str>,
    ip: Option<IpAddr>,
) -> Option<String> {
    if is_exe {
        for path in &rule.process_paths {
            let p = path.trim().to_ascii_lowercase();
            if !p.is_empty() && lower_query == p {
                return Some(format!("path: {path}"));
            }
        }
        for name in &rule.process_names {
            let n = name.trim().to_ascii_lowercase();
            if !n.is_empty() && lower_proc_name == n {
                return Some(format!("process: {name}"));
            }
        }
    }

    if let Some(dom) = domain {
        for d in &rule.domains {
            let needle = d.trim().trim_start_matches('.').to_ascii_lowercase();
            if !needle.is_empty() && dom == needle {
                return Some(format!("domain: {d}"));
            }
        }
        for suffix in &rule.domain_suffixes {
            let needle = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
            if !needle.is_empty()
                && (dom == needle
                    || dom
                        .strip_suffix(&needle)
                        .is_some_and(|prefix| prefix.ends_with('.')))
            {
                return Some(format!("suffix: {suffix}"));
            }
        }
        for kw in &rule.domain_keywords {
            let needle = kw.trim().to_ascii_lowercase();
            if !needle.is_empty() && dom.contains(&needle) {
                return Some(format!("keyword: {kw}"));
            }
        }
        for tag in &rule.geosite_tags {
            let t = tag.trim().to_ascii_lowercase();
            if !t.is_empty() && (t == "ru" || t == "category-ru") && is_ru_cis_domain(dom) {
                return Some(format!("geosite: {tag}"));
            }
            if !t.is_empty() && dom.contains(&t) {
                return Some(format!("geosite: {tag} (heuristic)"));
            }
        }
    }

    if let Some(addr) = ip {
        for raw_cidr in &rule.ip_cidrs {
            let trimmed = raw_cidr.trim();
            if let Ok(net) = trimmed.parse::<IpNet>() {
                if net.contains(&addr) {
                    return Some(format!("ip/cidr: {raw_cidr}"));
                }
            } else if let Ok(exact) = trimmed.parse::<IpAddr>()
                && exact == addr
            {
                return Some(format!("ip/cidr: {raw_cidr}"));
            }
        }
    }

    None
}

fn parse_query_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim().trim_matches(['[', ']']);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sock) = raw.trim().parse::<std::net::SocketAddr>() {
        return Some(sock.ip());
    }
    None
}

fn extract_domain(raw: &str) -> Option<String> {
    let stripped = raw
        .trim()
        .strip_prefix("https://")
        .or_else(|| raw.trim().strip_prefix("http://"))
        .unwrap_or_else(|| raw.trim());
    let host_port = stripped
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(stripped)
        .trim();
    let host = host_port.rsplit_once(':').map_or(host_port, |(h, p)| {
        if p.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            host_port
        }
    });
    let clean = host.trim_end_matches('.').to_ascii_lowercase();
    (!clean.is_empty()).then_some(clean)
}

fn is_ru_cis_domain(domain: &str) -> bool {
    domain == "ru"
        || domain.rsplit('.').next().is_some_and(|tld| {
            tld.eq_ignore_ascii_case("ru")
                || tld.eq_ignore_ascii_case("su")
                || tld.eq_ignore_ascii_case("xn--p1ai")
        }) && domain.contains('.')
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_priority_order_domain_ip_process_and_presets() {
        let mut profile = RoutingProfile::default();
        let mut r1 = RoutingRule::new("Games Direct", RuleAction::Direct);
        r1.process_names.push("steam.exe".to_owned());

        let mut r2 = RoutingRule::new("Discord Proxy", RuleAction::Proxy);
        r2.domain_suffixes.push("discord.gg".to_owned());

        let mut r3 = RoutingRule::new("Block Bad", RuleAction::Block);
        r3.ip_cidrs.push("203.0.113.0/24".to_owned());

        let r1_id = r1.id;
        let r2_id = r2.id;
        let r3_id = r3.id;
        profile.rules = vec![r1, r2, r3];

        let m_proc = match_route(&profile, ProxyMode::Rule, r"C:\Steam\Steam.exe");
        assert_eq!(m_proc.matched_rule_id, Some(r1_id));
        assert_eq!(m_proc.action, RuleAction::Direct);

        let m_dom = match_route(&profile, ProxyMode::Rule, "https://cdn.discord.gg/abc");
        assert_eq!(m_dom.matched_rule_id, Some(r2_id));
        assert_eq!(m_dom.action, RuleAction::Proxy);

        let m_ip = match_route(&profile, ProxyMode::Rule, "203.0.113.42");
        assert_eq!(m_ip.matched_rule_id, Some(r3_id));
        assert_eq!(m_ip.action, RuleAction::Block);

        let m_lan = match_route(&profile, ProxyMode::Rule, "192.168.1.10");
        assert_eq!(m_lan.matched_rule_id, None);
        assert_eq!(m_lan.action, RuleAction::Direct);
        assert!(m_lan.matched_rule_name.contains("LAN"));

        let m_fall = match_route(&profile, ProxyMode::Rule, "example.org");
        assert_eq!(m_fall.action, RuleAction::Proxy);
        assert_eq!(m_fall.matched_rule_name, "Everything else");

        let m_direct_mode = match_route(&profile, ProxyMode::Direct, "cdn.discord.gg");
        assert_eq!(m_direct_mode.action, RuleAction::Direct);
    }
}
