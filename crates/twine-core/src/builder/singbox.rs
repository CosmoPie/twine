//! `sing-box v1.14.10` configuration builder (zero `cache_file`, modern 1.14 DNS/route syntax, enhanced TUN anti-loop).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

use serde_json::{Map, Value, json};

use crate::error::BuildError;
use crate::model::{
    DnsStrategy, InboundMode, Node, Protocol, ProxyMode, RoutingPreset, RoutingRule, RuleAction,
    RuleSetFormat, Security, Transport, TunDnsMode,
};

use super::planner::{BuildContext, LocalSocksEndpoint};

const TAG_PROXY: &str = "proxy";
const TAG_TANDEM: &str = "xray-tandem";
const TAG_DIRECT: &str = "direct";
const TAG_DNS_DIRECT: &str = "dns-direct";
const TAG_DNS_REMOTE: &str = "dns-remote";
const TAG_DNS_FAKEIP: &str = "dns-fakeip";

/// Target outbound compiled by [`SingBoxConfigBuilder`].
#[derive(Clone, Copy)]
pub enum SingBoxTarget<'a> {
    /// Direct proxy node handled natively by `sing-box`.
    DirectNode(&'a Node),
    /// Tandem mode: `sing-box` chains proxy traffic into a local `xray.exe` SOCKS5 bridge.
    Tandem {
        /// Upstream node(s) handled by `xray.exe` (all member domains/IPs excluded from TUN anti-loop).
        upstream_nodes: &'a [&'a Node],
        /// Loopback SOCKS5 endpoint exposed by `xray.exe`.
        socks: &'a LocalSocksEndpoint,
    },
}

/// Compiler from Twine's internal domain model to `sing-box v1.14.10` JSON.
pub struct SingBoxConfigBuilder;

impl SingBoxConfigBuilder {
    /// Compiles a complete `sing-box v1.14.10` configuration JSON with zero disk-write options.
    pub fn build(target: SingBoxTarget<'_>, ctx: &BuildContext) -> Result<Value, BuildError> {
        let (proxy_tag, primary_outbound, server_hosts, is_tandem): (&str, Value, Vec<&str>, bool) =
            match target {
                SingBoxTarget::DirectNode(node) => {
                    if let Some(reason) = node.xray_requirement_reason() {
                        return Err(BuildError::UnsupportedBySingBox {
                            node_name: node.name.clone(),
                            reason: reason.to_owned(),
                        });
                    }
                    (
                        TAG_PROXY,
                        build_node_outbound(node, TAG_PROXY, ctx.fragment.enabled)?,
                        vec![node.server.as_str()],
                        false,
                    )
                }
                SingBoxTarget::Tandem {
                    upstream_nodes,
                    socks,
                } => (
                    TAG_TANDEM,
                    build_tandem_socks_outbound(socks),
                    upstream_nodes.iter().map(|n| n.server.as_str()).collect(),
                    true,
                ),
            };

        for user_rule in &ctx.routing.rules {
            if user_rule.enabled {
                user_rule
                    .validate_cidrs()
                    .map_err(BuildError::InvalidConfig)?;
            }
        }

        let exclude_cidrs = collect_server_cidrs(&server_hosts, &ctx.resolved_server_ips);
        let server_domains: Vec<&str> = server_hosts
            .into_iter()
            .filter(|h| h.parse::<IpAddr>().is_err())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let (installed_srs_tags, srs_paths) = collect_installed_srs(ctx);
        let mut referenced_srs_tags = BTreeSet::new();

        let dns = build_dns(
            ctx,
            proxy_tag,
            &server_domains,
            &installed_srs_tags,
            &mut referenced_srs_tags,
        );
        let inbounds = build_inbounds(ctx, &exclude_cidrs);
        let mut endpoints = Vec::new();
        let mut outbounds = Vec::new();
        if let SingBoxTarget::DirectNode(node) = target
            && matches!(node.protocol, Protocol::WireGuard { .. })
        {
            endpoints.push(build_wireguard_endpoint(node, proxy_tag));
        } else {
            outbounds.push(primary_outbound);
        }
        outbounds.push(json!({
            "type": "direct",
            "tag": TAG_DIRECT
        }));
        let route = build_route(
            ctx,
            proxy_tag,
            is_tandem,
            &exclude_cidrs,
            &installed_srs_tags,
            &srs_paths,
            &mut referenced_srs_tags,
        )?;

        // Zero SSD wear: `experimental.cache_file` is intentionally NEVER emitted,
        // and `log.output` is omitted so logs stream strictly to stdout/stderr -> RAM ring buffer.
        let mut root = json!({
            "log": {
                "level": "info",
                "timestamp": true
            },
            "dns": dns,
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": route,
            "experimental": {
                "clash_api": {
                    "external_controller": ctx.clash_api.controller_addr(),
                    "secret": ctx.clash_api.secret,
                    "access_control_allow_origin": ["http://127.0.0.1"],
                    "access_control_allow_private_network": false
                }
            }
        });
        if !endpoints.is_empty() {
            root["endpoints"] = Value::Array(endpoints);
        }
        Ok(root)
    }

    /// Compiles a `sing-box v1.14.10` config using a native `urltest` auto-select group across `nodes`.
    pub fn build_urltest(nodes: &[&Node], ctx: &BuildContext) -> Result<Value, BuildError> {
        if nodes.is_empty() {
            return Err(BuildError::InvalidConfig(
                "auto-select group must contain at least one server".to_owned(),
            ));
        }

        for user_rule in &ctx.routing.rules {
            if user_rule.enabled {
                user_rule
                    .validate_cidrs()
                    .map_err(BuildError::InvalidConfig)?;
            }
        }

        let mut member_tags = Vec::with_capacity(nodes.len());
        let mut outbounds = Vec::with_capacity(nodes.len() + 2);
        let mut endpoints = Vec::new();
        let mut domain_set = BTreeSet::new();
        let mut cidr_set = BTreeSet::new();

        for (idx, node) in nodes.iter().enumerate() {
            let tag = format!("auto-{idx}");
            if matches!(node.protocol, Protocol::WireGuard { .. }) {
                endpoints.push(build_wireguard_endpoint(node, &tag));
            } else {
                outbounds.push(build_node_outbound(node, &tag, ctx.fragment.enabled)?);
            }
            member_tags.push(tag);
            if let Ok(ip) = strip_ip_brackets(node.server.as_str()).parse::<IpAddr>() {
                if is_routable_server_ip(ip) {
                    cidr_set.insert(ip_to_host_cidr(ip));
                }
            } else {
                domain_set.insert(node.server.as_str());
            }
        }
        for &ip in &ctx.resolved_server_ips {
            if is_routable_server_ip(ip) {
                cidr_set.insert(ip_to_host_cidr(ip));
            }
        }

        let mut all_outbounds = Vec::with_capacity(outbounds.len() + 2);
        all_outbounds.push(json!({
            "type": "urltest",
            "tag": TAG_PROXY,
            "outbounds": member_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "3m",
            "tolerance": 50,
            "interrupt_exist_connections": false
        }));
        all_outbounds.extend(outbounds);
        all_outbounds.push(json!({
            "type": "direct",
            "tag": TAG_DIRECT
        }));

        let server_domains: Vec<&str> = domain_set.into_iter().collect();
        let exclude_cidrs: Vec<String> = cidr_set.into_iter().collect();

        let (installed_srs_tags, srs_paths) = collect_installed_srs(ctx);
        let mut referenced_srs_tags = BTreeSet::new();

        let dns = build_dns(
            ctx,
            TAG_PROXY,
            &server_domains,
            &installed_srs_tags,
            &mut referenced_srs_tags,
        );
        let inbounds = build_inbounds(ctx, &exclude_cidrs);
        let route = build_route(
            ctx,
            TAG_PROXY,
            false,
            &exclude_cidrs,
            &installed_srs_tags,
            &srs_paths,
            &mut referenced_srs_tags,
        )?;

        let mut root = json!({
            "log": {
                "level": "info",
                "timestamp": true
            },
            "dns": dns,
            "inbounds": inbounds,
            "outbounds": all_outbounds,
            "route": route,
            "experimental": {
                "clash_api": {
                    "external_controller": ctx.clash_api.controller_addr(),
                    "secret": ctx.clash_api.secret,
                    "access_control_allow_origin": ["http://127.0.0.1"],
                    "access_control_allow_private_network": false
                }
            }
        });
        if !endpoints.is_empty() {
            root["endpoints"] = Value::Array(endpoints);
        }
        Ok(root)
    }

    /// Builds a single ephemeral `sing-box v1.14.10` config for batched URL-delay testing
    /// of 10–20 `sing-box`-compatible nodes over separate loopback SOCKS5 ports (fed via `-c stdin`, 0 SSD writes).
    pub fn build_url_test_batch(batch: &[(u16, &Node)]) -> Result<Value, BuildError> {
        if batch.is_empty() {
            return Err(BuildError::InvalidConfig(
                "url test batch must not be empty".to_owned(),
            ));
        }

        let mut inbounds = Vec::with_capacity(batch.len());
        let mut outbounds = Vec::with_capacity(batch.len() + 1);
        let mut endpoints = Vec::new();
        let mut rules = Vec::with_capacity(batch.len());

        for (idx, (port, node)) in batch.iter().enumerate() {
            let in_tag = format!("probe-in-{idx}");
            let out_tag = format!("probe-out-{idx}");
            inbounds.push(json!({
                "type": "socks",
                "tag": in_tag,
                "listen": "127.0.0.1",
                "listen_port": port
            }));
            if matches!(node.protocol, Protocol::WireGuard { .. }) {
                endpoints.push(build_wireguard_endpoint(node, &out_tag));
            } else {
                outbounds.push(build_node_outbound(node, &out_tag, false)?);
            }
            rules.push(json!({
                "inbound": [in_tag],
                "action": "route",
                "outbound": out_tag
            }));
        }
        outbounds.push(json!({ "type": "direct", "tag": TAG_DIRECT }));

        let mut root = json!({
            "log": { "level": "error" },
            "dns": {
                "servers": [{ "type": "udp", "tag": TAG_DNS_DIRECT, "server": "1.1.1.1" }],
                "final": TAG_DNS_DIRECT,
                "strategy": "prefer_ipv4"
            },
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": {
                "auto_detect_interface": true,
                "default_domain_resolver": TAG_DNS_DIRECT,
                "rules": rules,
                "final": TAG_DIRECT
            }
        });
        if !endpoints.is_empty() {
            root["endpoints"] = Value::Array(endpoints);
        }
        Ok(root)
    }
}

fn strip_ip_brackets(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

fn is_routable_server_ip(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()
}

fn collect_server_cidrs(server_hosts: &[&str], resolved_ips: &[IpAddr]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for host in server_hosts {
        if let Ok(ip) = strip_ip_brackets(host).parse::<IpAddr>()
            && is_routable_server_ip(ip)
        {
            set.insert(ip_to_host_cidr(ip));
        }
    }
    for &ip in resolved_ips {
        if is_routable_server_ip(ip) {
            set.insert(ip_to_host_cidr(ip));
        }
    }
    set.into_iter().collect()
}

fn ip_to_host_cidr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    }
}

/// Parses a DNS server string that may be an IP literal, hostname, or `https://host[:port][/path]` URL.
fn parse_doh_endpoint(raw: &str) -> (String, Option<u16>, Option<String>) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        && let Ok(parsed) = url::Url::parse(&format!("https://{rest}"))
        && let Some(host) = parsed.host_str()
    {
        let bare = strip_ip_brackets(host).to_owned();
        let path =
            (!parsed.path().is_empty() && parsed.path() != "/").then(|| parsed.path().to_owned());
        return (bare, parsed.port(), path);
    }
    (strip_ip_brackets(trimmed).to_owned(), None, None)
}

/// Normalizes a `geosite:` or `geoip:` tag into its local compiled `.srs` rule-set tag.
#[must_use]
pub fn geo_compiled_tag(is_geoip: bool, raw_tag: &str) -> String {
    let prefix = if is_geoip {
        "geoip-dat-"
    } else {
        "geosite-dat-"
    };
    let normalized: String = raw_tag
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '@') {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("{prefix}{normalized}")
}

/// Resolves a `geosite:` or `geoip:` tag against the set of installed local `.srs` rule-set tags.
#[must_use]
pub fn resolve_geo_ruleset_tag(
    is_geoip: bool,
    raw_tag: &str,
    installed: &BTreeSet<String>,
) -> Option<String> {
    let compiled = geo_compiled_tag(is_geoip, raw_tag);
    if installed.contains(&compiled) {
        return Some(compiled);
    }
    let lower = raw_tag.trim().to_ascii_lowercase();
    let curated = if is_geoip {
        format!("geoip-{lower}")
    } else {
        format!("geosite-{lower}")
    };
    if installed.contains(&curated) {
        return Some(curated);
    }
    if !is_geoip && lower == "category-ru" && installed.contains("geosite-ru") {
        return Some("geosite-ru".to_owned());
    }
    None
}

fn collect_installed_srs(ctx: &BuildContext) -> (BTreeSet<String>, BTreeMap<String, &Path>) {
    let mut tags = BTreeSet::new();
    let mut paths = BTreeMap::new();
    for rs in &ctx.routing.rule_sets {
        if rs.format == RuleSetFormat::Srs {
            tags.insert(rs.tag.clone());
            paths.insert(rs.tag.clone(), rs.local_path.as_path());
        }
    }
    (tags, paths)
}

#[allow(clippy::too_many_lines)]
fn build_dns(
    ctx: &BuildContext,
    proxy_tag: &str,
    server_domains: &[&str],
    installed_srs_tags: &BTreeSet<String>,
    referenced_srs_tags: &mut BTreeSet<String>,
) -> Value {
    let (direct_host, _, _) = parse_doh_endpoint(&ctx.dns.direct_server);
    let direct_is_ip = direct_host.parse::<IpAddr>().is_ok();

    let (remote_host, remote_port, remote_path) = parse_doh_endpoint(&ctx.dns.remote_server);
    let remote_is_ip = remote_host.parse::<IpAddr>().is_ok();

    let mut direct_dns = Map::new();
    direct_dns.insert("type".to_owned(), json!("udp"));
    direct_dns.insert("tag".to_owned(), json!(TAG_DNS_DIRECT));
    direct_dns.insert("server".to_owned(), json!(direct_host));
    if !direct_is_ip {
        direct_dns.insert("domain_resolver".to_owned(), json!("dns-local"));
    }

    let mut remote_dns = Map::new();
    remote_dns.insert("type".to_owned(), json!("https"));
    remote_dns.insert("tag".to_owned(), json!(TAG_DNS_REMOTE));
    remote_dns.insert("server".to_owned(), json!(remote_host));
    if let Some(p) = remote_port {
        remote_dns.insert("server_port".to_owned(), json!(p));
    }
    if let Some(path) = remote_path {
        remote_dns.insert("path".to_owned(), json!(path));
    }
    remote_dns.insert("detour".to_owned(), json!(proxy_tag));
    // If remote DoH server is a hostname (e.g. `dns.google`), provide an explicit domain_resolver.
    if !remote_is_ip {
        remote_dns.insert("domain_resolver".to_owned(), json!(TAG_DNS_DIRECT));
    }

    let mut servers = Vec::with_capacity(4);
    if !direct_is_ip {
        servers.push(json!({
            "type": "local",
            "tag": "dns-local"
        }));
    }
    servers.push(Value::Object(direct_dns));
    servers.push(Value::Object(remote_dns));

    let use_tun = matches!(ctx.inbound_mode, InboundMode::Tun | InboundMode::Mixed);
    let use_fakeip = use_tun && matches!(ctx.dns.tun_dns_mode, TunDnsMode::FakeIp);

    if use_fakeip {
        servers.push(json!({
            "type": "fakeip",
            "tag": TAG_DNS_FAKEIP,
            "inet4_range": "198.18.0.0/15",
            "inet6_range": "fc00::/18"
        }));
    }

    let mut rules = Vec::new();
    // Avoid IPv6 blackhole resets on IPv4-only Windows networks when TUN runs IPv4-only.
    if use_tun
        && matches!(
            ctx.dns.strategy,
            DnsStrategy::PreferIpv4 | DnsStrategy::Ipv4Only
        )
    {
        rules.push(json!({
            "query_type": ["AAAA"],
            "action": "predefined",
            "rcode": "NOERROR"
        }));
    }
    if !server_domains.is_empty() {
        rules.push(json!({
            "domain": server_domains,
            "action": "route",
            "server": TAG_DNS_DIRECT
        }));
    }
    rules.push(json!({
        "domain_suffix": ["local", "lan"],
        "action": "route",
        "server": TAG_DNS_DIRECT
    }));

    if ctx.proxy_mode == ProxyMode::Rule
        && ctx.routing.presets.contains(&RoutingPreset::BypassRuCis)
    {
        rules.push(json!({
            "domain_suffix": ["ru", "su", "xn--p1ai"],
            "action": "route",
            "server": TAG_DNS_DIRECT
        }));
    }

    // Mirror enabled user `Direct` domain & geosite matchers into separate DNS rules
    // (acts as logical OR and works in both RealIP and FakeIP before the FakeIP catch-all).
    if ctx.proxy_mode == ProxyMode::Rule {
        for user_rule in &ctx.routing.rules {
            if !user_rule.enabled || user_rule.action != RuleAction::Direct {
                continue;
            }
            if !user_rule.domains.is_empty() {
                rules.push(json!({
                    "domain": user_rule.domains,
                    "action": "route",
                    "server": TAG_DNS_DIRECT
                }));
            }
            if !user_rule.domain_suffixes.is_empty() {
                rules.push(json!({
                    "domain_suffix": user_rule.domain_suffixes,
                    "action": "route",
                    "server": TAG_DNS_DIRECT
                }));
            }
            if !user_rule.domain_keywords.is_empty() {
                rules.push(json!({
                    "domain_keyword": user_rule.domain_keywords,
                    "action": "route",
                    "server": TAG_DNS_DIRECT
                }));
            }
            let mut direct_geosite_rs = Vec::new();
            for tag in &user_rule.geosite_tags {
                if let Some(resolved) = resolve_geo_ruleset_tag(false, tag, installed_srs_tags)
                    && !direct_geosite_rs.contains(&resolved)
                {
                    referenced_srs_tags.insert(resolved.clone());
                    direct_geosite_rs.push(resolved);
                }
            }
            if !direct_geosite_rs.is_empty() {
                rules.push(json!({
                    "rule_set": direct_geosite_rs,
                    "action": "route",
                    "server": TAG_DNS_DIRECT
                }));
            }
        }
    }

    if use_fakeip {
        rules.push(json!({
            "query_type": ["A", "AAAA"],
            "action": "route",
            "server": TAG_DNS_FAKEIP
        }));
    }

    let final_dns = match ctx.proxy_mode {
        ProxyMode::Direct => TAG_DNS_DIRECT,
        ProxyMode::Rule | ProxyMode::Global => TAG_DNS_REMOTE,
    };

    json!({
        "servers": servers,
        "rules": rules,
        "final": final_dns,
        "strategy": ctx.dns.strategy.as_singbox_str()
    })
}

fn build_inbounds(ctx: &BuildContext, exclude_cidrs: &[String]) -> Value {
    let mixed_inbound = || {
        json!({
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": ctx.mixed_port
        })
    };
    let tun_addresses = match ctx.dns.strategy {
        DnsStrategy::PreferIpv4 | DnsStrategy::Ipv4Only => json!(["172.19.0.1/30"]),
        DnsStrategy::PreferIpv6 | DnsStrategy::Ipv6Only => {
            json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
        }
    };
    let tun_inbound = || {
        let mut tun = Map::new();
        tun.insert("type".to_owned(), json!("tun"));
        tun.insert("tag".to_owned(), json!("tun-in"));
        tun.insert("interface_name".to_owned(), json!("twine-tun0"));
        tun.insert("address".to_owned(), tun_addresses.clone());
        tun.insert("mtu".to_owned(), json!(9000));
        tun.insert("auto_route".to_owned(), json!(true));
        tun.insert("strict_route".to_owned(), json!(true));
        tun.insert("stack".to_owned(), json!("gvisor"));
        tun.insert("endpoint_independent_nat".to_owned(), json!(true));
        if !exclude_cidrs.is_empty() {
            tun.insert("route_exclude_address".to_owned(), json!(exclude_cidrs));
        }
        Value::Object(tun)
    };

    match ctx.inbound_mode {
        InboundMode::SystemProxy => json!([mixed_inbound()]),
        InboundMode::Tun => json!([tun_inbound()]),
        InboundMode::Mixed => json!([mixed_inbound(), tun_inbound()]),
    }
}

fn build_route(
    ctx: &BuildContext,
    proxy_tag: &str,
    is_tandem: bool,
    exclude_cidrs: &[String],
    installed_srs_tags: &BTreeSet<String>,
    srs_paths: &BTreeMap<String, &Path>,
    referenced_srs_tags: &mut BTreeSet<String>,
) -> Result<Value, BuildError> {
    let mut rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "port": 53, "action": "hijack-dns" }),
    ];

    // Enhanced TUN Anti-Loop for tandem mode:
    // 1) route.auto_detect_interface = true (set below)
    // 2) Full process_path of our exact xray.exe binary -> direct (fallback to process_name if unknown)
    // 3) Deterministic proxy server IP CIDR -> direct (paired with tun.route_exclude_address)
    if is_tandem {
        if let Some(xray_path) = &ctx.xray_binary_path {
            rules.push(json!({
                "process_path": [xray_path.to_string_lossy()],
                "action": "route",
                "outbound": TAG_DIRECT
            }));
        } else {
            rules.push(json!({
                "process_name": ["xray.exe"],
                "action": "route",
                "outbound": TAG_DIRECT
            }));
        }
    }

    if !exclude_cidrs.is_empty() {
        rules.push(json!({
            "ip_cidr": exclude_cidrs,
            "action": "route",
            "outbound": TAG_DIRECT
        }));
    }

    match ctx.proxy_mode {
        ProxyMode::Direct => {
            // Direct mode routes everything directly.
        }
        ProxyMode::Global => {
            rules.push(json!({
                "ip_is_private": true,
                "action": "route",
                "outbound": TAG_DIRECT
            }));
        }
        ProxyMode::Rule => {
            append_rule_mode_entries(
                ctx,
                proxy_tag,
                &mut rules,
                installed_srs_tags,
                referenced_srs_tags,
            )?;
        }
    }

    let rule_sets: Vec<Value> = referenced_srs_tags
        .iter()
        .filter_map(|tag| {
            let path = srs_paths.get(tag)?;
            Some(json!({
                "type": "local",
                "tag": tag,
                "format": "binary",
                "path": path.to_string_lossy()
            }))
        })
        .collect();

    let final_outbound = match ctx.proxy_mode {
        ProxyMode::Direct => TAG_DIRECT,
        ProxyMode::Global => proxy_tag,
        ProxyMode::Rule => match ctx.routing.final_action {
            RuleAction::Direct => TAG_DIRECT,
            RuleAction::Proxy | RuleAction::Block => proxy_tag,
        },
    };

    let mut route = Map::new();
    route.insert("auto_detect_interface".to_owned(), json!(true));
    if matches!(ctx.inbound_mode, InboundMode::Tun | InboundMode::Mixed) {
        route.insert("find_process".to_owned(), json!(true));
    }
    route.insert("default_domain_resolver".to_owned(), json!(TAG_DNS_DIRECT));
    route.insert("rules".to_owned(), Value::Array(rules));
    if !rule_sets.is_empty() {
        route.insert("rule_set".to_owned(), Value::Array(rule_sets));
    }
    route.insert("final".to_owned(), json!(final_outbound));
    Ok(Value::Object(route))
}

fn append_rule_mode_entries(
    ctx: &BuildContext,
    proxy_tag: &str,
    rules: &mut Vec<Value>,
    installed_srs_tags: &BTreeSet<String>,
    referenced_srs_tags: &mut BTreeSet<String>,
) -> Result<(), BuildError> {
    if ctx.routing.presets.contains(&RoutingPreset::BypassLan) {
        rules.push(json!({
            "ip_is_private": true,
            "action": "route",
            "outbound": TAG_DIRECT
        }));
    }

    if ctx.routing.presets.contains(&RoutingPreset::AdBlock)
        && installed_srs_tags.contains("geosite-category-ads-all")
    {
        referenced_srs_tags.insert("geosite-category-ads-all".to_owned());
        rules.push(json!({
            "rule_set": ["geosite-category-ads-all"],
            "action": "reject"
        }));
    }

    for user_rule in &ctx.routing.rules {
        if !user_rule.enabled {
            continue;
        }
        let mut resolved_rule_sets = Vec::new();
        for tag in &user_rule.rule_sets {
            if !installed_srs_tags.contains(tag) {
                return Err(BuildError::InvalidConfig(format!(
                    "rule '{}' references rule-set '{tag}', which is not downloaded yet (open Routing > Profile > Databases)",
                    user_rule.name
                )));
            }
            if !resolved_rule_sets.contains(tag) {
                resolved_rule_sets.push(tag.clone());
                referenced_srs_tags.insert(tag.clone());
            }
        }
        for (is_geoip, tags, kind_label, dat_name) in [
            (false, &user_rule.geosite_tags, "geosite", "geosite.dat"),
            (true, &user_rule.geoip_tags, "geoip", "geoip.dat"),
        ] {
            for tag in tags {
                let Some(resolved) = resolve_geo_ruleset_tag(is_geoip, tag, installed_srs_tags)
                else {
                    return Err(BuildError::InvalidConfig(format!(
                        "rule '{}' references {kind_label} '{tag}', which is not compiled yet (download {dat_name} in Routing > Profile > Databases)",
                        user_rule.name
                    )));
                };
                if !resolved_rule_sets.contains(&resolved) {
                    resolved_rule_sets.push(resolved.clone());
                    referenced_srs_tags.insert(resolved);
                }
            }
        }
        if let Some(compiled) = compile_routing_rule(user_rule, &resolved_rule_sets, proxy_tag) {
            rules.push(compiled);
        }
    }

    if ctx.routing.presets.contains(&RoutingPreset::BypassRuCis) {
        rules.push(json!({
            "domain_suffix": ["ru", "su", "xn--p1ai"],
            "action": "route",
            "outbound": TAG_DIRECT
        }));
    }
    Ok(())
}

fn compile_routing_rule(
    rule: &RoutingRule,
    resolved_rule_sets: &[String],
    proxy_tag: &str,
) -> Option<Value> {
    let mut matchers: Vec<Value> = Vec::new();
    if !rule.domains.is_empty() {
        matchers.push(json!({ "domain": rule.domains }));
    }
    if !rule.domain_suffixes.is_empty() {
        matchers.push(json!({ "domain_suffix": rule.domain_suffixes }));
    }
    if !rule.domain_keywords.is_empty() {
        matchers.push(json!({ "domain_keyword": rule.domain_keywords }));
    }
    if !rule.ip_cidrs.is_empty() {
        matchers.push(json!({ "ip_cidr": rule.ip_cidrs }));
    }
    if !resolved_rule_sets.is_empty() {
        matchers.push(json!({ "rule_set": resolved_rule_sets }));
    }
    if !rule.process_names.is_empty() {
        matchers.push(json!({ "process_name": rule.process_names }));
    }
    if !rule.process_paths.is_empty() {
        matchers.push(json!({ "process_path": rule.process_paths }));
    }
    if !rule.android_packages.is_empty() {
        matchers.push(json!({ "package_name": rule.android_packages }));
    }

    if matchers.is_empty() {
        return None;
    }

    let mut obj = if matchers.len() == 1 {
        match matchers.pop()? {
            Value::Object(map) => map,
            _ => return None,
        }
    } else {
        let mut logical = Map::new();
        logical.insert("type".to_owned(), json!("logical"));
        logical.insert("mode".to_owned(), json!("or"));
        logical.insert("rules".to_owned(), Value::Array(matchers));
        logical
    };

    match rule.action {
        RuleAction::Proxy => {
            obj.insert("action".to_owned(), json!("route"));
            obj.insert("outbound".to_owned(), json!(proxy_tag));
        }
        RuleAction::Direct => {
            obj.insert("action".to_owned(), json!("route"));
            obj.insert("outbound".to_owned(), json!(TAG_DIRECT));
        }
        RuleAction::Block => {
            obj.insert("action".to_owned(), json!("reject"));
        }
    }

    Some(Value::Object(obj))
}

fn build_tandem_socks_outbound(socks: &LocalSocksEndpoint) -> Value {
    json!({
        "type": "socks",
        "tag": TAG_TANDEM,
        "server": "127.0.0.1",
        "server_port": socks.port,
        "version": "5",
        "username": socks.username,
        "password": socks.password
    })
}

fn build_node_outbound(node: &Node, tag: &str, tls_fragment: bool) -> Result<Value, BuildError> {
    let mut obj = Map::new();
    obj.insert("tag".to_owned(), json!(tag));
    obj.insert("server".to_owned(), json!(node.server));
    obj.insert("server_port".to_owned(), json!(node.port));

    match &node.protocol {
        Protocol::Vless { uuid, flow, .. } => {
            obj.insert("type".to_owned(), json!("vless"));
            obj.insert("uuid".to_owned(), json!(uuid));
            if let Some(f) = flow {
                obj.insert("flow".to_owned(), json!(f));
            }
        }
        Protocol::Vmess {
            uuid,
            alter_id,
            cipher,
        } => {
            obj.insert("type".to_owned(), json!("vmess"));
            obj.insert("uuid".to_owned(), json!(uuid));
            obj.insert("alter_id".to_owned(), json!(alter_id));
            obj.insert("security".to_owned(), json!(cipher));
        }
        Protocol::Trojan { password } => {
            obj.insert("type".to_owned(), json!("trojan"));
            obj.insert("password".to_owned(), json!(password));
        }
        Protocol::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
        } => {
            obj.insert("type".to_owned(), json!("shadowsocks"));
            obj.insert("method".to_owned(), json!(method));
            obj.insert("password".to_owned(), json!(password));
            if let Some(p) = plugin {
                obj.insert("plugin".to_owned(), json!(p));
            }
            if let Some(opts) = plugin_opts {
                obj.insert("plugin_opts".to_owned(), json!(opts));
            }
        }
        Protocol::Hysteria2 {
            password,
            obfs,
            up_mbps,
            down_mbps,
        } => {
            obj.insert("type".to_owned(), json!("hysteria2"));
            obj.insert("password".to_owned(), json!(password));
            if let Some(o) = obfs {
                obj.insert(
                    "obfs".to_owned(),
                    json!({
                        "type": o.obfs_type,
                        "password": o.password
                    }),
                );
            }
            if let Some(up) = up_mbps {
                obj.insert("up_mbps".to_owned(), json!(up));
            }
            if let Some(down) = down_mbps {
                obj.insert("down_mbps".to_owned(), json!(down));
            }
        }
        Protocol::Tuic {
            uuid,
            password,
            congestion_control,
            udp_relay_mode,
        } => {
            obj.insert("type".to_owned(), json!("tuic"));
            obj.insert("uuid".to_owned(), json!(uuid));
            obj.insert("password".to_owned(), json!(password));
            if let Some(cc) = congestion_control {
                obj.insert("congestion_control".to_owned(), json!(cc));
            }
            if let Some(mode) = udp_relay_mode {
                obj.insert("udp_relay_mode".to_owned(), json!(mode));
            }
        }
        Protocol::WireGuard { .. } => {
            // WireGuard nodes are emitted as `endpoints[]` in sing-box v1.14.10.
            return Ok(build_wireguard_endpoint(node, tag));
        }
    }

    let is_quic = matches!(
        node.protocol,
        Protocol::Hysteria2 { .. } | Protocol::Tuic { .. }
    );
    let allow_utls = !is_quic;
    if let Some(tls) = build_tls(&node.security, allow_utls, tls_fragment && !is_quic) {
        obj.insert("tls".to_owned(), tls);
    }

    if let Some(transport) = build_transport(&node.transport)? {
        obj.insert("transport".to_owned(), transport);
    }

    Ok(Value::Object(obj))
}

fn build_wireguard_endpoint(node: &Node, tag: &str) -> Value {
    let Protocol::WireGuard {
        private_key,
        peer_public_key,
        pre_shared_key,
        local_address,
        mtu,
        reserved,
    } = &node.protocol
    else {
        return json!({});
    };
    let mut peer = Map::new();
    peer.insert("address".to_owned(), json!(node.server));
    peer.insert("port".to_owned(), json!(node.port));
    peer.insert("public_key".to_owned(), json!(peer_public_key));
    peer.insert("allowed_ips".to_owned(), json!(["0.0.0.0/0", "::/0"]));
    if let Some(psk) = pre_shared_key.as_deref().filter(|v| !v.is_empty()) {
        peer.insert("pre_shared_key".to_owned(), json!(psk));
    }
    if !reserved.is_empty() {
        peer.insert("reserved".to_owned(), json!(reserved));
    }
    let addrs = if local_address.is_empty() {
        vec!["172.16.0.2/32".to_owned()]
    } else {
        local_address.clone()
    };
    let mut obj = Map::new();
    obj.insert("type".to_owned(), json!("wireguard"));
    obj.insert("tag".to_owned(), json!(tag));
    obj.insert("address".to_owned(), json!(addrs));
    obj.insert("private_key".to_owned(), json!(private_key));
    if let Some(m) = mtu {
        obj.insert("mtu".to_owned(), json!(m));
    }
    obj.insert("peers".to_owned(), Value::Array(vec![Value::Object(peer)]));
    Value::Object(obj)
}

fn build_tls(security: &Security, allow_utls: bool, enable_fragment: bool) -> Option<Value> {
    match security {
        Security::None => None,
        Security::Tls(cfg) => {
            let mut tls = Map::new();
            tls.insert("enabled".to_owned(), json!(true));
            if let Some(sni) = &cfg.server_name {
                tls.insert("server_name".to_owned(), json!(sni));
            }
            if !cfg.alpn.is_empty() {
                tls.insert("alpn".to_owned(), json!(cfg.alpn));
            }
            if cfg.insecure {
                tls.insert("insecure".to_owned(), json!(true));
            }
            if allow_utls && let Some(fp) = &cfg.fingerprint {
                tls.insert(
                    "utls".to_owned(),
                    json!({
                        "enabled": true,
                        "fingerprint": fp
                    }),
                );
            }
            if enable_fragment {
                tls.insert("fragment".to_owned(), json!(true));
                tls.insert("fragment_fallback_delay".to_owned(), json!("500ms"));
            }
            Some(Value::Object(tls))
        }
        Security::Reality(cfg) => {
            let mut tls = Map::new();
            tls.insert("enabled".to_owned(), json!(true));
            tls.insert("server_name".to_owned(), json!(cfg.server_name));
            tls.insert(
                "utls".to_owned(),
                json!({
                    "enabled": true,
                    "fingerprint": cfg.fingerprint
                }),
            );
            tls.insert(
                "reality".to_owned(),
                json!({
                    "enabled": true,
                    "public_key": cfg.public_key,
                    "short_id": cfg.short_id
                }),
            );
            if enable_fragment {
                tls.insert("fragment".to_owned(), json!(true));
                tls.insert("fragment_fallback_delay".to_owned(), json!("500ms"));
            }
            Some(Value::Object(tls))
        }
    }
}

fn build_transport(transport: &Transport) -> Result<Option<Value>, BuildError> {
    match transport {
        Transport::Tcp { .. } => Ok(None),
        Transport::Ws {
            path,
            host,
            headers,
        } => {
            let mut ws = Map::new();
            ws.insert("type".to_owned(), json!("ws"));
            ws.insert("path".to_owned(), json!(path));
            let mut hdrs = headers.clone();
            if let Some(h) = host {
                hdrs.entry("Host".to_owned()).or_insert_with(|| h.clone());
            }
            if !hdrs.is_empty() {
                ws.insert("headers".to_owned(), json!(hdrs));
            }
            Ok(Some(Value::Object(ws)))
        }
        Transport::Grpc { service_name, .. } => Ok(Some(json!({
            "type": "grpc",
            "service_name": service_name
        }))),
        Transport::HttpUpgrade { path, host } => {
            let mut hu = Map::new();
            hu.insert("type".to_owned(), json!("httpupgrade"));
            hu.insert("path".to_owned(), json!(path));
            if let Some(h) = host {
                hu.insert("host".to_owned(), json!(h));
            }
            Ok(Some(Value::Object(hu)))
        }
        Transport::Xhttp { .. } => Err(BuildError::InvalidConfig(
            "xhttp transport cannot be compiled into a sing-box outbound".to_owned(),
        )),
        Transport::Mkcp { .. } => Err(BuildError::InvalidConfig(
            "mKCP transport cannot be compiled into a sing-box outbound".to_owned(),
        )),
    }
}
