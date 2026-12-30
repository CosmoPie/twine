//! `Xray-core v26.12.22` configuration builder (tandem `xhttp` bridge, standalone mode, and batched URL-delay configs).

use serde_json::{Map, Value, json};

use crate::error::BuildError;
use crate::model::{
    FragmentConfig, Node, NoiseConfig, Protocol, ProxyMode, RoutingPreset, RoutingRule, RuleAction,
    Security, Transport,
};

use super::planner::{BuildContext, LocalSocksEndpoint};

const TAG_PROXY: &str = "proxy";
const TAG_DIRECT: &str = "direct";
const TAG_BLOCK: &str = "block";
const TAG_FRAGMENT: &str = "fragment-out";

/// Compiler from Twine's internal domain model to `Xray-core v26.12.22` JSON.
pub struct XrayConfigBuilder;

impl XrayConfigBuilder {
    /// Builds a minimal `Xray-core` bridge config for tandem mode (`sing-box -> local SOCKS5 -> xray -> remote`).
    ///
    /// Intended to be fed directly via `xray run -config stdin:` (zero disk writes).
    pub fn build_tandem_bridge(
        node: &Node,
        socks: &LocalSocksEndpoint,
        fragment: &FragmentConfig,
        noise: &NoiseConfig,
    ) -> Result<Value, BuildError> {
        let dialer = build_freedom_dialer(fragment, noise)?;
        let dialer_tag = dialer.as_ref().map(|_| TAG_FRAGMENT);
        let mut outbounds = vec![build_outbound(node, TAG_PROXY, dialer_tag)?];
        if let Some(frag_out) = dialer {
            outbounds.push(frag_out);
        }

        Ok(json!({
            "log": {
                "loglevel": "warning"
            },
            "inbounds": [
                {
                    "tag": "tandem-socks-in",
                    "listen": "127.0.0.1",
                    "port": socks.port,
                    "protocol": "socks",
                    "settings": {
                        "auth": "password",
                        "accounts": [
                            {
                                "user": socks.username,
                                "pass": socks.password
                            }
                        ],
                        "udp": true,
                        "ip": "127.0.0.1"
                    }
                }
            ],
            "outbounds": outbounds
        }))
    }

    /// Builds a standalone `Xray-core v26.12.22` config for pure `Xray` mode.
    #[allow(clippy::too_many_lines)]
    pub fn build_standalone(node: &Node, ctx: &BuildContext) -> Result<Value, BuildError> {
        let dialer = build_freedom_dialer(&ctx.fragment, &ctx.noise)?;
        let dialer_tag = dialer.as_ref().map(|_| TAG_FRAGMENT);
        let proxy_outbound = build_outbound(node, TAG_PROXY, dialer_tag)?;
        let mut outbounds = vec![
            proxy_outbound,
            json!({
                "tag": TAG_DIRECT,
                "protocol": "freedom"
            }),
        ];
        if let Some(frag_out) = dialer {
            outbounds.push(frag_out);
        }

        let mut rules = Vec::new();
        let mut needs_block = false;

        match ctx.proxy_mode {
            ProxyMode::Direct => {
                // Make `direct` the first outbound so unmatched traffic goes direct.
                outbounds.swap(0, 1);
            }
            ProxyMode::Global => {
                rules.push(json!({
                    "type": "field",
                    "ip": ["geoip:private"],
                    "outboundTag": TAG_DIRECT
                }));
            }
            ProxyMode::Rule => {
                if ctx.routing.presets.contains(&RoutingPreset::BypassLan) {
                    rules.push(json!({
                        "type": "field",
                        "ip": ["geoip:private"],
                        "outboundTag": TAG_DIRECT
                    }));
                }

                for user_rule in &ctx.routing.rules {
                    if user_rule.enabled {
                        let compiled = compile_xray_rules(user_rule);
                        if !compiled.is_empty() && user_rule.action == RuleAction::Block {
                            needs_block = true;
                        }
                        rules.extend(compiled);
                    }
                }

                if ctx.routing.presets.contains(&RoutingPreset::BypassRuCis) {
                    rules.push(json!({
                        "type": "field",
                        "domain": ["domain:ru", "domain:su", "domain:xn--p1ai"],
                        "outboundTag": TAG_DIRECT
                    }));
                }

                if ctx.routing.final_action == RuleAction::Direct {
                    outbounds.swap(0, 1);
                }
            }
        }

        if needs_block {
            outbounds.push(json!({
                "tag": TAG_BLOCK,
                "protocol": "blackhole"
            }));
        }

        let domain_strategy = match ctx.proxy_mode {
            ProxyMode::Global => "AsIs",
            ProxyMode::Rule | ProxyMode::Direct => "IPIfNonMatch",
        };
        let (dns_block, dns_rules) = build_xray_dns(&[node], ctx, Some(TAG_PROXY), None);
        let mut all_rules = dns_rules;
        all_rules.extend(rules);

        Ok(json!({
            "log": {
                "loglevel": "warning"
            },
            "dns": dns_block,
            "inbounds": [
                {
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": ctx.mixed_port,
                    "protocol": "socks",
                    "settings": {
                        "udp": true
                    },
                    "sniffing": {
                        "enabled": true,
                        "destOverride": ["http", "tls", "quic"]
                    }
                },
                {
                    "tag": "http-in",
                    "listen": "127.0.0.1",
                    "port": ctx.xray_http_port,
                    "protocol": "http",
                    "sniffing": {
                        "enabled": true,
                        "destOverride": ["http", "tls", "quic"]
                    }
                }
            ],
            "outbounds": outbounds,
            "routing": {
                "domainStrategy": domain_strategy,
                "rules": all_rules
            }
        }))
    }

    /// Builds a minimal `Xray-core` tandem bridge with a `leastPing` balancer + `burstObservatory`
    /// across multiple nodes (used when every member of an auto-select group requires Xray).
    pub fn build_tandem_balancer_bridge(
        nodes: &[&Node],
        socks: &LocalSocksEndpoint,
        fragment: &FragmentConfig,
        noise: &NoiseConfig,
    ) -> Result<Value, BuildError> {
        if nodes.is_empty() {
            return Err(BuildError::InvalidConfig(
                "balancer group must contain at least one server".to_owned(),
            ));
        }
        let dialer = build_freedom_dialer(fragment, noise)?;
        let dialer_tag = dialer.as_ref().map(|_| TAG_FRAGMENT);
        let mut outbounds = Vec::with_capacity(nodes.len() + usize::from(dialer.is_some()));
        let mut selectors = Vec::with_capacity(nodes.len());
        for (idx, node) in nodes.iter().enumerate() {
            let tag = format!("auto-{idx}");
            outbounds.push(build_outbound(node, &tag, dialer_tag)?);
            selectors.push(tag);
        }
        if let Some(frag_out) = dialer {
            outbounds.push(frag_out);
        }

        Ok(json!({
            "log": { "loglevel": "warning" },
            "inbounds": [
                {
                    "tag": "tandem-socks-in",
                    "listen": "127.0.0.1",
                    "port": socks.port,
                    "protocol": "socks",
                    "settings": {
                        "auth": "password",
                        "accounts": [{ "user": socks.username, "pass": socks.password }],
                        "udp": true,
                        "ip": "127.0.0.1"
                    }
                }
            ],
            "outbounds": outbounds,
            "burstObservatory": {
                "subjectSelector": selectors,
                "pingConfig": {
                    "destination": "https://www.gstatic.com/generate_204",
                    "interval": "30s",
                    "sampling": 2,
                    "timeout": "5s"
                }
            },
            "routing": {
                "balancers": [
                    {
                        "tag": "auto-balancer",
                        "selector": selectors,
                        "strategy": { "type": "leastPing" }
                    }
                ],
                "rules": [
                    {
                        "type": "field",
                        "inboundTag": ["tandem-socks-in"],
                        "balancerTag": "auto-balancer"
                    }
                ]
            }
        }))
    }

    /// Builds a standalone `Xray-core` config using a `leastPing` balancer + `burstObservatory`.
    pub fn build_balancer_standalone(
        nodes: &[&Node],
        ctx: &BuildContext,
    ) -> Result<Value, BuildError> {
        if nodes.is_empty() {
            return Err(BuildError::InvalidConfig(
                "balancer group must contain at least one server".to_owned(),
            ));
        }

        let dialer = build_freedom_dialer(&ctx.fragment, &ctx.noise)?;
        let dialer_tag = dialer.as_ref().map(|_| TAG_FRAGMENT);
        let mut outbounds = Vec::with_capacity(nodes.len() + 3);
        let mut selectors = Vec::with_capacity(nodes.len());
        for (idx, node) in nodes.iter().enumerate() {
            let tag = format!("auto-{idx}");
            outbounds.push(build_outbound(node, &tag, dialer_tag)?);
            selectors.push(tag);
        }
        outbounds.push(json!({ "tag": TAG_DIRECT, "protocol": "freedom" }));
        if let Some(frag_out) = dialer {
            outbounds.push(frag_out);
        }

        let (rules, needs_block) = build_balancer_rules(ctx);
        if needs_block {
            outbounds.push(json!({ "tag": TAG_BLOCK, "protocol": "blackhole" }));
        }

        let domain_strategy = match ctx.proxy_mode {
            ProxyMode::Global => "AsIs",
            ProxyMode::Rule | ProxyMode::Direct => "IPIfNonMatch",
        };
        let (dns_block, dns_rules) = build_xray_dns(nodes, ctx, None, Some("auto-balancer"));
        let mut all_rules = dns_rules;
        all_rules.extend(rules);

        Ok(json!({
            "log": { "loglevel": "warning" },
            "dns": dns_block,
            "inbounds": [
                {
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": ctx.mixed_port,
                    "protocol": "socks",
                    "settings": { "udp": true },
                    "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
                },
                {
                    "tag": "http-in",
                    "listen": "127.0.0.1",
                    "port": ctx.xray_http_port,
                    "protocol": "http",
                    "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
                }
            ],
            "outbounds": outbounds,
            "burstObservatory": {
                "subjectSelector": selectors,
                "pingConfig": {
                    "destination": "https://www.gstatic.com/generate_204",
                    "interval": "30s",
                    "sampling": 2,
                    "timeout": "5s"
                }
            },
            "routing": {
                "domainStrategy": domain_strategy,
                "balancers": [
                    {
                        "tag": "auto-balancer",
                        "selector": selectors,
                        "strategy": { "type": "leastPing" }
                    }
                ],
                "rules": all_rules
            }
        }))
    }

    /// Builds a single ephemeral `Xray-core` config testing a batch of nodes (e.g. 10–20 `xhttp` nodes)
    /// over separate loopback SOCKS5 ports via `xray run -config stdin:`.
    pub fn build_url_test_batch(batch: &[(u16, &Node)]) -> Result<Value, BuildError> {
        if batch.is_empty() {
            return Err(BuildError::InvalidConfig(
                "url test batch must not be empty".to_owned(),
            ));
        }

        let mut inbounds = Vec::with_capacity(batch.len());
        let mut outbounds = Vec::with_capacity(batch.len());
        let mut rules = Vec::with_capacity(batch.len());

        for (idx, (port, node)) in batch.iter().enumerate() {
            let in_tag = format!("probe-in-{idx}");
            let out_tag = format!("probe-out-{idx}");

            inbounds.push(json!({
                "tag": in_tag,
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {
                    "udp": false
                }
            }));
            outbounds.push(build_outbound(node, &out_tag, None)?);
            rules.push(json!({
                "type": "field",
                "inboundTag": [in_tag],
                "outboundTag": out_tag
            }));
        }

        Ok(json!({
            "log": {
                "loglevel": "error"
            },
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routing": {
                "rules": rules
            }
        }))
    }
}

fn build_balancer_rules(ctx: &BuildContext) -> (Vec<Value>, bool) {
    let mut rules = Vec::new();
    let mut needs_block = false;
    match ctx.proxy_mode {
        ProxyMode::Direct => {
            rules.push(json!({
                "type": "field",
                "inboundTag": ["socks-in", "http-in"],
                "outboundTag": TAG_DIRECT
            }));
        }
        ProxyMode::Global => {
            rules.push(json!({
                "type": "field",
                "ip": ["geoip:private"],
                "outboundTag": TAG_DIRECT
            }));
            rules.push(json!({
                "type": "field",
                "inboundTag": ["socks-in", "http-in"],
                "balancerTag": "auto-balancer"
            }));
        }
        ProxyMode::Rule => {
            if ctx.routing.presets.contains(&RoutingPreset::BypassLan) {
                rules.push(json!({
                    "type": "field",
                    "ip": ["geoip:private"],
                    "outboundTag": TAG_DIRECT
                }));
            }
            for user_rule in &ctx.routing.rules {
                if !user_rule.enabled {
                    continue;
                }
                for mut compiled in compile_xray_rules(user_rule) {
                    if user_rule.action == RuleAction::Block {
                        needs_block = true;
                    } else if user_rule.action == RuleAction::Proxy
                        && let Some(obj) = compiled.as_object_mut()
                    {
                        obj.remove("outboundTag");
                        obj.insert("balancerTag".to_owned(), json!("auto-balancer"));
                    }
                    rules.push(compiled);
                }
            }
            if ctx.routing.presets.contains(&RoutingPreset::BypassRuCis) {
                rules.push(json!({
                    "type": "field",
                    "domain": ["domain:ru", "domain:su", "domain:xn--p1ai"],
                    "outboundTag": TAG_DIRECT
                }));
            }
            if ctx.routing.final_action == RuleAction::Direct {
                rules.push(json!({
                    "type": "field",
                    "inboundTag": ["socks-in", "http-in"],
                    "outboundTag": TAG_DIRECT
                }));
            } else {
                rules.push(json!({
                    "type": "field",
                    "inboundTag": ["socks-in", "http-in"],
                    "balancerTag": "auto-balancer"
                }));
            }
        }
    }
    (rules, needs_block)
}

fn compile_xray_rules(rule: &RoutingRule) -> Vec<Value> {
    if !rule.has_xray_matchers() {
        return Vec::new();
    }

    let outbound_tag = match rule.action {
        RuleAction::Proxy => TAG_PROXY,
        RuleAction::Direct => TAG_DIRECT,
        RuleAction::Block => TAG_BLOCK,
    };

    let mut domains = Vec::new();
    for d in &rule.domains {
        domains.push(format!("full:{d}"));
    }
    for s in &rule.domain_suffixes {
        domains.push(format!("domain:{s}"));
    }
    for k in &rule.domain_keywords {
        domains.push(k.clone());
    }
    for tag in &rule.geosite_tags {
        domains.push(format!("geosite:{tag}"));
    }

    let mut ips = rule.ip_cidrs.clone();
    for tag in &rule.geoip_tags {
        ips.push(format!("geoip:{tag}"));
    }

    // Emit domain and IP matchers as separate Xray field rules so a single Twine rule
    // matches either group (logical OR) instead of requiring both simultaneously (AND).
    let mut out = Vec::with_capacity(2);
    if !domains.is_empty() {
        out.push(json!({
            "type": "field",
            "domain": domains,
            "outboundTag": outbound_tag
        }));
    }
    if !ips.is_empty() {
        out.push(json!({
            "type": "field",
            "ip": ips,
            "outboundTag": outbound_tag
        }));
    }
    out
}

fn build_freedom_dialer(
    fragment: &FragmentConfig,
    noise: &NoiseConfig,
) -> Result<Option<Value>, BuildError> {
    if !fragment.enabled && !noise.enabled {
        return Ok(None);
    }

    let mut settings = Map::new();
    if fragment.enabled {
        let packets = fragment.packets.trim();
        let length = fragment.length.trim();
        let interval = fragment.interval.trim();
        let max_split = fragment.max_split.trim();
        if packets.is_empty() {
            return Err(BuildError::InvalidConfig(
                "fragment packets must not be empty (e.g. '1-3' or 'tlshello')".to_owned(),
            ));
        }
        validate_numeric_range("fragment length", length)?;
        validate_numeric_range("fragment interval", interval)?;

        let mut frag = Map::new();
        frag.insert("packets".to_owned(), json!(packets));
        frag.insert("length".to_owned(), json!(length));
        frag.insert("interval".to_owned(), json!(interval));
        if !max_split.is_empty() {
            validate_numeric_range("fragment maxSplit", max_split)?;
            frag.insert("maxSplit".to_owned(), json!(max_split));
        }
        settings.insert("fragment".to_owned(), Value::Object(frag));
    }

    if noise.enabled {
        let kind = noise.noise_type.trim();
        let packet = noise.packet.trim();
        let delay = noise.delay.trim();
        let apply_to = noise.apply_to.trim();
        if !matches!(kind, "rand" | "str" | "base64" | "hex") {
            return Err(BuildError::InvalidConfig(format!(
                "invalid noise type '{kind}' (expected rand, str, base64, or hex)"
            )));
        }
        if packet.is_empty() {
            return Err(BuildError::InvalidConfig(
                "noise packet must not be empty (e.g. '10-20')".to_owned(),
            ));
        }
        if kind == "rand" {
            validate_numeric_range("noise packet", packet)?;
        }
        validate_numeric_range("noise delay", delay)?;
        if !matches!(apply_to, "ip" | "ipv4" | "ipv6") {
            return Err(BuildError::InvalidConfig(format!(
                "invalid noise applyTo '{apply_to}' (expected ip, ipv4, or ipv6)"
            )));
        }
        settings.insert(
            "noises".to_owned(),
            json!([
                {
                    "type": kind,
                    "packet": packet,
                    "delay": delay,
                    "applyTo": apply_to
                }
            ]),
        );
    }

    Ok(Some(json!({
        "tag": TAG_FRAGMENT,
        "protocol": "freedom",
        "settings": Value::Object(settings)
    })))
}

fn validate_numeric_range(field: &str, raw: &str) -> Result<(), BuildError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BuildError::InvalidConfig(format!(
            "{field} must not be empty (e.g. '50-100')"
        )));
    }
    let valid = match trimmed.split_once('-') {
        Some((lo, hi)) => {
            lo.parse::<u32>().is_ok()
                && hi.parse::<u32>().is_ok()
                && lo.parse::<u32>().unwrap_or(0) <= hi.parse::<u32>().unwrap_or(0)
        }
        None => trimmed.parse::<u32>().is_ok(),
    };
    if !valid {
        return Err(BuildError::InvalidConfig(format!(
            "invalid {field} '{trimmed}' (use a number or min-max range like '50-100')"
        )));
    }
    Ok(())
}

fn build_outbound(node: &Node, tag: &str, dialer_proxy: Option<&str>) -> Result<Value, BuildError> {
    let (protocol_name, settings) = match &node.protocol {
        Protocol::Vless {
            uuid,
            flow,
            encryption,
        } => {
            // Xray-core v26.12.22 removed `settings.vnext` for VLESS; flat `settings` is mandatory.
            let mut s = Map::new();
            s.insert("address".to_owned(), json!(node.server));
            s.insert("port".to_owned(), json!(node.port));
            s.insert("id".to_owned(), json!(uuid));
            s.insert(
                "encryption".to_owned(),
                json!(encryption.as_deref().unwrap_or("none")),
            );
            if let Some(f) = flow
                && !matches!(node.transport, Transport::Xhttp { .. })
            {
                s.insert("flow".to_owned(), json!(f));
            }
            ("vless", Value::Object(s))
        }
        Protocol::Vmess { uuid, cipher, .. } => (
            "vmess",
            json!({
                "address": node.server,
                "port": node.port,
                "id": uuid,
                "security": cipher
            }),
        ),
        Protocol::Trojan { password } => (
            "trojan",
            json!({
                "address": node.server,
                "port": node.port,
                "password": password
            }),
        ),
        Protocol::Shadowsocks {
            method, password, ..
        } => (
            "shadowsocks",
            json!({
                "address": node.server,
                "port": node.port,
                "method": method,
                "password": password
            }),
        ),
        Protocol::Hysteria2 { .. } | Protocol::Tuic { .. } | Protocol::WireGuard { .. } => {
            return Err(BuildError::UnsupportedByXray {
                node_name: node.name.clone(),
                reason: format!("protocol {}", node.badge()),
            });
        }
    };

    let stream_settings =
        build_stream_settings(&node.name, &node.transport, &node.security, dialer_proxy)?;

    Ok(json!({
        "tag": tag,
        "protocol": protocol_name,
        "settings": settings,
        "streamSettings": stream_settings
    }))
}

fn build_stream_settings(
    node_name: &str,
    transport: &Transport,
    security: &Security,
    dialer_proxy: Option<&str>,
) -> Result<Value, BuildError> {
    let mut stream = Map::new();
    insert_transport_settings(&mut stream, transport);
    insert_security_settings(node_name, &mut stream, security)?;
    if let Some(dp) = dialer_proxy {
        stream.insert("sockopt".to_owned(), json!({ "dialerProxy": dp }));
    }
    Ok(Value::Object(stream))
}

fn insert_transport_settings(stream: &mut Map<String, Value>, transport: &Transport) {
    match transport {
        Transport::Tcp {
            header_type,
            host,
            path,
        } => {
            stream.insert("network".to_owned(), json!("raw"));
            if header_type.as_deref() == Some("http") {
                stream.insert(
                    "rawSettings".to_owned(),
                    json!({
                        "header": {
                            "type": "http",
                            "request": {
                                "path": [path.as_deref().unwrap_or("/")],
                                "headers": {
                                    "Host": host.as_deref().map_or_else(Vec::new, |h| vec![h])
                                }
                            }
                        }
                    }),
                );
            }
        }
        Transport::Ws {
            path,
            host,
            headers,
        } => {
            stream.insert("network".to_owned(), json!("ws"));
            let mut ws = Map::new();
            ws.insert("path".to_owned(), json!(path));
            if let Some(h) = host {
                ws.insert("host".to_owned(), json!(h));
            }
            if !headers.is_empty() {
                ws.insert("headers".to_owned(), json!(headers));
            }
            stream.insert("wsSettings".to_owned(), Value::Object(ws));
        }
        Transport::Grpc {
            service_name,
            authority,
        } => {
            stream.insert("network".to_owned(), json!("grpc"));
            let mut grpc = Map::new();
            grpc.insert("serviceName".to_owned(), json!(service_name));
            if let Some(auth) = authority {
                grpc.insert("authority".to_owned(), json!(auth));
            }
            stream.insert("grpcSettings".to_owned(), Value::Object(grpc));
        }
        Transport::HttpUpgrade { path, host } => {
            stream.insert("network".to_owned(), json!("httpupgrade"));
            let mut hu = Map::new();
            hu.insert("path".to_owned(), json!(path));
            if let Some(h) = host {
                hu.insert("host".to_owned(), json!(h));
            }
            stream.insert("httpupgradeSettings".to_owned(), Value::Object(hu));
        }
        Transport::Xhttp {
            path,
            host,
            mode,
            extra,
        } => {
            stream.insert("network".to_owned(), json!("xhttp"));
            let mut xhttp = Map::new();
            xhttp.insert("path".to_owned(), json!(path));
            if let Some(h) = host {
                xhttp.insert("host".to_owned(), json!(h));
            }
            xhttp.insert("mode".to_owned(), json!(mode.as_str()));
            if let Some(ext) = extra
                && let Some(clean_ext) = sanitize_xhttp_extra(ext)
            {
                xhttp.insert("extra".to_owned(), clean_ext);
            }
            stream.insert("xhttpSettings".to_owned(), Value::Object(xhttp));
        }
        Transport::Mkcp { header_type, seed } => {
            stream.insert("network".to_owned(), json!("kcp"));
            let mut kcp = Map::new();
            if let Some(ht) = header_type {
                kcp.insert("header".to_owned(), json!({ "type": ht }));
            }
            if let Some(s) = seed {
                kcp.insert("seed".to_owned(), json!(s));
            }
            stream.insert("kcpSettings".to_owned(), Value::Object(kcp));
        }
    }
}

fn insert_security_settings(
    node_name: &str,
    stream: &mut Map<String, Value>,
    security: &Security,
) -> Result<(), BuildError> {
    match security {
        Security::None => {
            stream.insert("security".to_owned(), json!("none"));
        }
        Security::Tls(cfg) => {
            if cfg.insecure {
                return Err(BuildError::UnsupportedByXray {
                    node_name: node_name.to_owned(),
                    reason: "allowInsecure was removed in Xray-core v26.12.22 (use a valid TLS certificate or Reality)".to_owned(),
                });
            }
            stream.insert("security".to_owned(), json!("tls"));
            let mut tls = Map::new();
            if let Some(sni) = &cfg.server_name {
                tls.insert("serverName".to_owned(), json!(sni));
            }
            if !cfg.alpn.is_empty() {
                tls.insert("alpn".to_owned(), json!(cfg.alpn));
            }
            if let Some(fp) = &cfg.fingerprint {
                tls.insert("fingerprint".to_owned(), json!(fp));
            }
            stream.insert("tlsSettings".to_owned(), Value::Object(tls));
        }
        Security::Reality(cfg) => {
            stream.insert("security".to_owned(), json!("reality"));
            let mut reality = Map::new();
            reality.insert("serverName".to_owned(), json!(cfg.server_name));
            reality.insert("fingerprint".to_owned(), json!(cfg.fingerprint));
            reality.insert("publicKey".to_owned(), json!(cfg.public_key));
            reality.insert("shortId".to_owned(), json!(cfg.short_id));
            if let Some(spx) = &cfg.spider_x {
                reality.insert("spiderX".to_owned(), json!(spx));
            }
            stream.insert("realitySettings".to_owned(), Value::Object(reality));
        }
    }
    Ok(())
}

/// Builds an explicit Xray `dns` block + matching `dns-in` routing rules so standalone Xray
/// never leaks domains to Windows ISP DNS, properly brackets IPv6 `DoH` literals, keeps `direct_server`
/// direct, and routes `DoH` through the proxy/balancer even when `final_action == Direct`.
#[allow(clippy::too_many_lines)]
fn build_xray_dns(
    nodes: &[&Node],
    ctx: &BuildContext,
    proxy_tag: Option<&str>,
    balancer_tag: Option<&str>,
) -> (Value, Vec<Value>) {
    use std::collections::BTreeSet;
    use std::net::IpAddr;

    let query_strategy = match ctx.dns.strategy {
        crate::model::DnsStrategy::Ipv4Only => "UseIPv4",
        crate::model::DnsStrategy::Ipv6Only => "UseIPv6",
        crate::model::DnsStrategy::PreferIpv4 | crate::model::DnsStrategy::PreferIpv6 => "UseIP",
    };

    let format_doh = |raw: &str| -> String {
        let trimmed = raw.trim();
        if trimmed.starts_with("https://") {
            return trimmed.to_owned();
        }
        let bare = trimmed.trim_start_matches('[').trim_end_matches(']');
        if let Ok(IpAddr::V6(v6)) = bare.parse::<IpAddr>() {
            format!("https://[{v6}]/dns-query")
        } else {
            format!("https://{bare}/dns-query")
        }
    };

    let remote_doh = format_doh(&ctx.dns.remote_server);
    let direct_bare = ctx
        .dns
        .direct_server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');

    let mut direct_domains: BTreeSet<String> = BTreeSet::new();
    for node in nodes {
        let host = node.server.trim();
        if !host.is_empty()
            && host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .is_err()
        {
            direct_domains.insert(format!("full:{host}"));
        }
    }
    if ctx.proxy_mode == ProxyMode::Rule {
        if ctx.routing.presets.contains(&RoutingPreset::BypassRuCis) {
            direct_domains.insert("domain:ru".to_owned());
            direct_domains.insert("domain:su".to_owned());
            direct_domains.insert("domain:xn--p1ai".to_owned());
        }
        for user_rule in &ctx.routing.rules {
            if !user_rule.enabled || user_rule.action != RuleAction::Direct {
                continue;
            }
            for d in &user_rule.domains {
                direct_domains.insert(format!("full:{d}"));
            }
            for s in &user_rule.domain_suffixes {
                direct_domains.insert(format!("domain:{s}"));
            }
            for k in &user_rule.domain_keywords {
                direct_domains.insert(k.clone());
            }
            for tag in &user_rule.geosite_tags {
                direct_domains.insert(format!("geosite:{tag}"));
            }
        }
    }

    let mut servers = Vec::new();
    let mut dns_rules = Vec::new();
    if ctx.proxy_mode == ProxyMode::Direct {
        servers.push(json!(direct_bare));
        dns_rules.push(json!({
            "type": "field",
            "inboundTag": ["dns-in"],
            "outboundTag": TAG_DIRECT
        }));
    } else {
        servers.push(json!(remote_doh));
        if !direct_domains.is_empty() {
            servers.push(json!({
                "address": direct_bare,
                "domains": direct_domains.into_iter().collect::<Vec<_>>()
            }));
        }
        // Route DNS traffic aimed at `direct_server` directly (avoids proxy bootstrap loop).
        if direct_bare.parse::<IpAddr>().is_ok() {
            dns_rules.push(json!({
                "type": "field",
                "inboundTag": ["dns-in"],
                "ip": [direct_bare],
                "outboundTag": TAG_DIRECT
            }));
        } else if !direct_bare.is_empty() {
            dns_rules.push(json!({
                "type": "field",
                "inboundTag": ["dns-in"],
                "domain": [format!("full:{direct_bare}")],
                "outboundTag": TAG_DIRECT
            }));
        }
        // Force all remaining DNS queries (DoH) through proxy or auto-balancer even if `final_action == Direct`.
        if let Some(bt) = balancer_tag {
            dns_rules.push(json!({
                "type": "field",
                "inboundTag": ["dns-in"],
                "balancerTag": bt
            }));
        } else if let Some(pt) = proxy_tag {
            dns_rules.push(json!({
                "type": "field",
                "inboundTag": ["dns-in"],
                "outboundTag": pt
            }));
        }
    }

    (
        json!({
            "tag": "dns-in",
            "queryStrategy": query_strategy,
            "servers": servers
        }),
        dns_rules,
    )
}

/// Allowlists safe transport tuning keys inside Xray `xhttpSettings.extra`, stripping untrusted
/// nested blocks like `downloadSettings` and deduplicating case-insensitively.
fn sanitize_xhttp_extra(raw: &Value) -> Option<Value> {
    const ALLOWED_EXTRA_KEYS: &[&str] = &[
        "scMaxEachPostBytes",
        "scMinPostsIntervalMs",
        "scMaxBufferedPosts",
        "scStreamUpServerSecs",
        "xPaddingBytes",
        "noGRPCHeader",
        "noSSEHeader",
        "xmux",
    ];
    let obj = raw.as_object()?;
    let mut seen = std::collections::HashSet::new();
    let mut clean = Map::new();
    for (k, v) in obj {
        if let Some(&canonical) = ALLOWED_EXTRA_KEYS
            .iter()
            .find(|&&a| k.eq_ignore_ascii_case(a))
            && seen.insert(canonical)
        {
            clean.insert(canonical.to_owned(), v.clone());
        }
    }
    (!clean.is_empty()).then_some(Value::Object(clean))
}
