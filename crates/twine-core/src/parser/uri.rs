//! Proxy URI parsers for `vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `hysteria2://`, and `tuic://`.

use std::collections::BTreeMap;

use percent_encoding::percent_decode_str;
use serde::Deserialize;
use url::Url;

use crate::error::ParseError;
use crate::model::{
    Hysteria2Obfs, Node, Protocol, RealityConfig, Security, TlsConfig, Transport, XhttpMode,
};

use super::decode_base64_utf8;

/// Parses a single proxy share URI into a [`Node`].
pub fn parse_uri(raw: &str) -> Result<Node, ParseError> {
    let trimmed = raw.trim();
    let Some((scheme, _)) = trimmed.split_once("://") else {
        return Err(ParseError::InvalidUri {
            context: "uri",
            details: "missing scheme separator '://'".to_owned(),
        });
    };

    let mut node = match scheme.to_ascii_lowercase().as_str() {
        "vless" => parse_vless(trimmed)?,
        "vmess" => parse_vmess(trimmed)?,
        "trojan" => parse_trojan(trimmed)?,
        "ss" => parse_shadowsocks(trimmed)?,
        "hy2" | "hysteria2" => parse_hysteria2(trimmed)?,
        "tuic" => parse_tuic(trimmed)?,
        "wireguard" | "wg" => parse_wireguard(trimmed)?,
        other => return Err(ParseError::UnsupportedScheme(other.to_owned())),
    };
    node.raw_uri = Some(trimmed.to_owned());
    Ok(node)
}

fn parse_vless(raw: &str) -> Result<Node, ParseError> {
    let url = parse_url("vless", raw)?;
    let uuid = percent_decode_owned(url.username());
    if uuid.is_empty() {
        return Err(invalid("vless", "missing user UUID"));
    }
    let (server, port) = extract_host_port("vless", &url, 443)?;
    let params = query_map(&url);
    let name = extract_name(&url, &server, port);

    let flow = non_empty_param(&params, "flow");
    let encryption = non_empty_param(&params, "encryption");
    let transport = parse_transport_from_params(&params)?;
    let security = parse_security_from_params(&params, &server, SecurityDefault::None)?;

    Ok(Node::new(
        name,
        server,
        port,
        Protocol::Vless {
            uuid,
            flow,
            encryption,
        },
        transport,
        security,
    ))
}

#[derive(Debug, Deserialize)]
struct VmessJson {
    #[serde(default)]
    ps: Option<String>,
    add: String,
    port: serde_json::Value,
    id: String,
    #[serde(default)]
    aid: Option<serde_json::Value>,
    #[serde(default)]
    scy: Option<String>,
    #[serde(default)]
    net: Option<String>,
    #[serde(rename = "type", default)]
    header_type: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    tls: Option<String>,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default)]
    alpn: Option<String>,
    #[serde(default)]
    fp: Option<String>,
}

fn parse_vmess(raw: &str) -> Result<Node, ParseError> {
    let (scheme, body) = raw
        .split_once("://")
        .ok_or_else(|| invalid("vmess", "missing vmess:// prefix"))?;
    if !scheme.eq_ignore_ascii_case("vmess") {
        return Err(invalid("vmess", "missing vmess:// prefix"));
    }
    let json_text = decode_base64_utf8(body)?;
    let payload: VmessJson = serde_json::from_str(&json_text)?;

    let server = payload.add.trim().to_owned();
    let uuid = payload.id.trim().to_owned();
    if server.is_empty() || uuid.is_empty() {
        return Err(invalid("vmess", "missing server address or uuid"));
    }
    let port = value_to_u16(&payload.port)
        .filter(|&p| p > 0)
        .ok_or_else(|| invalid("vmess", "invalid port"))?;
    let alter_id = payload.aid.as_ref().and_then(value_to_u16).unwrap_or(0);
    let cipher = payload
        .scy
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "auto".to_owned());

    let net = payload
        .net
        .as_deref()
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase();
    let path = payload
        .path
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/".to_owned());
    let host = payload.host.filter(|s| !s.trim().is_empty());

    let transport = match net.as_str() {
        "ws" => Transport::Ws {
            path,
            host,
            headers: BTreeMap::new(),
        },
        "grpc" => Transport::Grpc {
            service_name: path,
            authority: host,
        },
        "httpupgrade" => Transport::HttpUpgrade { path, host },
        "xhttp" | "splithttp" => Transport::Xhttp {
            path,
            host,
            mode: XhttpMode::Auto,
            extra: None,
        },
        "kcp" | "mkcp" => Transport::Mkcp {
            header_type: payload.header_type.filter(|s| s != "none" && !s.is_empty()),
            seed: Some(path).filter(|s| s != "/"),
        },
        _ => Transport::Tcp {
            header_type: payload.header_type.filter(|s| s != "none" && !s.is_empty()),
            host,
            path: Some(path).filter(|s| s != "/"),
        },
    };

    let security = if payload
        .tls
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("tls"))
    {
        Security::Tls(TlsConfig {
            server_name: payload
                .sni
                .filter(|s| !s.trim().is_empty())
                .or_else(|| Some(payload.add.clone())),
            alpn: payload.alpn.map(|a| split_csv(&a)).unwrap_or_default(),
            fingerprint: payload.fp.filter(|s| !s.trim().is_empty()),
            insecure: false,
        })
    } else {
        Security::None
    };

    let name = payload
        .ps
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    Ok(Node::new(
        name,
        server,
        port,
        Protocol::Vmess {
            uuid,
            alter_id,
            cipher,
        },
        transport,
        security,
    ))
}

fn parse_trojan(raw: &str) -> Result<Node, ParseError> {
    let url = parse_url("trojan", raw)?;
    let password = percent_decode_owned(url.username());
    if password.is_empty() {
        return Err(invalid("trojan", "missing password"));
    }
    let (server, port) = extract_host_port("trojan", &url, 443)?;
    let params = query_map(&url);
    let name = extract_name(&url, &server, port);

    let transport = parse_transport_from_params(&params)?;
    let security = parse_security_from_params(&params, &server, SecurityDefault::Tls)?;

    Ok(Node::new(
        name,
        server,
        port,
        Protocol::Trojan { password },
        transport,
        security,
    ))
}

fn parse_shadowsocks(raw: &str) -> Result<Node, ParseError> {
    let (scheme, after_scheme) = raw
        .split_once("://")
        .ok_or_else(|| invalid("ss", "missing ss:// prefix"))?;
    if !scheme.eq_ignore_ascii_case("ss") {
        return Err(invalid("ss", "missing ss:// prefix"));
    }

    let (without_fragment, fragment) = match after_scheme.split_once('#') {
        Some((left, frag)) => (left, Some(percent_decode_owned(frag))),
        None => (after_scheme, None),
    };

    let (authority_part, query_part) = match without_fragment.split_once('?') {
        Some((left, q)) => (left, Some(q)),
        None => (without_fragment, None),
    };

    let (method, password, server, port) =
        if let Some((userinfo, hostport)) = authority_part.rsplit_once('@') {
            // SIP002: ss://BASE64(method:pass)@host:port or plain method:pass@host:port
            let decoded_userinfo = if userinfo.contains(':') {
                percent_decode_owned(userinfo)
            } else {
                decode_base64_utf8(userinfo)?
            };
            let (method, password) = decoded_userinfo.split_once(':').ok_or_else(|| {
                invalid("ss", "invalid SIP002 userinfo (expected method:password)")
            })?;
            let (server, port) = split_host_port("ss", hostport)?;
            (method.to_owned(), password.to_owned(), server, port)
        } else {
            // Legacy: ss://BASE64(method:pass@host:port)
            let decoded = decode_base64_utf8(authority_part.trim_end_matches('/'))?;
            let (userinfo, hostport) = decoded
                .rsplit_once('@')
                .ok_or_else(|| invalid("ss", "invalid legacy shadowsocks payload"))?;
            let (method, password) = userinfo
                .split_once(':')
                .ok_or_else(|| invalid("ss", "invalid legacy method:password"))?;
            let (server, port) = split_host_port("ss", hostport)?;
            (method.to_owned(), password.to_owned(), server, port)
        };

    if method.trim().is_empty() || password.is_empty() || server.trim().is_empty() || port == 0 {
        return Err(invalid(
            "ss",
            "missing method, password, server, or valid port",
        ));
    }

    let mut plugin = None;
    let mut plugin_opts = None;
    if let Some(q) = query_part {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k.eq_ignore_ascii_case("plugin")
            {
                let decoded_plugin = percent_decode_owned(v);
                if let Some((p_name, p_opts)) = decoded_plugin.split_once(';') {
                    plugin = Some(p_name.to_owned());
                    plugin_opts = Some(p_opts.to_owned());
                } else if !decoded_plugin.is_empty() {
                    plugin = Some(decoded_plugin);
                }
            }
        }
    }

    let name = fragment
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    Ok(Node::new(
        name,
        server,
        port,
        Protocol::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
        },
        Transport::default(),
        Security::None,
    ))
}

fn parse_hysteria2(raw: &str) -> Result<Node, ParseError> {
    let url = parse_url("hysteria2", raw)?;
    let password = if let Some(pass) = url.password() {
        format!(
            "{}:{}",
            percent_decode_owned(url.username()),
            percent_decode_owned(pass)
        )
    } else {
        percent_decode_owned(url.username())
    };
    if password.is_empty() {
        return Err(invalid("hysteria2", "missing password"));
    }

    let (server, port) = extract_host_port("hysteria2", &url, 443)?;
    let params = query_map(&url);
    let name = extract_name(&url, &server, port);

    let obfs = non_empty_param(&params, "obfs").map(|obfs_type| Hysteria2Obfs {
        obfs_type,
        password: non_empty_param(&params, "obfs-password").unwrap_or_default(),
    });
    let up_mbps = non_empty_param(&params, "upmbps").and_then(|v| v.parse::<u32>().ok());
    let down_mbps = non_empty_param(&params, "downmbps").and_then(|v| v.parse::<u32>().ok());

    let insecure =
        is_truthy_param(&params, "insecure") || is_truthy_param(&params, "allowInsecure");
    let security = Security::Tls(TlsConfig {
        server_name: non_empty_param(&params, "sni").or_else(|| Some(server.clone())),
        alpn: non_empty_param(&params, "alpn")
            .map(|a| split_csv(&a))
            .unwrap_or_default(),
        fingerprint: non_empty_param(&params, "fp"),
        insecure,
    });

    Ok(Node::new(
        name,
        server,
        port,
        Protocol::Hysteria2 {
            password,
            obfs,
            up_mbps,
            down_mbps,
        },
        Transport::default(),
        security,
    ))
}

fn parse_tuic(raw: &str) -> Result<Node, ParseError> {
    let url = parse_url("tuic", raw)?;
    let uuid = percent_decode_owned(url.username());
    let password = url.password().map(percent_decode_owned).unwrap_or_default();
    if uuid.is_empty() {
        return Err(invalid("tuic", "missing UUID"));
    }
    let (server, port) = extract_host_port("tuic", &url, 443)?;
    let params = query_map(&url);
    let name = extract_name(&url, &server, port);

    let insecure =
        is_truthy_param(&params, "allow_insecure") || is_truthy_param(&params, "insecure");
    let security = Security::Tls(TlsConfig {
        server_name: non_empty_param(&params, "sni").or_else(|| Some(server.clone())),
        alpn: non_empty_param(&params, "alpn")
            .map(|a| split_csv(&a))
            .unwrap_or_default(),
        fingerprint: non_empty_param(&params, "fp"),
        insecure,
    });

    Ok(Node::new(
        name,
        server,
        port,
        Protocol::Tuic {
            uuid,
            password,
            congestion_control: non_empty_param(&params, "congestion_control"),
            udp_relay_mode: non_empty_param(&params, "udp_relay_mode"),
        },
        Transport::default(),
        security,
    ))
}

fn parse_wireguard(raw: &str) -> Result<Node, ParseError> {
    let url = parse_url("wireguard", raw)?;
    let (server, port) = extract_host_port("wireguard", &url, 51820)?;
    let private_key = percent_decode_owned(url.username());
    let params = query_map(&url);
    let peer_public_key = non_empty_param(&params, "publickey")
        .ok_or_else(|| invalid("wireguard", "missing publickey parameter"))?;
    let local_address = non_empty_param(&params, "address").map_or_else(
        || vec!["172.16.0.2/32".to_owned()],
        |s| {
            s.split(',')
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty())
                .collect()
        },
    );
    let pre_shared_key = non_empty_param(&params, "presharedkey");
    let mtu = non_empty_param(&params, "mtu").and_then(|v| v.parse::<u32>().ok());
    let reserved = non_empty_param(&params, "reserved")
        .map(|s| {
            s.split(',')
                .filter_map(|v| v.trim().parse::<u8>().ok())
                .collect()
        })
        .unwrap_or_default();
    let name = extract_name(&url, &server, port);
    Ok(Node::new(
        name,
        server,
        port,
        Protocol::WireGuard {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_address,
            mtu,
            reserved,
        },
        Transport::default(),
        Security::None,
    ))
}

#[derive(Clone, Copy)]
enum SecurityDefault {
    None,
    Tls,
}

fn parse_transport_from_params(params: &BTreeMap<String, String>) -> Result<Transport, ParseError> {
    let net = non_empty_param(params, "type")
        .unwrap_or_else(|| "tcp".to_owned())
        .to_ascii_lowercase();
    let path = non_empty_param(params, "path").unwrap_or_else(|| "/".to_owned());
    let host = non_empty_param(params, "host");

    match net.as_str() {
        "ws" => Ok(Transport::Ws {
            path,
            host,
            headers: BTreeMap::new(),
        }),
        "grpc" => Ok(Transport::Grpc {
            service_name: non_empty_param(params, "serviceName").unwrap_or(path),
            authority: non_empty_param(params, "authority").or(host),
        }),
        "httpupgrade" => Ok(Transport::HttpUpgrade { path, host }),
        "xhttp" | "splithttp" => {
            let mode = non_empty_param(params, "mode")
                .map_or(XhttpMode::Auto, |m| XhttpMode::from_wire(&m));
            let extra = match non_empty_param(params, "extra") {
                Some(raw_extra) => {
                    let parsed: serde_json::Value = serde_json::from_str(&raw_extra)?;
                    Some(parsed)
                }
                None => None,
            };
            Ok(Transport::Xhttp {
                path,
                host,
                mode,
                extra,
            })
        }
        "kcp" | "mkcp" => Ok(Transport::Mkcp {
            header_type: non_empty_param(params, "headerType"),
            seed: non_empty_param(params, "seed"),
        }),
        _ => Ok(Transport::Tcp {
            header_type: non_empty_param(params, "headerType").filter(|s| s != "none"),
            host,
            path: non_empty_param(params, "path"),
        }),
    }
}

fn parse_security_from_params(
    params: &BTreeMap<String, String>,
    default_server: &str,
    default_mode: SecurityDefault,
) -> Result<Security, ParseError> {
    let sec = non_empty_param(params, "security").map_or_else(
        || match default_mode {
            SecurityDefault::None => "none".to_owned(),
            SecurityDefault::Tls => "tls".to_owned(),
        },
        |s| s.to_ascii_lowercase(),
    );

    match sec.as_str() {
        "reality" => {
            let public_key = non_empty_param(params, "pbk")
                .ok_or_else(|| invalid("reality", "missing public key 'pbk'"))?;
            let server_name =
                non_empty_param(params, "sni").unwrap_or_else(|| default_server.to_owned());
            let fingerprint = non_empty_param(params, "fp").unwrap_or_else(|| "chrome".to_owned());
            let short_id = non_empty_param(params, "sid").unwrap_or_default();
            let spider_x = non_empty_param(params, "spx");
            Ok(Security::Reality(RealityConfig {
                server_name,
                fingerprint,
                public_key,
                short_id,
                spider_x,
            }))
        }
        "tls" | "xtls" => Ok(Security::Tls(TlsConfig {
            server_name: non_empty_param(params, "sni").or_else(|| Some(default_server.to_owned())),
            alpn: non_empty_param(params, "alpn")
                .map(|a| split_csv(&a))
                .unwrap_or_default(),
            fingerprint: non_empty_param(params, "fp"),
            insecure: is_truthy_param(params, "allowInsecure")
                || is_truthy_param(params, "insecure"),
        })),
        _ => Ok(Security::None),
    }
}

fn parse_url(context: &'static str, raw: &str) -> Result<Url, ParseError> {
    Url::parse(raw).map_err(|err| invalid(context, err.to_string()))
}

fn extract_host_port(
    context: &'static str,
    url: &Url,
    default_port: u16,
) -> Result<(String, u16), ParseError> {
    let host = url
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_owned())
        .filter(|h| !h.is_empty())
        .ok_or_else(|| invalid(context, "missing host"))?;
    let port = url.port().unwrap_or(default_port);
    Ok((host, port))
}

fn split_host_port(context: &'static str, hostport: &str) -> Result<(String, u16), ParseError> {
    let cleaned = hostport.trim().trim_end_matches('/');
    let (host, port_str) = if let Some(rest) = cleaned.strip_prefix('[') {
        let (ipv6, after) = rest
            .split_once(']')
            .ok_or_else(|| invalid(context, "unclosed IPv6 bracket"))?;
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| invalid(context, "missing port after IPv6 address"))?;
        (ipv6, port_str)
    } else {
        cleaned
            .rsplit_once(':')
            .ok_or_else(|| invalid(context, "missing :port in host"))?
    };

    let port = port_str
        .parse::<u16>()
        .map_err(|_| invalid(context, format!("invalid port '{port_str}'")))?;
    Ok((host.to_owned(), port))
}

fn query_map(url: &Url) -> BTreeMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn non_empty_param(params: &BTreeMap<String, String>, key: &str) -> Option<String> {
    params
        .get(key)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn is_truthy_param(params: &BTreeMap<String, String>, key: &str) -> bool {
    params
        .get(key)
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn extract_name(url: &Url, server: &str, port: u16) -> String {
    url.fragment()
        .map(percent_decode_owned)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"))
}

fn percent_decode_owned(raw: &str) -> String {
    percent_decode_str(raw)
        .decode_utf8()
        .map_or_else(|_| raw.to_owned(), std::borrow::Cow::into_owned)
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn value_to_u16(value: &serde_json::Value) -> Option<u16> {
    match value {
        serde_json::Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        serde_json::Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn invalid(context: &'static str, details: impl Into<String>) -> ParseError {
    ParseError::InvalidUri {
        context,
        details: details.into(),
    }
}
