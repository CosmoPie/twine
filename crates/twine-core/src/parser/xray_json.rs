//! `Xray-core` JSON subscription parser (supports both single configs and arrays of configs
//! with `remarks`, legacy `vnext`/`servers`, and Xray v26 flat `settings`).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::error::ParseError;
use crate::model::{Node, Protocol, RealityConfig, Security, TlsConfig, Transport, XhttpMode};

/// Parses an `Xray-core` JSON subscription payload (either a single config object `{...}`
/// or an array of config objects `[{ "remarks": ..., "outbounds": [...] }, ...]`).
pub fn parse_xray_json(input: &str) -> Result<Vec<Node>, ParseError> {
    let root: Value = serde_json::from_str(input)?;
    let mut nodes = Vec::new();

    match root {
        Value::Array(items) => {
            for item in items {
                extract_from_config(&item, &mut nodes);
            }
        }
        Value::Object(_) => {
            extract_from_config(&root, &mut nodes);
        }
        _ => {}
    }

    Ok(nodes)
}

fn extract_from_config(cfg: &Value, out: &mut Vec<Node>) {
    let Some(outbounds) = cfg.get("outbounds").and_then(Value::as_array) else {
        return;
    };
    let doc_remarks = opt_str(cfg, "remarks");

    let proxy_outbounds: Vec<&Value> = outbounds
        .iter()
        .filter(|ob| {
            let proto = ob
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_ascii_lowercase();
            matches!(proto.as_str(), "vless" | "vmess" | "trojan" | "shadowsocks")
        })
        .collect();

    let single_proxy = proxy_outbounds.len() == 1;
    for ob in proxy_outbounds {
        let name_override = if single_proxy {
            doc_remarks.as_deref()
        } else {
            None
        };
        if let Some(node) = parse_xray_outbound(ob, name_override) {
            out.push(node);
        }
    }
}

fn parse_xray_outbound(ob: &Value, name_override: Option<&str>) -> Option<Node> {
    let proto = ob.get("protocol")?.as_str()?.to_ascii_lowercase();
    let settings = ob.get("settings")?;

    let (server, port, protocol) = match proto.as_str() {
        "vless" => parse_vless(settings)?,
        "vmess" => parse_vmess(settings)?,
        "trojan" => parse_trojan(settings)?,
        "shadowsocks" => parse_shadowsocks(settings)?,
        _ => return None,
    };

    let (transport, security) = parse_stream_settings(ob.get("streamSettings"), &server);
    let name = name_override
        .map(str::to_owned)
        .or_else(|| opt_str(ob, "tag"))
        .unwrap_or_else(|| format!("{server}:{port}"));

    Some(Node::new(name, server, port, protocol, transport, security))
}

fn parse_vless(settings: &Value) -> Option<(String, u16, Protocol)> {
    // Support both legacy `settings.vnext[0]` and Xray v26 flat `settings`.
    let (addr, port, user) = if let Some(vnext) = settings
        .get("vnext")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        let u = vnext
            .get("users")
            .and_then(Value::as_array)
            .and_then(|a| a.first())?;
        (opt_str(vnext, "address")?, get_port(vnext)?, u)
    } else {
        (opt_str(settings, "address")?, get_port(settings)?, settings)
    };

    let uuid = opt_str(user, "id")?;
    let flow = opt_str(user, "flow");
    let encryption = opt_str(user, "encryption");
    Some((
        addr,
        port,
        Protocol::Vless {
            uuid,
            flow,
            encryption,
        },
    ))
}

fn parse_vmess(settings: &Value) -> Option<(String, u16, Protocol)> {
    let (addr, port, user) = if let Some(vnext) = settings
        .get("vnext")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        let u = vnext
            .get("users")
            .and_then(Value::as_array)
            .and_then(|a| a.first())?;
        (opt_str(vnext, "address")?, get_port(vnext)?, u)
    } else {
        (opt_str(settings, "address")?, get_port(settings)?, settings)
    };

    let uuid = opt_str(user, "id")?;
    let alter_id = user
        .get("alterId")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(0);
    let cipher = opt_str(user, "security").unwrap_or_else(|| "auto".to_owned());
    Some((
        addr,
        port,
        Protocol::Vmess {
            uuid,
            alter_id,
            cipher,
        },
    ))
}

fn parse_trojan(settings: &Value) -> Option<(String, u16, Protocol)> {
    let src = settings
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .unwrap_or(settings);
    let addr = opt_str(src, "address")?;
    let port = get_port(src)?;
    let password = opt_str(src, "password")?;
    Some((addr, port, Protocol::Trojan { password }))
}

fn parse_shadowsocks(settings: &Value) -> Option<(String, u16, Protocol)> {
    let src = settings
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .unwrap_or(settings);
    let addr = opt_str(src, "address")?;
    let port = get_port(src)?;
    let method = opt_str(src, "method")?;
    let password = opt_str(src, "password")?;
    Some((
        addr,
        port,
        Protocol::Shadowsocks {
            method,
            password,
            plugin: None,
            plugin_opts: None,
        },
    ))
}

fn parse_stream_settings(stream: Option<&Value>, default_server: &str) -> (Transport, Security) {
    let Some(s) = stream else {
        return (Transport::default(), Security::None);
    };

    let transport = match opt_str(s, "network")
        .unwrap_or_else(|| "raw".to_owned())
        .to_ascii_lowercase()
        .as_str()
    {
        "ws" => {
            let ws = s.get("wsSettings");
            let mut headers = BTreeMap::new();
            if let Some(map) = ws.and_then(|w| w.get("headers")).and_then(Value::as_object) {
                for (k, v) in map {
                    if let Some(val) = v.as_str() {
                        headers.insert(k.clone(), val.to_owned());
                    }
                }
            }
            let host = ws
                .and_then(|w| opt_str(w, "host"))
                .or_else(|| headers.get("Host").or_else(|| headers.get("host")).cloned());
            Transport::Ws {
                path: ws
                    .and_then(|w| opt_str(w, "path"))
                    .unwrap_or_else(|| "/".to_owned()),
                host,
                headers,
            }
        }
        "grpc" => {
            let grpc = s.get("grpcSettings");
            Transport::Grpc {
                service_name: grpc
                    .and_then(|g| opt_str(g, "serviceName"))
                    .unwrap_or_default(),
                authority: grpc.and_then(|g| opt_str(g, "authority")),
            }
        }
        "httpupgrade" => {
            let hu = s.get("httpupgradeSettings");
            Transport::HttpUpgrade {
                path: hu
                    .and_then(|h| opt_str(h, "path"))
                    .unwrap_or_else(|| "/".to_owned()),
                host: hu.and_then(|h| opt_str(h, "host")),
            }
        }
        "xhttp" | "splithttp" => {
            let xh = s
                .get("xhttpSettings")
                .or_else(|| s.get("splithttpSettings"));
            Transport::Xhttp {
                path: xh
                    .and_then(|x| opt_str(x, "path"))
                    .unwrap_or_else(|| "/".to_owned()),
                host: xh.and_then(|x| opt_str(x, "host")),
                mode: xh
                    .and_then(|x| opt_str(x, "mode"))
                    .map_or(XhttpMode::Auto, |m| XhttpMode::from_wire(&m)),
                extra: xh.and_then(|x| x.get("extra")).cloned(),
            }
        }
        "kcp" | "mkcp" => {
            let kcp = s.get("kcpSettings");
            Transport::Mkcp {
                header_type: kcp
                    .and_then(|k| k.get("header"))
                    .and_then(|h| opt_str(h, "type")),
                seed: kcp.and_then(|k| opt_str(k, "seed")),
            }
        }
        _ => Transport::default(),
    };

    let security = parse_security(s, default_server);
    (transport, security)
}

fn parse_security(s: &Value, default_server: &str) -> Security {
    match opt_str(s, "security")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "reality" => {
            if let Some(r) = s.get("realitySettings")
                && let Some(public_key) = opt_str(r, "password").or_else(|| opt_str(r, "publicKey"))
            {
                Security::Reality(RealityConfig {
                    server_name: opt_str(r, "serverName")
                        .unwrap_or_else(|| default_server.to_owned()),
                    fingerprint: opt_str(r, "fingerprint").unwrap_or_else(|| "chrome".to_owned()),
                    public_key,
                    short_id: opt_str(r, "shortId").unwrap_or_default(),
                    spider_x: opt_str(r, "spiderX"),
                })
            } else {
                Security::None
            }
        }
        "tls" => {
            let t = s.get("tlsSettings");
            let alpn = t
                .and_then(|v| v.get("alpn"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            Security::Tls(TlsConfig {
                server_name: t
                    .and_then(|v| opt_str(v, "serverName"))
                    .or_else(|| Some(default_server.to_owned())),
                alpn,
                fingerprint: t.and_then(|v| opt_str(v, "fingerprint")),
                insecure: t
                    .and_then(|v| v.get("allowInsecure"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })
        }
        _ => Security::None,
    }
}

fn get_port(obj: &Value) -> Option<u16> {
    obj.get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
}

fn opt_str(obj: &Value, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
