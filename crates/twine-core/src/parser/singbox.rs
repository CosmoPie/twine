//! `sing-box` JSON subscription parser (`outbounds` array).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::error::ParseError;
use crate::model::{Hysteria2Obfs, Node, Protocol, RealityConfig, Security, TlsConfig, Transport};

/// Parses a `sing-box` JSON configuration and extracts all proxy outbounds as [`Node`]s.
pub fn parse_singbox_json(input: &str) -> Result<Vec<Node>, ParseError> {
    let root: Value = serde_json::from_str(input)?;
    let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };

    let mut nodes = Vec::new();
    for item in outbounds {
        if let Some(node) = parse_outbound(item) {
            nodes.push(node);
        }
    }
    Ok(nodes)
}

fn parse_outbound(item: &Value) -> Option<Node> {
    let ob_type = item.get("type")?.as_str()?;
    if matches!(
        ob_type,
        "direct" | "block" | "dns" | "selector" | "urltest" | "socks" | "http"
    ) {
        return None;
    }

    let server = item.get("server")?.as_str()?.to_owned();
    let port = u16::try_from(item.get("server_port")?.as_u64()?).ok()?;
    let name = item
        .get("tag")
        .and_then(Value::as_str)
        .map_or_else(|| format!("{server}:{port}"), str::to_owned);

    let security = parse_tls(item.get("tls"), &server);
    let transport = parse_transport(item.get("transport"));

    let protocol = match ob_type {
        "vless" => Protocol::Vless {
            uuid: item.get("uuid")?.as_str()?.to_owned(),
            flow: opt_str(item, "flow"),
            encryption: None,
        },
        "vmess" => Protocol::Vmess {
            uuid: item.get("uuid")?.as_str()?.to_owned(),
            alter_id: item
                .get("alter_id")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0),
            cipher: opt_str(item, "security").unwrap_or_else(|| "auto".to_owned()),
        },
        "trojan" => Protocol::Trojan {
            password: item.get("password")?.as_str()?.to_owned(),
        },
        "shadowsocks" => Protocol::Shadowsocks {
            method: item.get("method")?.as_str()?.to_owned(),
            password: item.get("password")?.as_str()?.to_owned(),
            plugin: opt_str(item, "plugin"),
            plugin_opts: opt_str(item, "plugin_opts"),
        },
        "hysteria2" => Protocol::Hysteria2 {
            password: item.get("password")?.as_str()?.to_owned(),
            obfs: item.get("obfs").and_then(|o| {
                Some(Hysteria2Obfs {
                    obfs_type: o.get("type")?.as_str()?.to_owned(),
                    password: opt_str(o, "password").unwrap_or_default(),
                })
            }),
            up_mbps: item
                .get("up_mbps")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok()),
            down_mbps: item
                .get("down_mbps")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok()),
        },
        "tuic" => Protocol::Tuic {
            uuid: item.get("uuid")?.as_str()?.to_owned(),
            password: opt_str(item, "password").unwrap_or_default(),
            congestion_control: opt_str(item, "congestion_control"),
            udp_relay_mode: opt_str(item, "udp_relay_mode"),
        },
        _ => return None,
    };

    Some(Node::new(name, server, port, protocol, transport, security))
}

fn parse_tls(tls: Option<&Value>, default_server: &str) -> Security {
    let Some(tls) = tls else {
        return Security::None;
    };
    if !tls.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
        return Security::None;
    }

    let server_name = opt_str(tls, "server_name").unwrap_or_else(|| default_server.to_owned());
    let fingerprint = tls
        .get("utls")
        .filter(|u| u.get("enabled").and_then(Value::as_bool).unwrap_or(false))
        .and_then(|u| opt_str(u, "fingerprint"));

    if let Some(reality) = tls
        .get("reality")
        .filter(|r| r.get("enabled").and_then(Value::as_bool).unwrap_or(false))
        && let Some(public_key) = opt_str(reality, "public_key")
    {
        return Security::Reality(RealityConfig {
            server_name,
            fingerprint: fingerprint.unwrap_or_else(|| "chrome".to_owned()),
            public_key,
            short_id: opt_str(reality, "short_id").unwrap_or_default(),
            spider_x: None,
        });
    }

    let alpn = tls
        .get("alpn")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    Security::Tls(TlsConfig {
        server_name: Some(server_name),
        alpn,
        fingerprint,
        insecure: tls
            .get("insecure")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

fn parse_transport(transport: Option<&Value>) -> Transport {
    let Some(tr) = transport else {
        return Transport::default();
    };
    let Some(tr_type) = tr.get("type").and_then(Value::as_str) else {
        return Transport::default();
    };

    match tr_type {
        "ws" => {
            let mut headers = BTreeMap::new();
            if let Some(map) = tr.get("headers").and_then(Value::as_object) {
                for (k, v) in map {
                    if let Some(s) = v.as_str() {
                        headers.insert(k.clone(), s.to_owned());
                    }
                }
            }
            let host = headers.get("Host").or_else(|| headers.get("host")).cloned();
            Transport::Ws {
                path: opt_str(tr, "path").unwrap_or_else(|| "/".to_owned()),
                host,
                headers,
            }
        }
        "grpc" => Transport::Grpc {
            service_name: opt_str(tr, "service_name").unwrap_or_default(),
            authority: None,
        },
        "httpupgrade" => Transport::HttpUpgrade {
            path: opt_str(tr, "path").unwrap_or_else(|| "/".to_owned()),
            host: opt_str(tr, "host"),
        },
        _ => Transport::default(),
    }
}

fn opt_str(obj: &Value, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
