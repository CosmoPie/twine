//! Clash / Mihomo YAML subscription parser (`proxies:` section).

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::error::ParseError;
use crate::model::{
    Hysteria2Obfs, Node, Protocol, RealityConfig, Security, TlsConfig, Transport, XhttpMode,
};

#[derive(Debug, Deserialize)]
struct ClashDocument {
    #[serde(default)]
    proxies: Vec<ClashProxy>,
}

#[derive(Debug, Deserialize)]
struct ClashProxy {
    name: String,
    #[serde(rename = "type")]
    proxy_type: String,
    server: String,
    port: u16,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    cipher: Option<String>,
    #[serde(rename = "alterId", default)]
    alter_id: Option<u16>,
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    encryption: Option<String>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    tls: Option<bool>,
    #[serde(default)]
    servername: Option<String>,
    #[serde(default)]
    sni: Option<String>,
    #[serde(rename = "skip-cert-verify", default)]
    skip_cert_verify: Option<bool>,
    #[serde(rename = "client-fingerprint", default)]
    client_fingerprint: Option<String>,
    #[serde(default)]
    alpn: Vec<String>,
    #[serde(rename = "reality-opts", default)]
    reality_opts: Option<ClashRealityOpts>,
    #[serde(rename = "ws-opts", default)]
    ws_opts: Option<ClashWsOpts>,
    #[serde(rename = "grpc-opts", default)]
    grpc_opts: Option<ClashGrpcOpts>,
    #[serde(rename = "xhttp-opts", default)]
    xhttp_opts: Option<ClashXhttpOpts>,
    #[serde(default)]
    obfs: Option<String>,
    #[serde(rename = "obfs-password", default)]
    obfs_password: Option<String>,
    #[serde(rename = "congestion-controller", default)]
    congestion_controller: Option<String>,
    #[serde(rename = "udp-relay-mode", default)]
    udp_relay_mode: Option<String>,
    #[serde(default)]
    plugin: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ClashRealityOpts {
    #[serde(rename = "public-key")]
    public_key: String,
    #[serde(rename = "short-id", default)]
    short_id: String,
}

#[derive(Debug, Deserialize)]
struct ClashWsOpts {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct ClashGrpcOpts {
    #[serde(rename = "grpc-service-name", default)]
    service_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ClashXhttpOpts {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    extra: Option<serde_json::Value>,
}

/// Parses a Clash / Mihomo YAML document and extracts all supported proxy entries.
pub fn parse_clash_yaml(input: &str) -> Result<Vec<Node>, ParseError> {
    let doc: ClashDocument = serde_yaml_ng::from_str(input)?;
    let mut nodes = Vec::with_capacity(doc.proxies.len());

    for proxy in doc.proxies {
        if let Some(node) = convert_proxy(proxy) {
            nodes.push(node);
        }
    }

    Ok(nodes)
}

fn convert_proxy(p: ClashProxy) -> Option<Node> {
    let security = build_clash_security(&p);
    let transport = build_clash_transport(&p);
    let protocol = build_clash_protocol(&p)?;
    Some(Node::new(
        p.name, p.server, p.port, protocol, transport, security,
    ))
}

fn build_clash_security(p: &ClashProxy) -> Security {
    let sni = p.servername.clone().or_else(|| p.sni.clone());
    if let Some(reality) = &p.reality_opts {
        return Security::Reality(RealityConfig {
            server_name: sni.unwrap_or_else(|| p.server.clone()),
            fingerprint: p
                .client_fingerprint
                .clone()
                .unwrap_or_else(|| "chrome".to_owned()),
            public_key: reality.public_key.clone(),
            short_id: reality.short_id.clone(),
            spider_x: None,
        });
    }

    if p.tls.unwrap_or(false)
        || matches!(
            p.proxy_type.to_ascii_lowercase().as_str(),
            "trojan" | "hysteria2" | "tuic"
        )
    {
        Security::Tls(TlsConfig {
            server_name: sni.or_else(|| Some(p.server.clone())),
            alpn: p.alpn.clone(),
            fingerprint: p.client_fingerprint.clone(),
            insecure: p.skip_cert_verify.unwrap_or(false),
        })
    } else {
        Security::None
    }
}

fn build_clash_transport(p: &ClashProxy) -> Transport {
    match p
        .network
        .as_deref()
        .unwrap_or("tcp")
        .to_ascii_lowercase()
        .as_str()
    {
        "ws" => {
            let ws = p.ws_opts.as_ref();
            let host = ws
                .and_then(|o| o.headers.get("Host").or_else(|| o.headers.get("host")))
                .cloned();
            Transport::Ws {
                path: ws
                    .and_then(|o| o.path.clone())
                    .unwrap_or_else(|| "/".to_owned()),
                host,
                headers: ws.map(|o| o.headers.clone()).unwrap_or_default(),
            }
        }
        "grpc" => Transport::Grpc {
            service_name: p
                .grpc_opts
                .as_ref()
                .and_then(|o| o.service_name.clone())
                .unwrap_or_default(),
            authority: None,
        },
        "xhttp" | "splithttp" => {
            let x = p.xhttp_opts.as_ref();
            Transport::Xhttp {
                path: x
                    .and_then(|o| o.path.clone())
                    .unwrap_or_else(|| "/".to_owned()),
                host: x.and_then(|o| o.host.clone()),
                mode: x
                    .and_then(|o| o.mode.as_deref())
                    .map_or(XhttpMode::Auto, XhttpMode::from_wire),
                extra: x.and_then(|o| o.extra.clone()),
            }
        }
        _ => Transport::default(),
    }
}

fn build_clash_protocol(p: &ClashProxy) -> Option<Protocol> {
    match p.proxy_type.to_ascii_lowercase().as_str() {
        "vless" => Some(Protocol::Vless {
            uuid: p.uuid.clone()?,
            flow: p.flow.clone(),
            encryption: p.encryption.clone(),
        }),
        "vmess" => Some(Protocol::Vmess {
            uuid: p.uuid.clone()?,
            alter_id: p.alter_id.unwrap_or(0),
            cipher: p.cipher.clone().unwrap_or_else(|| "auto".to_owned()),
        }),
        "trojan" => Some(Protocol::Trojan {
            password: p.password.clone()?,
        }),
        "ss" | "shadowsocks" => Some(Protocol::Shadowsocks {
            method: p.cipher.clone()?,
            password: p.password.clone()?,
            plugin: p.plugin.clone(),
            plugin_opts: None,
        }),
        "hysteria2" => Some(Protocol::Hysteria2 {
            password: p.password.clone()?,
            obfs: p.obfs.as_ref().map(|obfs_type| Hysteria2Obfs {
                obfs_type: obfs_type.clone(),
                password: p.obfs_password.clone().unwrap_or_default(),
            }),
            up_mbps: None,
            down_mbps: None,
        }),
        "tuic" => Some(Protocol::Tuic {
            uuid: p.uuid.clone()?,
            password: p.password.clone().unwrap_or_default(),
            congestion_control: p.congestion_controller.clone(),
            udp_relay_mode: p.udp_relay_mode.clone(),
        }),
        _ => None,
    }
}
