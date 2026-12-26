//! Conversion helpers between domain [`Node`] and Slint [`NodeEditForm`].

use std::collections::BTreeMap;

use slint::SharedString;
use twine_core::model::{
    Hysteria2Obfs, Node, Protocol, RealityConfig, Security, TlsConfig, Transport, XhttpMode,
};
use uuid::Uuid;

use crate::NodeEditForm;

/// Builds a blank [`NodeEditForm`] for manually adding a new server to `sub_id`.
#[must_use]
pub fn empty_node_form(sub_id: &str) -> NodeEditForm {
    NodeEditForm {
        id: SharedString::default(),
        sub_id: SharedString::from(sub_id),
        is_new: true,
        name: SharedString::from("New Server"),
        server: SharedString::default(),
        port: SharedString::from("443"),
        protocol_idx: 0,
        secret: SharedString::default(),
        extra_secret: SharedString::default(),
        flow: SharedString::default(),
        cipher: SharedString::from("none"),
        transport_idx: 0,
        path: SharedString::from("/"),
        host: SharedString::default(),
        xhttp_mode_idx: 0,
        security_idx: 1,
        sni: SharedString::default(),
        fp: SharedString::from("chrome"),
        pbk: SharedString::default(),
        sid: SharedString::default(),
        spx: SharedString::default(),
        alpn: SharedString::default(),
        insecure: false,
        wg_local_addr: SharedString::from("172.16.0.2/32"),
        wg_mtu: SharedString::from("1280"),
    }
}

/// Populates a [`NodeEditForm`] from an existing [`Node`].
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn node_to_form(sub_id: Uuid, node: &Node) -> NodeEditForm {
    let mut f = empty_node_form(&sub_id.to_string());
    f.id = SharedString::from(node.id.to_string());
    f.is_new = false;
    f.name = SharedString::from(&node.name);
    f.server = SharedString::from(&node.server);
    f.port = SharedString::from(node.port.to_string());

    match &node.protocol {
        Protocol::Vless {
            uuid,
            flow,
            encryption,
        } => {
            f.protocol_idx = 0;
            f.secret = SharedString::from(uuid);
            f.flow = SharedString::from(flow.as_deref().unwrap_or(""));
            f.cipher = SharedString::from(encryption.as_deref().unwrap_or("none"));
        }
        Protocol::Vmess { uuid, cipher, .. } => {
            f.protocol_idx = 1;
            f.secret = SharedString::from(uuid);
            f.cipher = SharedString::from(cipher);
        }
        Protocol::Trojan { password } => {
            f.protocol_idx = 2;
            f.secret = SharedString::from(password);
        }
        Protocol::Shadowsocks {
            method, password, ..
        } => {
            f.protocol_idx = 3;
            f.secret = SharedString::from(password);
            f.cipher = SharedString::from(method);
        }
        Protocol::Hysteria2 { password, .. } => {
            f.protocol_idx = 4;
            f.secret = SharedString::from(password);
        }
        Protocol::Tuic { uuid, password, .. } => {
            f.protocol_idx = 5;
            f.secret = SharedString::from(uuid);
            f.extra_secret = SharedString::from(password);
        }
        Protocol::WireGuard {
            private_key,
            peer_public_key,
            local_address,
            mtu,
            ..
        } => {
            f.protocol_idx = 6;
            f.secret = SharedString::from(private_key);
            f.extra_secret = SharedString::from(peer_public_key);
            f.wg_local_addr = SharedString::from(if local_address.is_empty() {
                "172.16.0.2/32".to_owned()
            } else {
                local_address.join(",")
            });
            f.wg_mtu = SharedString::from(mtu.unwrap_or(1280).to_string());
        }
    }

    match &node.transport {
        Transport::Tcp { host, path, .. } => {
            f.transport_idx = 0;
            f.host = SharedString::from(host.as_deref().unwrap_or(""));
            f.path = SharedString::from(path.as_deref().unwrap_or("/"));
        }
        Transport::Ws { path, host, .. } => {
            f.transport_idx = 1;
            f.path = SharedString::from(path);
            f.host = SharedString::from(host.as_deref().unwrap_or(""));
        }
        Transport::Grpc {
            service_name,
            authority,
        } => {
            f.transport_idx = 2;
            f.path = SharedString::from(service_name);
            f.host = SharedString::from(authority.as_deref().unwrap_or(""));
        }
        Transport::HttpUpgrade { path, host } => {
            f.transport_idx = 3;
            f.path = SharedString::from(path);
            f.host = SharedString::from(host.as_deref().unwrap_or(""));
        }
        Transport::Xhttp {
            path, host, mode, ..
        } => {
            f.transport_idx = 4;
            f.path = SharedString::from(path);
            f.host = SharedString::from(host.as_deref().unwrap_or(""));
            f.xhttp_mode_idx = match mode {
                XhttpMode::Auto => 0,
                XhttpMode::PacketUp => 1,
                XhttpMode::StreamUp => 2,
                XhttpMode::StreamOne => 3,
            };
        }
        Transport::Mkcp { seed, .. } => {
            f.transport_idx = 5;
            f.path = SharedString::from(seed.as_deref().unwrap_or(""));
        }
    }

    match &node.security {
        Security::None => f.security_idx = 0,
        Security::Tls(t) => {
            f.security_idx = 1;
            f.sni = SharedString::from(t.server_name.as_deref().unwrap_or(""));
            f.fp = SharedString::from(t.fingerprint.as_deref().unwrap_or("chrome"));
            f.alpn = SharedString::from(t.alpn.join(","));
            f.insecure = t.insecure;
        }
        Security::Reality(r) => {
            f.security_idx = 2;
            f.sni = SharedString::from(&r.server_name);
            f.fp = SharedString::from(&r.fingerprint);
            f.pbk = SharedString::from(&r.public_key);
            f.sid = SharedString::from(&r.short_id);
            f.spx = SharedString::from(r.spider_x.as_deref().unwrap_or(""));
        }
    }
    f
}

/// Validates and converts a [`NodeEditForm`] back into a [`Node`] (preserving `existing_id` / `existing_node` extras).
#[allow(clippy::too_many_lines)]
pub fn form_to_node(form: &NodeEditForm, existing: Option<&Node>) -> Result<Node, String> {
    let server = form.server.trim().to_owned();
    if server.is_empty() {
        return Err("Server host cannot be empty".to_owned());
    }
    let port: u16 = form
        .port
        .trim()
        .parse()
        .map_err(|_| "Port must be between 1 and 65535".to_owned())?;
    if port == 0 {
        return Err("Port must be between 1 and 65535".to_owned());
    }
    let name = {
        let trimmed = form.name.trim();
        if trimmed.is_empty() {
            server.clone()
        } else {
            trimmed.to_owned()
        }
    };

    let opt = |s: &SharedString| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_owned())
    };

    let protocol = match form.protocol_idx {
        1 => Protocol::Vmess {
            uuid: form.secret.trim().to_owned(),
            alter_id: 0,
            cipher: opt(&form.cipher).unwrap_or_else(|| "auto".to_owned()),
        },
        2 => Protocol::Trojan {
            password: form.secret.trim().to_owned(),
        },
        3 => {
            let (plugin, plugin_opts) = match existing.map(|n| &n.protocol) {
                Some(Protocol::Shadowsocks {
                    plugin,
                    plugin_opts,
                    ..
                }) => (plugin.clone(), plugin_opts.clone()),
                _ => (None, None),
            };
            Protocol::Shadowsocks {
                method: opt(&form.cipher).unwrap_or_else(|| "aes-256-gcm".to_owned()),
                password: form.secret.trim().to_owned(),
                plugin,
                plugin_opts,
            }
        }
        4 => {
            let (obfs, up_mbps, down_mbps): (Option<Hysteria2Obfs>, Option<u32>, Option<u32>) =
                match existing.map(|n| &n.protocol) {
                    Some(Protocol::Hysteria2 {
                        obfs,
                        up_mbps,
                        down_mbps,
                        ..
                    }) => (obfs.clone(), *up_mbps, *down_mbps),
                    _ => (None, None, None),
                };
            Protocol::Hysteria2 {
                password: form.secret.trim().to_owned(),
                obfs,
                up_mbps,
                down_mbps,
            }
        }
        5 => Protocol::Tuic {
            uuid: form.secret.trim().to_owned(),
            password: form.extra_secret.trim().to_owned(),
            congestion_control: Some("bbr".to_owned()),
            udp_relay_mode: Some("native".to_owned()),
        },
        6 => {
            let local_address: Vec<String> = form
                .wg_local_addr
                .split(',')
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty())
                .collect();
            Protocol::WireGuard {
                private_key: form.secret.trim().to_owned(),
                peer_public_key: form.extra_secret.trim().to_owned(),
                pre_shared_key: match existing.map(|n| &n.protocol) {
                    Some(Protocol::WireGuard { pre_shared_key, .. }) => pre_shared_key.clone(),
                    _ => None,
                },
                local_address: if local_address.is_empty() {
                    vec!["172.16.0.2/32".to_owned()]
                } else {
                    local_address
                },
                mtu: form.wg_mtu.trim().parse::<u32>().ok(),
                reserved: match existing.map(|n| &n.protocol) {
                    Some(Protocol::WireGuard { reserved, .. }) => reserved.clone(),
                    _ => Vec::new(),
                },
            }
        }
        _ => Protocol::Vless {
            uuid: form.secret.trim().to_owned(),
            flow: opt(&form.flow),
            encryption: opt(&form.cipher),
        },
    };

    let transport = match form.transport_idx {
        1 => Transport::Ws {
            path: opt(&form.path).unwrap_or_else(|| "/".to_owned()),
            host: opt(&form.host),
            headers: BTreeMap::new(),
        },
        2 => Transport::Grpc {
            service_name: form.path.trim().to_owned(),
            authority: opt(&form.host),
        },
        3 => Transport::HttpUpgrade {
            path: opt(&form.path).unwrap_or_else(|| "/".to_owned()),
            host: opt(&form.host),
        },
        4 => {
            let extra = match existing.map(|n| &n.transport) {
                Some(Transport::Xhttp { extra, .. }) => extra.clone(),
                _ => None,
            };
            Transport::Xhttp {
                path: opt(&form.path).unwrap_or_else(|| "/".to_owned()),
                host: opt(&form.host),
                mode: match form.xhttp_mode_idx {
                    1 => XhttpMode::PacketUp,
                    2 => XhttpMode::StreamUp,
                    3 => XhttpMode::StreamOne,
                    _ => XhttpMode::Auto,
                },
                extra,
            }
        }
        5 => Transport::Mkcp {
            header_type: Some("none".to_owned()),
            seed: opt(&form.path),
        },
        _ => Transport::Tcp {
            header_type: None,
            host: opt(&form.host),
            path: opt(&form.path).filter(|p| p != "/"),
        },
    };

    let security = match form.security_idx {
        1 => Security::Tls(TlsConfig {
            server_name: opt(&form.sni).or_else(|| Some(server.clone())),
            alpn: form
                .alpn
                .split(',')
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty())
                .collect(),
            fingerprint: opt(&form.fp),
            insecure: form.insecure,
        }),
        2 => Security::Reality(RealityConfig {
            server_name: form.sni.trim().to_owned(),
            fingerprint: opt(&form.fp).unwrap_or_else(|| "chrome".to_owned()),
            public_key: form.pbk.trim().to_owned(),
            short_id: form.sid.trim().to_owned(),
            spider_x: opt(&form.spx),
        }),
        _ => Security::None,
    };

    let mut node = Node::new(name, server, port, protocol, transport, security);
    if let Some(ex) = existing {
        node.id = ex.id;
    }
    node.raw_uri = Some(twine_core::parser::node_to_uri(&node));
    Ok(node)
}
