//! Encodes a [`Node`] back into a standard share URI (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `tuic://`, `wireguard://`).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde_json::json;

use crate::model::{Node, Protocol, Security, Transport};

const QUERY_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'&')
    .add(b'=')
    .add(b'+')
    .add(b'%')
    .add(b'/')
    .add(b':');

fn enc(s: &str) -> String {
    utf8_percent_encode(s, QUERY_SET).to_string()
}

fn format_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Serializes a [`Node`] to its shareable URI string.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn node_to_uri(node: &Node) -> String {
    let host = format_host(&node.server);
    let frag = enc(&node.name);
    match &node.protocol {
        Protocol::Vless {
            uuid,
            flow,
            encryption,
        } => {
            let mut q = Vec::new();
            if let Some(e) = encryption.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("encryption={}", enc(e)));
            } else {
                q.push("encryption=none".to_owned());
            }
            if let Some(f) = flow.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("flow={}", enc(f)));
            }
            push_transport_and_security(&mut q, &node.transport, &node.security);
            format!(
                "vless://{}@{host}:{}?{}#{frag}",
                enc(uuid),
                node.port,
                q.join("&")
            )
        }
        Protocol::Vmess {
            uuid,
            alter_id,
            cipher,
        } => {
            let (net, path, host_hdr) = match &node.transport {
                Transport::Ws { path, host, .. } => {
                    ("ws", path.as_str(), host.as_deref().unwrap_or(""))
                }
                Transport::Grpc {
                    service_name,
                    authority,
                } => (
                    "grpc",
                    service_name.as_str(),
                    authority.as_deref().unwrap_or(""),
                ),
                Transport::HttpUpgrade { path, host } => {
                    ("httpupgrade", path.as_str(), host.as_deref().unwrap_or(""))
                }
                Transport::Xhttp { path, host, .. } => {
                    ("xhttp", path.as_str(), host.as_deref().unwrap_or(""))
                }
                Transport::Tcp { host, path, .. } => (
                    "tcp",
                    path.as_deref().unwrap_or(""),
                    host.as_deref().unwrap_or(""),
                ),
                Transport::Mkcp { .. } => ("kcp", "", ""),
            };
            let (tls, sni, fp) = match &node.security {
                Security::Tls(t) => (
                    "tls",
                    t.server_name.as_deref().unwrap_or(""),
                    t.fingerprint.as_deref().unwrap_or(""),
                ),
                Security::Reality(r) => ("reality", r.server_name.as_str(), r.fingerprint.as_str()),
                Security::None => ("none", "", ""),
            };
            let payload = json!({
                "v": "2",
                "ps": node.name,
                "add": node.server,
                "port": node.port.to_string(),
                "id": uuid,
                "aid": alter_id.to_string(),
                "scy": cipher,
                "net": net,
                "host": host_hdr,
                "path": path,
                "tls": tls,
                "sni": sni,
                "fp": fp,
            });
            format!("vmess://{}", STANDARD.encode(payload.to_string()))
        }
        Protocol::Trojan { password } => {
            let mut q = Vec::new();
            push_transport_and_security(&mut q, &node.transport, &node.security);
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            format!("trojan://{}@{host}:{}{qs}#{frag}", enc(password), node.port)
        }
        Protocol::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
        } => {
            let creds = STANDARD.encode(format!("{method}:{password}"));
            let qs = match (plugin.as_deref(), plugin_opts.as_deref()) {
                (Some(p), Some(o)) => format!("?plugin={}%3B{}", enc(p), enc(o)),
                (Some(p), None) => format!("?plugin={}", enc(p)),
                _ => String::new(),
            };
            format!("ss://{creds}@{host}:{}{qs}#{frag}", node.port)
        }
        Protocol::Hysteria2 {
            password,
            obfs,
            up_mbps,
            down_mbps,
        } => {
            let mut q = Vec::new();
            if let Some(o) = obfs {
                q.push(format!("obfs={}", enc(&o.obfs_type)));
                q.push(format!("obfs-password={}", enc(&o.password)));
            }
            if let Some(u) = up_mbps {
                q.push(format!("upmbps={u}"));
            }
            if let Some(d) = down_mbps {
                q.push(format!("downmbps={d}"));
            }
            push_security(&mut q, &node.security);
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            format!(
                "hysteria2://{}@{host}:{}{qs}#{frag}",
                enc(password),
                node.port
            )
        }
        Protocol::Tuic {
            uuid,
            password,
            congestion_control,
            udp_relay_mode,
        } => {
            let mut q = Vec::new();
            if let Some(cc) = congestion_control.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("congestion_control={}", enc(cc)));
            }
            if let Some(m) = udp_relay_mode.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("udp_relay_mode={}", enc(m)));
            }
            push_security(&mut q, &node.security);
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            format!(
                "tuic://{}:{}@{host}:{}{qs}#{frag}",
                enc(uuid),
                enc(password),
                node.port
            )
        }
        Protocol::WireGuard {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_address,
            mtu,
            reserved,
        } => {
            let mut q = vec![format!("publickey={}", enc(peer_public_key))];
            if !local_address.is_empty() {
                q.push(format!("address={}", enc(&local_address.join(","))));
            }
            if let Some(psk) = pre_shared_key.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("presharedkey={}", enc(psk)));
            }
            if let Some(m) = mtu {
                q.push(format!("mtu={m}"));
            }
            if !reserved.is_empty() {
                let r = reserved
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                q.push(format!("reserved={r}"));
            }
            format!(
                "wireguard://{}@{host}:{}?{}#{frag}",
                enc(private_key),
                node.port,
                q.join("&")
            )
        }
    }
}

fn push_transport_and_security(q: &mut Vec<String>, t: &Transport, s: &Security) {
    match t {
        Transport::Tcp {
            header_type,
            host,
            path,
        } => {
            q.push("type=tcp".to_owned());
            if let Some(ht) = header_type.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("headerType={}", enc(ht)));
            }
            if let Some(h) = host.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("host={}", enc(h)));
            }
            if let Some(p) = path.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("path={}", enc(p)));
            }
        }
        Transport::Ws { path, host, .. } => {
            q.push("type=ws".to_owned());
            q.push(format!("path={}", enc(path)));
            if let Some(h) = host.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("host={}", enc(h)));
            }
        }
        Transport::Grpc {
            service_name,
            authority,
        } => {
            q.push("type=grpc".to_owned());
            q.push(format!("serviceName={}", enc(service_name)));
            if let Some(a) = authority.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("authority={}", enc(a)));
            }
        }
        Transport::HttpUpgrade { path, host } => {
            q.push("type=httpupgrade".to_owned());
            q.push(format!("path={}", enc(path)));
            if let Some(h) = host.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("host={}", enc(h)));
            }
        }
        Transport::Xhttp {
            path,
            host,
            mode,
            extra,
        } => {
            q.push("type=xhttp".to_owned());
            q.push(format!("path={}", enc(path)));
            q.push(format!("mode={}", mode.as_str()));
            if let Some(h) = host.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("host={}", enc(h)));
            }
            if let Some(e) = extra {
                q.push(format!("extra={}", enc(&e.to_string())));
            }
        }
        Transport::Mkcp { header_type, seed } => {
            q.push("type=kcp".to_owned());
            if let Some(ht) = header_type.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("headerType={}", enc(ht)));
            }
            if let Some(sd) = seed.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("seed={}", enc(sd)));
            }
        }
    }
    push_security(q, s);
}

fn push_security(q: &mut Vec<String>, s: &Security) {
    match s {
        Security::None => q.push("security=none".to_owned()),
        Security::Tls(t) => {
            q.push("security=tls".to_owned());
            if let Some(sni) = t.server_name.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("sni={}", enc(sni)));
            }
            if let Some(fp) = t.fingerprint.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("fp={}", enc(fp)));
            }
            if !t.alpn.is_empty() {
                q.push(format!("alpn={}", enc(&t.alpn.join(","))));
            }
            if t.insecure {
                q.push("allowInsecure=1".to_owned());
            }
        }
        Security::Reality(r) => {
            q.push("security=reality".to_owned());
            q.push(format!("sni={}", enc(&r.server_name)));
            q.push(format!("fp={}", enc(&r.fingerprint)));
            q.push(format!("pbk={}", enc(&r.public_key)));
            if !r.short_id.is_empty() {
                q.push(format!("sid={}", enc(&r.short_id)));
            }
            if let Some(spx) = r.spider_x.as_deref().filter(|v| !v.is_empty()) {
                q.push(format!("spx={}", enc(spx)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_uri;

    #[test]
    fn roundtrips_vless_trojan_and_wireguard_uris() {
        let vless = "vless://00000000-0000-0000-0000-000000000001@example.com:443?encryption=none&flow=xtls-rprx-vision&type=tcp&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=abcd#DE";
        let node = parse_uri(vless).expect("parse vless");
        let back = parse_uri(&node_to_uri(&node)).expect("reparse vless");
        assert_eq!(back.server, node.server);
        assert_eq!(back.port, node.port);
        assert_eq!(back.protocol, node.protocol);

        let wg = "wireguard://PRIVKEY=@198.51.100.1:51820?publickey=PUBKEY=&address=172.16.0.2/32&mtu=1280#WG";
        let wg_node = parse_uri(wg).expect("parse wg");
        let wg_back = parse_uri(&node_to_uri(&wg_node)).expect("reparse wg");
        assert_eq!(wg_back.protocol, wg_node.protocol);
        assert_eq!(wg_back.badge(), "WireGuard");
    }
}
