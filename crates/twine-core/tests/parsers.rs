use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use twine_core::model::{Protocol, Security, Transport, XhttpMode};
use twine_core::parser::{
    merge_subscription_meta, parse_subscription, parse_subscription_body_comments,
    parse_subscription_headers, parse_uri, split_flag_code, split_info_nodes,
};

#[test]
fn parses_vless_xhttp_reality_with_extra() {
    let extra = "%7B%22scMaxEachPostBytes%22%3A1000000%7D";
    let uri = format!(
        "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01234567&spx=%2F&type=xhttp&host=cdn.example.com&path=%2Fapi%2Fv1&mode=stream-up&extra={extra}#DE%20XHTTP"
    );

    let node = parse_uri(&uri).expect("valid vless xhttp uri");
    assert_eq!(node.name, "DE XHTTP");
    assert_eq!(node.server, "198.51.100.10");
    assert_eq!(node.port, 443);
    assert!(node.requires_xray());
    assert_eq!(node.badge(), "VLESS · XHTTP · Reality");

    match &node.transport {
        Transport::Xhttp {
            path,
            host,
            mode,
            extra,
        } => {
            assert_eq!(path, "/api/v1");
            assert_eq!(host.as_deref(), Some("cdn.example.com"));
            assert_eq!(*mode, XhttpMode::StreamUp);
            assert_eq!(
                extra
                    .as_ref()
                    .and_then(|v| v.get("scMaxEachPostBytes"))
                    .and_then(serde_json::Value::as_u64),
                Some(1_000_000)
            );
        }
        other => panic!("expected Xhttp transport, got {other:?}"),
    }

    match &node.security {
        Security::Reality(r) => {
            assert_eq!(r.server_name, "www.microsoft.com");
            assert_eq!(r.fingerprint, "chrome");
            assert_eq!(r.short_id, "01234567");
            assert_eq!(r.spider_x.as_deref(), Some("/"));
        }
        other => panic!("expected Reality security, got {other:?}"),
    }
}

#[test]
fn parses_all_uri_schemes_and_base64_subscription() {
    let vmess_json = r#"{"v":"2","ps":"NL VMess","add":"vmess.example.com","port":"443","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","aid":0,"scy":"auto","net":"ws","type":"none","host":"ws.example.com","path":"/ws","tls":"tls","sni":"ws.example.com","fp":"chrome"}"#;
    let vmess_uri = format!("vmess://{}", STANDARD.encode(vmess_json));

    let ss_userinfo = STANDARD.encode("2022-blake3-aes-128-gcm:secretkey123");
    let ss_sip002 = format!("ss://{ss_userinfo}@ss.example.com:8388#FI%20SS");
    let ss_legacy = format!(
        "ss://{}#LegacySS",
        STANDARD.encode("aes-256-gcm:mypass@legacy.example.com:9000")
    );

    let trojan_uri = "trojan://pass123@tr.example.com:443?security=tls&sni=tr.example.com&type=grpc&serviceName=grpcSvc#US%20Trojan";
    let hy2_uri = "hy2://hyPass@hy.example.com:8443?sni=hy.example.com&obfs=salamander&obfs-password=obfsPass&insecure=1&upmbps=50&downmbps=200#JP%20Hy2";
    let tuic_uri = "tuic://11111111-2222-3333-4444-555555555555:tuicPass@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3#SG%20TUIC";

    let raw_list = [
        vmess_uri,
        ss_sip002,
        ss_legacy,
        trojan_uri.to_owned(),
        hy2_uri.to_owned(),
        tuic_uri.to_owned(),
    ]
    .join("\n");

    let encoded_sub = STANDARD.encode(raw_list);
    let nodes = parse_subscription(&encoded_sub).expect("valid base64 subscription");
    assert_eq!(nodes.len(), 6);

    assert!(matches!(nodes[0].protocol, Protocol::Vmess { .. }));
    assert!(matches!(nodes[1].protocol, Protocol::Shadowsocks { .. }));
    assert_eq!(nodes[1].name, "FI SS");
    assert!(matches!(nodes[2].protocol, Protocol::Shadowsocks { .. }));
    assert_eq!(nodes[2].server, "legacy.example.com");
    assert!(matches!(nodes[3].protocol, Protocol::Trojan { .. }));
    assert!(matches!(nodes[4].protocol, Protocol::Hysteria2 { .. }));
    assert!(matches!(nodes[5].protocol, Protocol::Tuic { .. }));
}

#[test]
fn parses_clash_yaml_including_xhttp_and_reality() {
    let yaml = r#"
proxies:
  - name: "DE Reality"
    type: vless
    server: 198.51.100.20
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    flow: xtls-rprx-vision
    servername: www.cloudflare.com
    client-fingerprint: chrome
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: aabbccdd
  - name: "NL XHTTP"
    type: vless
    server: 198.51.100.21
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: xhttp
    tls: true
    servername: cdn.example.com
    xhttp-opts:
      path: /xhttp
      host: cdn.example.com
      mode: packet-up
"#;

    let nodes = parse_subscription(yaml).expect("valid clash yaml");
    assert_eq!(nodes.len(), 2);
    assert!(!nodes[0].requires_xray());
    assert!(nodes[1].requires_xray());
    assert_eq!(nodes[1].badge(), "VLESS · XHTTP · TLS");
}

#[test]
fn parses_singbox_json_outbounds() {
    let json = r#"{
      "outbounds": [
        { "type": "direct", "tag": "direct" },
        {
          "type": "vless",
          "tag": "SE Vision",
          "server": "se.example.com",
          "server_port": 443,
          "uuid": "11111111-2222-3333-4444-555555555555",
          "flow": "xtls-rprx-vision",
          "tls": {
            "enabled": true,
            "server_name": "www.microsoft.com",
            "utls": { "enabled": true, "fingerprint": "chrome" },
            "reality": {
              "enabled": true,
              "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
              "short_id": "1234"
            }
          }
        }
      ]
    }"#;

    let nodes = parse_subscription(json).expect("valid sing-box json");
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].name, "SE Vision");
    assert!(!nodes[0].requires_xray());
}

#[test]
fn parses_subscription_http_headers_including_base64_title_and_announce() {
    let title_b64 = format!("base64:{}", STANDARD.encode("Twine Pro 🚀"));
    let announce_b64 = format!("base64:{}", STANDARD.encode("Новые узлы XHTTP доступны"));

    let headers = [
        (
            "Subscription-Userinfo",
            "upload=1048576; download=2097152; total=10737418240; expire=1893456000",
        ),
        ("profile-title", title_b64.as_str()),
        ("profile-update-interval", "12"),
        ("announce", announce_b64.as_str()),
        ("profile-web-page-url", "https://example.com/panel"),
        ("support-url", "https://t.me/example_support"),
    ];

    let meta = parse_subscription_headers(&headers);
    assert_eq!(meta.title.as_deref(), Some("Twine Pro 🚀"));
    assert_eq!(meta.announce.as_deref(), Some("Новые узлы XHTTP доступны"));
    assert_eq!(meta.update_interval_hours, Some(12));
    assert_eq!(
        meta.web_page_url.as_deref(),
        Some("https://example.com/panel")
    );
    assert_eq!(
        meta.support_url.as_deref(),
        Some("https://t.me/example_support")
    );

    let info = meta.userinfo.expect("userinfo parsed");
    assert_eq!(info.upload_bytes, 1_048_576);
    assert_eq!(info.download_bytes, 2_097_152);
    assert_eq!(info.used_bytes(), 3_145_728);
    assert_eq!(info.total_bytes, 10_737_418_240);
    assert_eq!(info.expire_unix, Some(1_893_456_000));
}

#[test]
fn separates_happ_style_localhost_info_nodes_from_real_servers() {
    let raw = [
        "vless://00000000-0000-0000-0000-000000000000@localhost:80?encryption=none#%F0%9F%93%85%20%D0%9E%D1%81%D1%82%D0%B0%D0%BB%D0%BE%D1%81%D1%8C%3A%2064%20%D0%B4%D0%BD%D1%8F",
        "vless://00000000-0000-0000-0000-000000000000@localhost:444?encryption=none#%E2%9E%A1%EF%B8%8F%20t.me%2FStrelka_vpn_bot",
        "vless://00000000-0000-0000-0000-000000000000@localhost:8443?encryption=none#%F0%9F%9F%A2%20%D0%9E%D1%81%D1%82%D0%B0%D1%82%D0%BE%D0%BA%20%D1%82%D1%80%D0%B0%D1%84%D0%B8%D0%BA%D0%B0%20LTE%3A%2061.7%2F80GB",
        "vless://11111111-2222-3333-4444-555555555555@178.17.60.30:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA#%D0%A4%D0%B8%D0%BD%D0%BB%D1%8F%D0%BD%D0%B4%D0%B8%D1%8F%F0%9F%87%AB%F0%9F%87%AE",
        "vless://11111111-2222-3333-4444-555555555555@164.37.106.150:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA#%D0%90%D0%BD%D0%B3%D0%BB%D0%B8%D1%8F%F0%9F%87%AC%F0%9F%87%A7%20%F0%9F%9A%80",
    ]
    .join("\n");

    let parsed = parse_subscription(&raw).expect("parse mixed list");
    let (servers, notices) = split_info_nodes(parsed);

    assert_eq!(servers.len(), 2);
    assert_eq!(notices.len(), 3);
    assert!(notices[0].contains("Осталось: 64 дня"));
    assert!(notices[1].contains("t.me/Strelka_vpn_bot"));
    assert!(notices[2].contains("Остаток трафика LTE: 61.7/80GB"));

    let (clean_fi, code_fi) = split_flag_code(&servers[0].name);
    assert_eq!(clean_fi, "Финляндия");
    assert_eq!(code_fi.as_deref(), Some("FI"));

    let (clean_gb, code_gb) = split_flag_code(&servers[1].name);
    assert_eq!(clean_gb, "Англия 🚀");
    assert_eq!(code_gb.as_deref(), Some("GB"));
}

#[test]
fn parses_body_comments_and_content_disposition_fallback() {
    let title_b64 = format!("base64:{}", STANDARD.encode("STRELKA VPN"));
    let body = format!(
        "#profile-title: {title_b64}\n#profile-update-interval: 1\n#subscription-userinfo: upload=0; download=1073741824; total=0; expire=1803513600\nvless://11111111-2222-3333-4444-555555555555@198.51.100.1:443#FI"
    );

    let from_body = parse_subscription_body_comments(&body);
    assert_eq!(from_body.title.as_deref(), Some("STRELKA VPN"));
    assert_eq!(from_body.update_interval_hours, Some(1));
    assert_eq!(
        from_body.userinfo.expect("userinfo").download_bytes,
        1_073_741_824
    );

    let from_cd =
        parse_subscription_headers(&[("Content-Disposition", "attachment; filename=\"MyVPN\"")]);
    assert_eq!(from_cd.title.as_deref(), Some("MyVPN"));

    let merged = merge_subscription_meta(from_cd, from_body);
    assert_eq!(merged.title.as_deref(), Some("MyVPN"));
    assert_eq!(merged.update_interval_hours, Some(1));
    assert!(merged.userinfo.is_some());
}

#[test]
fn parses_xray_json_array_with_remarks_and_legacy_vnext() {
    let json = r#"[
      {
        "remarks": "Авто выбор 🚀",
        "outbounds": [
          {
            "tag": "node-1",
            "protocol": "vless",
            "settings": {
              "vnext": [{ "address": "198.51.100.1", "port": 443, "users": [{ "id": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision", "encryption": "none" }] }]
            },
            "streamSettings": {
              "network": "tcp",
              "security": "reality",
              "realitySettings": { "serverName": "www.microsoft.com", "fingerprint": "chrome", "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "shortId": "01" }
            }
          },
          { "tag": "direct", "protocol": "freedom" }
        ]
      },
      {
        "remarks": "DE XHTTP",
        "outbounds": [
          {
            "tag": "xhttp-1",
            "protocol": "vless",
            "settings": { "address": "198.51.100.2", "port": 443, "id": "11111111-2222-3333-4444-555555555555", "encryption": "none" },
            "streamSettings": {
              "network": "xhttp",
              "security": "tls",
              "xhttpSettings": { "path": "/api", "host": "cdn.example.com", "mode": "stream-up" }
            }
          }
        ]
      }
    ]"#;

    let nodes = parse_subscription(json).expect("valid xray json array");
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].name, "Авто выбор 🚀");
    assert_eq!(nodes[0].server, "198.51.100.1");
    assert_eq!(nodes[1].name, "DE XHTTP");
    assert!(nodes[1].requires_xray());
}
