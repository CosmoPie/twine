use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::Value;
use twine_core::builder::{
    BuildContext, ExecutionPlan, SingBoxConfigBuilder, TandemPlanner, XrayConfigBuilder,
};
use twine_core::error::BuildError;
use twine_core::model::{
    CoreMode, FragmentConfig, Hysteria2Obfs, InboundMode, Node, NoiseConfig, Protocol, ProxyMode,
    RealityConfig, RoutingPreset, RoutingProfile, RoutingRule, RuleAction, Security, TlsConfig,
    Transport, TunDnsMode, XhttpMode,
};

fn cores_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vendor")
        .join("cores")
}

fn validate_singbox(config: &Value) {
    assert_zero_ssd_wear(config);

    let exe = cores_dir().join("sing-box.exe");
    assert!(
        exe.exists(),
        "sing-box.exe not found at {}; run scripts/fetch-cores.ps1 first",
        exe.display()
    );

    let payload = serde_json::to_string_pretty(config).expect("serialize sing-box json");
    let mut child = Command::new(&exe)
        .args(["check", "-c", "stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sing-box check");

    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(payload.as_bytes())
        .expect("write sing-box stdin");

    let output = child.wait_with_output().expect("wait sing-box");
    assert!(
        output.status.success(),
        "sing-box check FAILED!\nstdout: {}\nstderr: {}\nconfig:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        payload
    );
}

fn validate_xray(config: &Value) {
    let exe = cores_dir().join("xray.exe");
    assert!(
        exe.exists(),
        "xray.exe not found at {}; run scripts/fetch-cores.ps1 first",
        exe.display()
    );

    let payload = serde_json::to_string_pretty(config).expect("serialize xray json");
    let mut child = Command::new(&exe)
        .args(["run", "-test", "-config", "stdin:"])
        .current_dir(cores_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xray -test");

    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(payload.as_bytes())
        .expect("write xray stdin");

    let output = child.wait_with_output().expect("wait xray");
    assert!(
        output.status.success(),
        "xray run -test FAILED!\nstdout: {}\nstderr: {}\nconfig:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        payload
    );
}

fn assert_zero_ssd_wear(config: &Value) {
    assert!(
        config
            .get("experimental")
            .and_then(|e| e.get("cache_file"))
            .is_none(),
        "sing-box config must NEVER enable experimental.cache_file"
    );
    assert!(
        config.get("log").and_then(|l| l.get("output")).is_none(),
        "sing-box config must NEVER configure log.output to disk"
    );
}

fn sample_vless_reality_node() -> Node {
    Node::new(
        "DE Reality",
        "vpn.example.com",
        443,
        Protocol::Vless {
            uuid: "00000000-0000-0000-0000-000000000000".to_owned(),
            flow: Some("xtls-rprx-vision".to_owned()),
            encryption: Some("none".to_owned()),
        },
        Transport::default(),
        Security::Reality(RealityConfig {
            server_name: "www.microsoft.com".to_owned(),
            fingerprint: "chrome".to_owned(),
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            short_id: "01234567".to_owned(),
            spider_x: None,
        }),
    )
}

fn sample_xhttp_reality_node() -> Node {
    Node::new(
        "NL XHTTP",
        "xhttp.example.com",
        443,
        Protocol::Vless {
            uuid: "00000000-0000-0000-0000-000000000000".to_owned(),
            flow: None,
            encryption: Some("none".to_owned()),
        },
        Transport::Xhttp {
            path: "/api/v1/stream".to_owned(),
            host: Some("www.microsoft.com".to_owned()),
            mode: XhttpMode::Auto,
            extra: Some(serde_json::json!({ "noGRPCHeader": false })),
        },
        Security::Reality(RealityConfig {
            server_name: "www.microsoft.com".to_owned(),
            fingerprint: "chrome".to_owned(),
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            short_id: "01234567".to_owned(),
            spider_x: Some("/".to_owned()),
        }),
    )
}

fn sample_singbox_protocol_nodes() -> Vec<Node> {
    vec![
        sample_vless_reality_node(),
        Node::new(
            "VMess WS",
            "vmess.example.com",
            443,
            Protocol::Vmess {
                uuid: "00000000-0000-0000-0000-000000000000".to_owned(),
                alter_id: 0,
                cipher: "auto".to_owned(),
            },
            Transport::Ws {
                path: "/ws".to_owned(),
                host: Some("vmess.example.com".to_owned()),
                headers: BTreeMap::new(),
            },
            Security::Tls(TlsConfig {
                server_name: Some("vmess.example.com".to_owned()),
                alpn: vec!["http/1.1".to_owned()],
                fingerprint: Some("chrome".to_owned()),
                insecure: false,
            }),
        ),
        Node::new(
            "Trojan gRPC",
            "trojan.example.com",
            443,
            Protocol::Trojan {
                password: "secret".to_owned(),
            },
            Transport::Grpc {
                service_name: "grpcService".to_owned(),
                authority: None,
            },
            Security::Tls(TlsConfig {
                server_name: Some("trojan.example.com".to_owned()),
                alpn: vec!["h2".to_owned()],
                fingerprint: Some("chrome".to_owned()),
                insecure: false,
            }),
        ),
        Node::new(
            "SS 2022",
            "ss.example.com",
            8388,
            Protocol::Shadowsocks {
                method: "aes-256-gcm".to_owned(),
                password: "password123".to_owned(),
                plugin: None,
                plugin_opts: None,
            },
            Transport::default(),
            Security::None,
        ),
        Node::new(
            "Hy2",
            "hy2.example.com",
            443,
            Protocol::Hysteria2 {
                password: "hy-password".to_owned(),
                obfs: Some(Hysteria2Obfs {
                    obfs_type: "salamander".to_owned(),
                    password: "obfs-password".to_owned(),
                }),
                up_mbps: Some(50),
                down_mbps: Some(200),
            },
            Transport::default(),
            Security::Tls(TlsConfig {
                server_name: Some("hy2.example.com".to_owned()),
                alpn: vec![],
                fingerprint: None,
                insecure: false,
            }),
        ),
        Node::new(
            "TUIC v5",
            "tuic.example.com",
            443,
            Protocol::Tuic {
                uuid: "00000000-0000-0000-0000-000000000000".to_owned(),
                password: "tuic-password".to_owned(),
                congestion_control: Some("bbr".to_owned()),
                udp_relay_mode: Some("native".to_owned()),
            },
            Transport::default(),
            Security::Tls(TlsConfig {
                server_name: Some("tuic.example.com".to_owned()),
                alpn: vec!["h3".to_owned()],
                fingerprint: None,
                insecure: false,
            }),
        ),
    ]
}

#[test]
fn validates_all_singbox_protocols_with_real_binary() {
    let nodes = sample_singbox_protocol_nodes();

    let mut ctx = BuildContext::default();
    let mut rule_exe = RoutingRule::new("Chrome Direct", RuleAction::Direct);
    rule_exe.process_names = vec!["chrome.exe".to_owned()];
    let mut rule_block = RoutingRule::new("Block Ads", RuleAction::Block);
    rule_block.domain_suffixes = vec!["doubleclick.net".to_owned()];
    ctx.routing = RoutingProfile {
        rules: vec![rule_exe, rule_block],
        presets: vec![RoutingPreset::BypassLan, RoutingPreset::BypassRuCis],
        ..RoutingProfile::default()
    };

    for node in &nodes {
        let plan = TandemPlanner::plan(node, CoreMode::Auto, &ctx).expect("plan sing-box node");
        match plan {
            ExecutionPlan::SingBoxOnly { singbox_config, .. } => validate_singbox(&singbox_config),
            other => panic!("expected SingBoxOnly for {}, got {other:?}", node.name),
        }
    }
}

#[test]
fn validates_auto_tandem_tun_with_enhanced_antiloop() {
    let node = sample_xhttp_reality_node();
    let xray_path = cores_dir().join("xray.exe");
    let server_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

    let ctx = BuildContext {
        inbound_mode: InboundMode::Tun,
        proxy_mode: ProxyMode::Rule,
        xray_binary_path: Some(xray_path.clone()),
        resolved_server_ips: vec![server_ip],
        ..BuildContext::default()
    };

    let plan = TandemPlanner::plan(&node, CoreMode::Auto, &ctx).expect("plan tandem tun");
    let ExecutionPlan::Tandem {
        singbox_config,
        xray_config,
        ..
    } = plan
    else {
        panic!("expected Tandem plan for xhttp node");
    };

    // Assert triple TUN Anti-Loop guarantees:
    assert_eq!(singbox_config["route"]["auto_detect_interface"], true);
    assert_eq!(
        singbox_config["inbounds"][0]["route_exclude_address"],
        serde_json::json!(["198.51.100.10/32"])
    );
    let route_rules = singbox_config["route"]["rules"]
        .as_array()
        .expect("route.rules array");
    assert!(
        route_rules.iter().any(|r| {
            r.get("process_path") == Some(&serde_json::json!([xray_path.to_string_lossy()]))
                && r.get("outbound") == Some(&serde_json::json!("direct"))
        }),
        "missing exact process_path anti-loop rule for xray.exe"
    );
    assert!(
        route_rules.iter().any(|r| {
            r.get("ip_cidr") == Some(&serde_json::json!(["198.51.100.10/32"]))
                && r.get("outbound") == Some(&serde_json::json!("direct"))
        }),
        "missing deterministic server ip_cidr anti-loop rule"
    );

    // RealIP default must NOT inject fakeip server.
    let dns_servers = singbox_config["dns"]["servers"]
        .as_array()
        .expect("dns.servers");
    assert!(
        dns_servers.iter().all(|s| s["type"] != "fakeip"),
        "RealIP default must not enable fakeip"
    );

    validate_singbox(&singbox_config);
    validate_xray(&xray_config);
}

#[test]
fn validates_optional_fakeip_tun_and_proxy_modes() {
    let node = sample_vless_reality_node();
    for mode in [ProxyMode::Rule, ProxyMode::Global, ProxyMode::Direct] {
        let mut ctx = BuildContext {
            inbound_mode: InboundMode::Tun,
            proxy_mode: mode,
            ..BuildContext::default()
        };
        ctx.dns.tun_dns_mode = TunDnsMode::FakeIp;

        let ExecutionPlan::SingBoxOnly { singbox_config, .. } =
            TandemPlanner::plan(&node, CoreMode::Auto, &ctx).expect("plan")
        else {
            panic!("expected SingBoxOnly");
        };
        validate_singbox(&singbox_config);
    }
}

#[test]
fn validates_pure_xray_protocols_and_batched_xhttp_url_test() {
    let xhttp = sample_xhttp_reality_node();
    let vmess = Node::new(
        "VMess",
        "198.51.100.30",
        443,
        Protocol::Vmess {
            uuid: "00000000-0000-0000-0000-000000000000".to_owned(),
            alter_id: 0,
            cipher: "auto".to_owned(),
        },
        Transport::Ws {
            path: "/ws".to_owned(),
            host: Some("vmess.example.com".to_owned()),
            headers: BTreeMap::new(),
        },
        Security::Tls(TlsConfig {
            server_name: Some("vmess.example.com".to_owned()),
            ..TlsConfig::default()
        }),
    );
    let trojan = Node::new(
        "Trojan",
        "198.51.100.31",
        443,
        Protocol::Trojan {
            password: "pass".to_owned(),
        },
        Transport::default(),
        Security::Tls(TlsConfig {
            server_name: Some("trojan.example.com".to_owned()),
            ..TlsConfig::default()
        }),
    );
    let ss = Node::new(
        "SS",
        "198.51.100.32",
        8388,
        Protocol::Shadowsocks {
            method: "aes-256-gcm".to_owned(),
            password: "secret".to_owned(),
            plugin: None,
            plugin_opts: None,
        },
        Transport::default(),
        Security::None,
    );

    let ctx = BuildContext::default();
    for node in [&xhttp, &vmess, &trojan, &ss] {
        let ExecutionPlan::XrayOnly { xray_config } =
            TandemPlanner::plan(node, CoreMode::Xray, &ctx).expect("plan pure xray")
        else {
            panic!("expected XrayOnly");
        };
        validate_xray(&xray_config);
    }

    // Batched URL-delay test: 12 xhttp nodes in a SINGLE ephemeral xray config.
    let batch_nodes: Vec<Node> = (0..12)
        .map(|i| {
            let mut n = sample_xhttp_reality_node();
            n.name = format!("XHTTP #{i}");
            n
        })
        .collect();
    let batch: Vec<(u16, &Node)> = batch_nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (30000 + u16::try_from(i).expect("small index"), n))
        .collect();

    let batch_cfg = XrayConfigBuilder::build_url_test_batch(&batch).expect("build url test batch");
    validate_xray(&batch_cfg);

    // Batched URL-delay test for sing-box-compatible nodes (10 nodes in 1 ephemeral sing-box).
    let sb_nodes: Vec<Node> = (0..10)
        .map(|i| {
            let mut n = sample_vless_reality_node();
            n.name = format!("SB #{i}");
            n
        })
        .collect();
    let sb_batch: Vec<(u16, &Node)> = sb_nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (31000 + u16::try_from(i).expect("small index"), n))
        .collect();
    let sb_batch_cfg =
        SingBoxConfigBuilder::build_url_test_batch(&sb_batch).expect("build sb url test batch");
    validate_singbox(&sb_batch_cfg);
}

#[test]
fn rejects_incompatible_forced_core_modes() {
    let xhttp = sample_xhttp_reality_node();
    let ctx = BuildContext::default();
    let err = TandemPlanner::plan(&xhttp, CoreMode::SingBox, &ctx)
        .expect_err("forced sing-box must reject xhttp");
    assert!(matches!(err, BuildError::UnsupportedBySingBox { .. }));

    let hy2 = Node::new(
        "Hy2",
        "hy2.example.com",
        443,
        Protocol::Hysteria2 {
            password: "pass".to_owned(),
            obfs: None,
            up_mbps: None,
            down_mbps: None,
        },
        Transport::default(),
        Security::Tls(TlsConfig::default()),
    );
    let err = TandemPlanner::plan(&hy2, CoreMode::Xray, &ctx)
        .expect_err("forced xray must reject hysteria2");
    assert!(matches!(err, BuildError::UnsupportedByXray { .. }));
}

#[test]
fn validates_auto_select_urltest_and_xray_balancers() {
    let mut n1 = sample_vless_reality_node();
    n1.name = "FI".to_owned();
    n1.server = "198.51.100.11".to_owned();
    let mut n2 = sample_vless_reality_node();
    n2.name = "SE".to_owned();
    n2.server = "198.51.100.12".to_owned();
    let refs = [&n1, &n2];
    let ctx = BuildContext::default();

    let sb_urltest = SingBoxConfigBuilder::build_urltest(&refs, &ctx).expect("build sb urltest");
    validate_singbox(&sb_urltest);

    let xray_bridge = XrayConfigBuilder::build_tandem_balancer_bridge(
        &refs,
        &ctx.tandem_socks,
        &ctx.fragment,
        &ctx.noise,
    )
    .expect("build xray tandem balancer");
    validate_xray(&xray_bridge);

    let xray_standalone =
        XrayConfigBuilder::build_balancer_standalone(&refs, &ctx).expect("build xray balancer");
    validate_xray(&xray_standalone);
}

#[test]
fn validates_mixed_inbound_and_omits_utls_on_quic_and_rejects_missing_ruleset() {
    let hy2 = Node::new(
        "Hy2 FP",
        "198.51.100.40",
        443,
        Protocol::Hysteria2 {
            password: "pass".to_owned(),
            obfs: None,
            up_mbps: None,
            down_mbps: None,
        },
        Transport::default(),
        Security::Tls(TlsConfig {
            server_name: Some("example.com".to_owned()),
            alpn: vec!["h3".to_owned()],
            fingerprint: Some("firefox".to_owned()),
            insecure: false,
        }),
    );

    let ctx = BuildContext {
        inbound_mode: InboundMode::Mixed,
        proxy_mode: ProxyMode::Rule,
        ..BuildContext::default()
    };
    let ExecutionPlan::SingBoxOnly { singbox_config, .. } =
        TandemPlanner::plan(&hy2, CoreMode::Auto, &ctx).expect("plan mixed hy2")
    else {
        panic!("expected SingBoxOnly");
    };
    assert_eq!(singbox_config["inbounds"][0]["type"], "mixed");
    assert_eq!(singbox_config["inbounds"][1]["type"], "tun");
    assert!(
        singbox_config["outbounds"][0]["tls"].get("utls").is_none(),
        "QUIC hysteria2 must not emit utls"
    );
    validate_singbox(&singbox_config);

    // Pure Xray mode also validates cleanly in Mixed mode.
    let vless = sample_vless_reality_node();
    let ExecutionPlan::XrayOnly { xray_config } =
        TandemPlanner::plan(&vless, CoreMode::Xray, &ctx).expect("plan mixed xray")
    else {
        panic!("expected XrayOnly");
    };
    validate_xray(&xray_config);

    // Missing local .srs rule-set produces a clear config error instead of crashing sing-box.
    let mut missing_rs_ctx = ctx;
    let mut rs_rule = RoutingRule::new("RU RuleSet", RuleAction::Direct);
    rs_rule.rule_sets = vec!["geosite-ru".to_owned()];
    missing_rs_ctx.routing.rules.push(rs_rule);
    let err = TandemPlanner::plan(&hy2, CoreMode::Auto, &missing_rs_ctx)
        .expect_err("missing local .srs must return clear error");
    assert!(matches!(err, BuildError::InvalidConfig(_)));
}

#[test]
fn validates_fragment_and_noise_across_auto_tandem_singbox_and_xray() {
    let vless = sample_vless_reality_node();
    let ctx = BuildContext {
        inbound_mode: InboundMode::Tun,
        proxy_mode: ProxyMode::Rule,
        fragment: FragmentConfig {
            enabled: true,
            packets: "1-3".to_owned(),
            length: "50-100".to_owned(),
            interval: "10-20".to_owned(),
            max_split: "100-200".to_owned(),
        },
        noise: NoiseConfig {
            enabled: true,
            noise_type: "rand".to_owned(),
            packet: "10-20".to_owned(),
            delay: "10-16".to_owned(),
            apply_to: "ip".to_owned(),
        },
        ..BuildContext::default()
    };

    // 1. Auto mode engages sing-box -> xray tandem so both fragment+noise AND sing-box TUN/rules work together.
    let ExecutionPlan::Tandem {
        singbox_config,
        xray_config,
        ..
    } = TandemPlanner::plan(&vless, CoreMode::Auto, &ctx).expect("plan auto tandem frag+noise")
    else {
        panic!("expected ExecutionPlan::Tandem when fragment/noise enabled on Xray-supported node");
    };
    assert_eq!(
        xray_config["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"],
        "fragment-out"
    );
    assert_eq!(
        xray_config["outbounds"][1]["settings"]["fragment"]["maxSplit"],
        "100-200"
    );
    assert_eq!(
        xray_config["outbounds"][1]["settings"]["noises"][0]["type"],
        "rand"
    );
    validate_singbox(&singbox_config);
    validate_xray(&xray_config);

    // 2. Forced sing-box mode emits native tls.fragment and validates with sing-box.exe.
    let ExecutionPlan::SingBoxOnly {
        singbox_config: sb_only,
        ..
    } = TandemPlanner::plan(&vless, CoreMode::SingBox, &ctx).expect("plan singbox tls.fragment")
    else {
        panic!("expected SingBoxOnly");
    };
    assert_eq!(sb_only["outbounds"][0]["tls"]["fragment"], true);
    validate_singbox(&sb_only);

    // 3. Forced Xray mode emits fragment + noises and validates with xray.exe.
    let ExecutionPlan::XrayOnly {
        xray_config: xr_only,
    } = TandemPlanner::plan(&vless, CoreMode::Xray, &ctx).expect("plan xray standalone frag+noise")
    else {
        panic!("expected XrayOnly");
    };
    validate_xray(&xr_only);
}

#[test]
fn validates_wireguard_endpoint_with_real_singbox() {
    let wg = Node::new(
        "WG",
        "198.51.100.42",
        51820,
        Protocol::WireGuard {
            private_key: "cO9c7T8a5W3m9kL2pQ4rS6tU8vW0xY2zA4bC6dE8fGA=".to_owned(),
            peer_public_key: "cO9c7T8a5W3m9kL2pQ4rS6tU8vW0xY2zA4bC6dE8fGA=".to_owned(),
            pre_shared_key: None,
            local_address: vec!["172.16.0.2/32".to_owned()],
            mtu: Some(1280),
            reserved: vec![],
        },
        Transport::default(),
        Security::None,
    );
    let ctx = BuildContext::default();
    let ExecutionPlan::SingBoxOnly { singbox_config, .. } =
        TandemPlanner::plan(&wg, CoreMode::Auto, &ctx).expect("plan wireguard")
    else {
        panic!("expected SingBoxOnly for WireGuard");
    };
    assert_eq!(singbox_config["endpoints"][0]["type"], "wireguard");
    validate_singbox(&singbox_config);
    // Forced Xray mode must reject WireGuard cleanly.
    assert!(TandemPlanner::plan(&wg, CoreMode::Xray, &ctx).is_err());

    // Batched URL-delay config must place WireGuard in `endpoints[]` (not `outbounds[]`).
    let vless = sample_vless_reality_node();
    let batch_cfg = twine_core::builder::SingBoxConfigBuilder::build_url_test_batch(&[
        (15101, &wg),
        (15102, &vless),
    ])
    .expect("wireguard url test batch");
    assert_eq!(batch_cfg["endpoints"][0]["type"], "wireguard");
    validate_singbox(&batch_cfg);
}

#[test]
fn validates_xray_ipv6_doh_and_rejects_removed_allow_insecure() {
    let vless = sample_vless_reality_node();
    let mut ctx = BuildContext::default();
    ctx.dns.remote_server = "2606:4700:4700::1111".to_owned();
    ctx.dns.direct_server = "1.1.1.1".to_owned();

    let ExecutionPlan::XrayOnly { xray_config } =
        TandemPlanner::plan(&vless, CoreMode::Xray, &ctx).expect("plan xray ipv6 doh")
    else {
        panic!("expected XrayOnly");
    };
    assert_eq!(
        xray_config["dns"]["servers"][0],
        "https://[2606:4700:4700::1111]/dns-query"
    );
    validate_xray(&xray_config);

    // Xray v26.12.22 removed `allowInsecure` (EXIT=23); builder must fail early cleanly.
    let insecure_node = Node::new(
        "InsecureTLS",
        "198.51.100.55",
        443,
        Protocol::Trojan {
            password: "pw".to_owned(),
        },
        Transport::default(),
        Security::Tls(TlsConfig {
            server_name: Some("example.com".to_owned()),
            insecure: true,
            ..TlsConfig::default()
        }),
    );
    assert!(TandemPlanner::plan(&insecure_node, CoreMode::Xray, &BuildContext::default()).is_err());

    // sing-box DNS accepts full `https://` DoH URLs and hostname direct servers cleanly.
    let mut sb_ctx = BuildContext {
        inbound_mode: InboundMode::Tun,
        ..BuildContext::default()
    };
    sb_ctx.dns.remote_server = "https://dns.google/dns-query".to_owned();
    sb_ctx.dns.direct_server = "dns.quad9.net".to_owned();
    let ExecutionPlan::SingBoxOnly { singbox_config, .. } =
        TandemPlanner::plan(&vless, CoreMode::SingBox, &sb_ctx).expect("plan singbox doh url")
    else {
        panic!("expected SingBoxOnly");
    };
    validate_singbox(&singbox_config);
}

#[test]
#[allow(clippy::too_many_lines)]
fn validates_pure_tun_gvisor_ipv4_and_logical_or_rules() {
    use twine_core::model::{DnsStrategy, RuleSetFormat, RuleSetRef};

    let vless = sample_vless_reality_node();

    // 1. Pure TUN + PreferIpv4: gvisor, mtu 9000, endpoint_independent_nat, IPv4-only address,
    //    find_process: true, raw port 53 hijack-dns, AAAA NOERROR, Direct DNS mirroring in RealIP.
    let mut ru_rule = RoutingRule::new("Ru", RuleAction::Direct);
    ru_rule.domains = vec!["playerok.com".to_owned()];
    ru_rule.domain_suffixes = vec!["ya.ru".to_owned(), "music.yandex.ru".to_owned()];
    ru_rule.geosite_tags = vec!["category-ru".to_owned()];
    ru_rule.geoip_tags = vec!["ru".to_owned()];

    let mut ctx = BuildContext {
        inbound_mode: InboundMode::Tun,
        proxy_mode: ProxyMode::Rule,
        ..BuildContext::default()
    };
    ctx.dns.strategy = DnsStrategy::PreferIpv4;
    ctx.dns.tun_dns_mode = TunDnsMode::RealIp;
    ctx.routing.rules.push(ru_rule.clone());
    ctx.routing.final_action = RuleAction::Direct;

    // Create two tiny real compiled .srs rule-sets so `sing-box check` can load them.
    let tmp_dir = std::env::temp_dir().join(format!("twine-or-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).expect("create tmp dir");
    let geosite_srs = tmp_dir.join("geosite-dat-category-ru.srs");
    let geoip_srs = tmp_dir.join("geoip-dat-ru.srs");
    for (out, src) in [
        (
            &geosite_srs,
            r#"{"version":3,"rules":[{"domain_suffix":["ru"]}]}"#,
        ),
        (
            &geoip_srs,
            r#"{"version":3,"rules":[{"ip_cidr":["77.88.0.0/16"]}]}"#,
        ),
    ] {
        let mut child = Command::new(cores_dir().join("sing-box.exe"))
            .args(["rule-set", "compile", "-o"])
            .arg(out)
            .arg("stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sing-box rule-set compile");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(src.as_bytes())
            .expect("write srs json");
        let status = child.wait().expect("wait compile");
        assert!(status.success(), "compile srs failed for {}", out.display());
    }

    ctx.routing.rule_sets.push(RuleSetRef {
        tag: "geosite-dat-category-ru".to_owned(),
        format: RuleSetFormat::Srs,
        local_path: geosite_srs.clone(),
    });
    ctx.routing.rule_sets.push(RuleSetRef {
        tag: "geoip-dat-ru".to_owned(),
        format: RuleSetFormat::Srs,
        local_path: geoip_srs.clone(),
    });

    let ExecutionPlan::SingBoxOnly { singbox_config, .. } =
        TandemPlanner::plan(&vless, CoreMode::Auto, &ctx).expect("plan pure tun gvisor")
    else {
        panic!("expected SingBoxOnly");
    };

    assert_eq!(singbox_config["inbounds"][0]["stack"], "gvisor");
    assert_eq!(singbox_config["inbounds"][0]["mtu"], 9000);
    assert_eq!(
        singbox_config["inbounds"][0]["endpoint_independent_nat"],
        true
    );
    assert_eq!(
        singbox_config["inbounds"][0]["address"],
        serde_json::json!(["172.19.0.1/30"])
    );
    assert_eq!(singbox_config["route"]["find_process"], true);

    let route_rules = singbox_config["route"]["rules"]
        .as_array()
        .expect("route.rules");
    assert!(
        route_rules
            .iter()
            .any(|r| r["protocol"] == "dns" && r["action"] == "hijack-dns"),
        "missing protocol dns hijack-dns rule"
    );
    assert!(
        route_rules
            .iter()
            .any(|r| r["port"] == 53 && r["action"] == "hijack-dns"),
        "missing raw port 53 hijack-dns rule"
    );

    let logical_ru = route_rules
        .iter()
        .find(|r| r["type"] == "logical" && r["mode"] == "or" && r["outbound"] == "direct")
        .expect("expected logical OR rule for multi-matcher Ru rule");
    let sub_rules = logical_ru["rules"].as_array().expect("logical sub rules");
    assert!(sub_rules.iter().any(|r| r.get("domain").is_some()));
    assert!(sub_rules.iter().any(|r| r.get("domain_suffix").is_some()));
    assert!(sub_rules.iter().any(|r| {
        r.get("rule_set")
            == Some(&serde_json::json!([
                "geosite-dat-category-ru",
                "geoip-dat-ru"
            ]))
    }));

    let dns_rules = singbox_config["dns"]["rules"]
        .as_array()
        .expect("dns.rules");
    assert!(
        dns_rules
            .iter()
            .any(|r| r["query_type"] == serde_json::json!(["AAAA"])
                && r["action"] == "predefined"
                && r["rcode"] == "NOERROR"),
        "expected AAAA NOERROR suppression for IPv4-preferred TUN"
    );
    assert!(
        dns_rules
            .iter()
            .any(|r| r["domain"] == serde_json::json!(["playerok.com"])
                && r["server"] == "dns-direct"),
        "expected Direct rule domains mirrored to dns-direct in RealIP mode"
    );
    assert!(
        dns_rules.iter().any(
            |r| r["rule_set"] == serde_json::json!(["geosite-dat-category-ru"])
                && r["server"] == "dns-direct"
        ),
        "expected Direct rule geosite mirrored to dns-direct"
    );

    validate_singbox(&singbox_config);
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 2. PreferIpv6 keeps dual-stack TUN address and does NOT suppress AAAA.
    let mut v6_ctx = BuildContext {
        inbound_mode: InboundMode::Tun,
        proxy_mode: ProxyMode::Rule,
        ..BuildContext::default()
    };
    v6_ctx.dns.strategy = DnsStrategy::PreferIpv6;
    let ExecutionPlan::SingBoxOnly {
        singbox_config: v6_cfg,
        ..
    } = TandemPlanner::plan(&vless, CoreMode::Auto, &v6_ctx).expect("plan tun v6")
    else {
        panic!("expected SingBoxOnly");
    };
    assert_eq!(
        v6_cfg["inbounds"][0]["address"],
        serde_json::json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
    );
    assert!(
        v6_cfg["dns"]["rules"]
            .as_array()
            .expect("dns.rules")
            .iter()
            .all(|r| r.get("query_type").is_none()),
        "PreferIpv6 must not suppress AAAA queries"
    );
    validate_singbox(&v6_cfg);

    // 3. Xray splits domain + ip matchers in one RoutingRule into two separate OR rules.
    let mut xr_ctx = BuildContext::default();
    xr_ctx.routing.rules.push(ru_rule);
    let ExecutionPlan::XrayOnly { xray_config } =
        TandemPlanner::plan(&vless, CoreMode::Xray, &xr_ctx).expect("plan xray split or rule")
    else {
        panic!("expected XrayOnly");
    };
    let xr_rules = xray_config["routing"]["rules"]
        .as_array()
        .expect("xray routing.rules");
    assert!(
        xr_rules
            .iter()
            .all(|r| !(r.get("domain").is_some() && r.get("ip").is_some())),
        "Xray must split domain and ip matchers into separate OR rules"
    );
    assert!(
        xr_rules
            .iter()
            .any(|r| r.get("domain").is_some() && r["outboundTag"] == "direct")
    );
    assert!(
        xr_rules
            .iter()
            .any(|r| r["ip"] == serde_json::json!(["geoip:ru"]) && r["outboundTag"] == "direct")
    );
    validate_xray(&xray_config);
}
