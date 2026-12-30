use std::io::Cursor;

use serde_json::json;
use twine_core::builder::{ClashApiEndpoint, LocalSocksEndpoint};
use twine_ipc::{
    PolicyError, ServiceRequest, ServiceStartPlan, read_frame, validate_plan_security,
    verify_file_sha256, write_frame,
};

#[test]
fn rejects_disk_writes_and_non_loopback_binds() {
    let bad_cache = ServiceStartPlan::SingBoxOnly {
        singbox_config: json!({
            "experimental": {
                "cache_file": { "enabled": true, "path": "C:\\Windows\\Temp\\cache.db" }
            }
        }),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(matches!(
        validate_plan_security(&bad_cache),
        Err(PolicyError::ForbiddenDiskWrite("experimental.cache_file"))
    ));

    let bad_log_output = ServiceStartPlan::SingBoxOnly {
        singbox_config: json!({
            "log": { "level": "info", "output": "C:\\Windows\\System32\\pwn.log" }
        }),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(matches!(
        validate_plan_security(&bad_log_output),
        Err(PolicyError::ForbiddenDiskWrite("log.output"))
    ));

    let bad_clash_bind = ServiceStartPlan::SingBoxOnly {
        singbox_config: json!({
            "experimental": { "clash_api": { "external_controller": "0.0.0.0:9090" } }
        }),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(matches!(
        validate_plan_security(&bad_clash_bind),
        Err(PolicyError::NonLoopbackBind(_))
    ));

    let bad_xray_log = ServiceStartPlan::Tandem {
        singbox_config: json!({ "log": { "level": "info" } }),
        xray_config: json!({
            "log": { "error": "C:\\temp\\xray.log" },
            "inbounds": [{ "listen": "127.0.0.1", "port": 10808 }]
        }),
        tandem_socks: LocalSocksEndpoint::with_ephemeral_auth(10808),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(matches!(
        validate_plan_security(&bad_xray_log),
        Err(PolicyError::ForbiddenDiskWrite("log.error"))
    ));

    let bad_xray_listen = ServiceStartPlan::XrayOnly {
        xray_config: json!({
            "inbounds": [{ "listen": "0.0.0.0", "port": 2080, "protocol": "socks" }]
        }),
    };
    assert!(matches!(
        validate_plan_security(&bad_xray_listen),
        Err(PolicyError::NonLoopbackBind(_))
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn rejects_case_insensitive_bypasses_unc_paths_and_privileged_escapes() {
    let secret = "0123456789abcdef01234567";

    // 1. Go case-insensitive key bypass ("Log": {"Output": ...})
    let case_bypass = ServiceStartPlan::SingBoxOnly {
        singbox_config: json!({
            "Log": { "Output": "C:\\Windows\\System32\\evil.log" }
        }),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(matches!(
        validate_plan_security(&case_bypass),
        Err(PolicyError::ForbiddenDiskWrite("log.output"))
    ));

    // 2. Case-folded duplicate keys shadowing
    let dup_keys = ServiceStartPlan::SingBoxOnly {
        singbox_config: json!({
            "log": { "level": "info" },
            "LOG": { "output": "C:\\temp\\x.log" }
        }),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(matches!(
        validate_plan_security(&dup_keys),
        Err(PolicyError::UnsafeConfig(_))
    ));

    // 3. Disallowed sing-box top-level key (`services`) and `tailscale` endpoint
    let bad_services = ServiceStartPlan::SingBoxOnly {
        singbox_config: json!({ "services": [{ "type": "derp" }] }),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(matches!(
        validate_plan_security(&bad_services),
        Err(PolicyError::UnsafeConfig(_))
    ));

    let bad_endpoint = ServiceStartPlan::SingBoxOnly {
        singbox_config: json!({
            "endpoints": [{ "type": "tailscale", "state_directory": "C:\\temp\\ts" }]
        }),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(validate_plan_security(&bad_endpoint).is_err());

    // 4. sing-box non-loopback mixed inbound & privileged port
    let bad_sb_inbound = ServiceStartPlan::SingBoxOnly {
        singbox_config: json!({
            "inbounds": [{ "type": "mixed", "listen": "0.0.0.0", "listen_port": 2080 }]
        }),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(matches!(
        validate_plan_security(&bad_sb_inbound),
        Err(PolicyError::NonLoopbackBind(_))
    ));

    // 5. Missing/weak clash_api secret & wildcard CORS
    let weak_secret = ServiceStartPlan::SingBoxOnly {
        singbox_config: json!({
            "experimental": {
                "clash_api": { "external_controller": "127.0.0.1:9090", "secret": "short" }
            }
        }),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(matches!(
        validate_plan_security(&weak_secret),
        Err(PolicyError::UnsafeConfig(_))
    ));

    let wildcard_cors = ServiceStartPlan::SingBoxOnly {
        singbox_config: json!({
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:9090",
                    "secret": secret,
                    "access_control_allow_origin": ["*"]
                }
            }
        }),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(matches!(
        validate_plan_security(&wildcard_cors),
        Err(PolicyError::UnsafeConfig(_))
    ));

    // 6. UNC path & NTFS ADS in local rule_set (Net-NTLM leak prevention)
    let unc_ruleset = ServiceStartPlan::SingBoxOnly {
        singbox_config: json!({
            "route": {
                "rule_set": [{ "type": "local", "path": "\\\\attacker.invalid\\share\\evil.srs" }]
            }
        }),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(matches!(
        validate_plan_security(&unc_ruleset),
        Err(PolicyError::UnsafeRuleSet(_))
    ));

    let ads_ruleset = ServiceStartPlan::SingBoxOnly {
        singbox_config: json!({
            "route": {
                "rule_set": [{ "type": "local", "path": "C:\\rules\\x.srs:stream" }]
            }
        }),
        clash_api: ClashApiEndpoint::with_ephemeral_secret(9090),
    };
    assert!(matches!(
        validate_plan_security(&ads_ruleset),
        Err(PolicyError::UnsafeRuleSet(_))
    ));

    // 7. Xray `reverse`, `api`, `dokodemo-door`, `ext:` UNC path, `certificateFile`
    for bad_xray in [
        json!({ "reverse": { "bridges": [] } }),
        json!({ "api": { "tag": "api" } }),
        json!({ "inbounds": [{ "listen": "127.0.0.1", "port": 10808, "protocol": "dokodemo-door" }] }),
        json!({ "routing": { "rules": [{ "domain": ["ext:\\\\attacker\\share\\geo.dat:cn"] }] } }),
        json!({ "outbounds": [{ "streamSettings": { "tlsSettings": { "certificates": [{ "certificateFile": "C:\\secret.pem" }] } } }] }),
    ] {
        let plan = ServiceStartPlan::XrayOnly {
            xray_config: bad_xray,
        };
        assert!(validate_plan_security(&plan).is_err());
    }
}

#[test]
fn open_and_verify_sha256_lock_allows_execution_of_real_binary() {
    let cores = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vendor")
        .join("cores");
    let sb = cores.join("sing-box.exe");
    let _lock = twine_ipc::open_and_verify_sha256(&sb, twine_ipc::SING_BOX_EXE_SHA256)
        .expect("read-only share lock succeeds");
    // Verify Windows can still execute `sing-box.exe` while our TOCTOU lock is held.
    let status = std::process::Command::new(&sb)
        .arg("version")
        .status()
        .expect("spawn sing-box.exe under share lock");
    assert!(status.success());
}

#[test]
fn verifies_real_pinned_core_sha256_and_ipc_framing() {
    let cores = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vendor")
        .join("cores");
    verify_file_sha256(&cores.join("sing-box.exe"), twine_ipc::SING_BOX_EXE_SHA256)
        .expect("pinned sing-box.exe SHA-256 matches");
    verify_file_sha256(&cores.join("xray.exe"), twine_ipc::XRAY_EXE_SHA256)
        .expect("pinned xray.exe SHA-256 matches");

    // Round-trip IPC framing check
    let mut wire = Vec::new();
    let req = ServiceRequest::DrainLogs { since_seq: 42 };
    write_frame(&mut wire, &req).expect("write frame");
    let decoded: ServiceRequest = read_frame(&mut Cursor::new(&wire)).expect("read frame");
    assert!(matches!(
        decoded,
        ServiceRequest::DrainLogs { since_seq: 42 }
    ));

    // Legacy Pong without `protocol_version` defaults to 0 so GUI triggers seamless auto-upgrade.
    let legacy_json =
        r#"{"status":"pong","version":"0.1.0","running":false,"xray_exe_path":"C:\\xray.exe"}"#;
    let legacy_resp: twine_ipc::ServiceResponse =
        serde_json::from_str(legacy_json).expect("legacy pong deserializes");
    assert!(matches!(
        legacy_resp,
        twine_ipc::ServiceResponse::Pong {
            protocol_version: 0,
            running: false,
            ..
        }
    ));
}

#[test]
fn real_planner_outputs_across_modes_pass_service_security_policy() {
    use twine_core::builder::{BuildContext, TandemPlanner};
    use twine_core::model::{
        CoreMode, InboundMode, Node, Protocol, ProxyMode, Security, TlsConfig, Transport,
        TunDnsMode, XhttpMode,
    };

    let vless = Node::new(
        "VLESS",
        "198.51.100.10",
        443,
        Protocol::Vless {
            uuid: "00000000-0000-0000-0000-000000000001".to_owned(),
            flow: None,
            encryption: Some("none".to_owned()),
        },
        Transport::default(),
        Security::Tls(TlsConfig {
            server_name: Some("vless.example.com".to_owned()),
            ..TlsConfig::default()
        }),
    );
    let xhttp = Node::new(
        "XHTTP",
        "198.51.100.11",
        443,
        Protocol::Vless {
            uuid: "00000000-0000-0000-0000-000000000002".to_owned(),
            flow: None,
            encryption: Some("none".to_owned()),
        },
        Transport::Xhttp {
            path: "/xh".to_owned(),
            host: Some("xh.example.com".to_owned()),
            mode: XhttpMode::Auto,
            extra: None,
        },
        Security::Tls(TlsConfig {
            server_name: Some("xh.example.com".to_owned()),
            ..TlsConfig::default()
        }),
    );
    let wg = Node::new(
        "WG",
        "198.51.100.12",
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

    for inbound_mode in [InboundMode::Tun, InboundMode::Mixed] {
        for proxy_mode in [ProxyMode::Rule, ProxyMode::Global, ProxyMode::Direct] {
            for tun_dns in [TunDnsMode::RealIp, TunDnsMode::FakeIp] {
                let mut ctx = BuildContext {
                    inbound_mode,
                    proxy_mode,
                    ..BuildContext::default()
                };
                ctx.dns.tun_dns_mode = tun_dns;
                for node in [&vless, &xhttp, &wg] {
                    let plan = TandemPlanner::plan(node, CoreMode::Auto, &ctx)
                        .expect("compile plan for service");
                    let wire = ServiceStartPlan::from(&plan);
                    validate_plan_security(&wire).expect("legitimate plan must pass policy");
                }
            }
        }
    }
}

#[test]
fn gvisor_tun_logical_or_and_compiled_srs_pass_service_security_policy() {
    use twine_core::builder::{BuildContext, TandemPlanner};
    use twine_core::model::{
        CoreMode, InboundMode, Node, Protocol, ProxyMode, RoutingRule, RuleAction, RuleSetFormat,
        RuleSetRef, Security, TlsConfig, Transport,
    };

    let vless = Node::new(
        "VLESS",
        "198.51.100.10",
        443,
        Protocol::Vless {
            uuid: "00000000-0000-0000-0000-000000000001".to_owned(),
            flow: None,
            encryption: Some("none".to_owned()),
        },
        Transport::default(),
        Security::Tls(TlsConfig {
            server_name: Some("vless.example.com".to_owned()),
            ..TlsConfig::default()
        }),
    );

    let mut rule = RoutingRule::new("Ru", RuleAction::Direct);
    rule.domains = vec!["playerok.com".to_owned()];
    rule.domain_suffixes = vec!["ya.ru".to_owned()];
    rule.geosite_tags = vec!["category-ru".to_owned()];
    rule.geoip_tags = vec!["ru".to_owned()];

    let mut ctx = BuildContext {
        inbound_mode: InboundMode::Tun,
        proxy_mode: ProxyMode::Rule,
        ..BuildContext::default()
    };
    ctx.routing.rules.push(rule);
    ctx.routing.rule_sets.push(RuleSetRef {
        tag: "geosite-dat-category-ru".to_owned(),
        format: RuleSetFormat::Srs,
        local_path: std::path::PathBuf::from(
            r"C:\Users\Test\AppData\Local\Twine\rules\compiled\geosite-dat-category-ru.srs",
        ),
    });
    ctx.routing.rule_sets.push(RuleSetRef {
        tag: "geoip-dat-ru".to_owned(),
        format: RuleSetFormat::Srs,
        local_path: std::path::PathBuf::from(
            r"C:\Users\Test\AppData\Local\Twine\rules\compiled\geoip-dat-ru.srs",
        ),
    });

    let plan = TandemPlanner::plan(&vless, CoreMode::Auto, &ctx).expect("compile gvisor plan");
    let wire = ServiceStartPlan::from(&plan);
    validate_plan_security(&wire)
        .expect("gvisor TUN + logical OR + compiled .srs must pass policy");
}
