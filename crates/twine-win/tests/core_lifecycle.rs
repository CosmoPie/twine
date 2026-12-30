use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use twine_core::builder::{
    BuildContext, ClashApiEndpoint, ExecutionPlan, LocalSocksEndpoint, TandemPlanner,
};
use twine_core::model::{CoreMode, Node, Protocol, RealityConfig, Security, Transport, XhttpMode};
use twine_core::runtime::{CoreRunner, CoreState};
use twine_core::telemetry::{ClashApiClient, LogRingBuffer};
use twine_win::{WinCoreRunner, reserve_free_port};

fn cores_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vendor")
        .join("cores")
}

#[tokio::test]
async fn spawns_and_stops_real_singbox_and_xray_tandem_via_job_object() {
    let logs = Arc::new(Mutex::new(LogRingBuffer::new()));
    let runner = WinCoreRunner::new(cores_dir(), Arc::clone(&logs), None);
    assert_eq!(runner.state(), CoreState::Stopped);

    let xhttp_node = Node::new(
        "Live Tandem Smoke",
        "198.51.100.10",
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
            extra: None,
        },
        Security::Reality(RealityConfig {
            server_name: "www.microsoft.com".to_owned(),
            fingerprint: "chrome".to_owned(),
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            short_id: "01234567".to_owned(),
            spider_x: None,
        }),
    );

    let mixed_port = reserve_free_port().expect("free mixed port");
    let clash_port = reserve_free_port().expect("free clash port");
    let tandem_port = reserve_free_port().expect("free tandem port");

    let ctx = BuildContext {
        mixed_port,
        clash_api: ClashApiEndpoint::with_ephemeral_secret(clash_port),
        tandem_socks: LocalSocksEndpoint::with_ephemeral_auth(tandem_port),
        xray_binary_path: Some(runner.xray_exe_path()),
        ..BuildContext::default()
    };

    let plan = TandemPlanner::plan(&xhttp_node, CoreMode::Auto, &ctx).expect("plan tandem");
    let clash_endpoint = match &plan {
        ExecutionPlan::Tandem { clash_api, .. } => clash_api.clone(),
        other => panic!("expected Tandem plan, got {other:?}"),
    };

    runner.start(&plan).expect("start tandem cores");
    assert_eq!(runner.state(), CoreState::Running);

    // Verify real sing-box Clash API is alive and authenticated.
    let api = ClashApiClient::new(clash_endpoint);
    let version = api.get_version().await.expect("Clash API /version");
    assert!(
        version.contains("1.14"),
        "expected sing-box 1.14.x version, got {version}"
    );

    // Clean stop terminates both sing-box.exe and xray.exe via Job Object.
    runner.stop().expect("stop tandem cores");
    assert_eq!(runner.state(), CoreState::Stopped);

    let log_count = logs.lock().expect("logs lock").len();
    assert!(log_count > 0, "expected logs captured in RAM ring buffer");
}

#[test]
fn compiles_ruleset_srs_from_json_source_and_validates_header() {
    let tmp = std::env::temp_dir().join(format!("twine-compile-srs-test-{}", std::process::id()));
    let out = tmp.join("geoip-dat-ru.srs");
    let src = serde_json::json!({
        "version": 3,
        "rules": [{ "ip_cidr": ["77.88.0.0/16", "2a02:6b8::/32"] }]
    });

    twine_win::compile_ruleset_srs(&cores_dir(), &src, &out).expect("compile srs");
    let bytes = std::fs::read(&out).expect("read compiled srs");
    assert!(
        bytes.len() >= 4 && &bytes[..3] == b"SRS",
        "invalid SRS header"
    );

    let cfg = serde_json::json!({
        "log": { "level": "error" },
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "rule_set": [{
                "type": "local",
                "tag": "geoip-dat-ru",
                "format": "binary",
                "path": out.to_string_lossy()
            }],
            "rules": [{
                "rule_set": ["geoip-dat-ru"],
                "action": "route",
                "outbound": "direct"
            }],
            "final": "direct"
        }
    });
    let payload = serde_json::to_string(&cfg).expect("serialize cfg");
    twine_win::validate_core_config(&cores_dir(), twine_win::CoreKind::SingBox, &payload)
        .expect("sing-box accepts compiled srs");
    let _ = std::fs::remove_dir_all(&tmp);
}
