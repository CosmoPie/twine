use twine_core::model::{
    AppSettings, CoreMode, GeoSources, ProxyMode, RoutingProfile, Subscription, SubscriptionMeta,
};
use twine_core::storage::{AssetError, ConfigStore, JsonFileStore, LocalRuleAssetManager};
use twine_core::telemetry::{LogRingBuffer, LogSource, TrafficHistory, TrafficSample};
use uuid::Uuid;

#[test]
fn log_ring_buffer_enforces_line_and_byte_limits_safely() {
    let mut buf = LogRingBuffer::with_limits(3, 64);
    buf.push(LogSource::SingBox, "line 1\r\n");
    buf.push(LogSource::Xray, "line 2\n");
    buf.push(LogSource::App, "line 3");
    buf.push(LogSource::SingBox, "line 4");

    assert_eq!(buf.len(), 3);
    let msgs: Vec<&str> = buf.iter().map(|e| e.message.as_str()).collect();
    assert_eq!(msgs, vec!["line 2", "line 3", "line 4"]);

    // Multi-byte UTF-8 line larger than byte budget truncates cleanly without panic.
    let long_cyrillic = "Привет ".repeat(30);
    buf.push(LogSource::App, long_cyrillic);
    assert!(buf.bytes_used() <= 64);
    assert_eq!(buf.len(), 1);
}

#[test]
fn traffic_history_tracks_window_and_totals() {
    let mut history = TrafficHistory::with_capacity(2);
    history.push(TrafficSample {
        up_bytes_per_sec: 100,
        down_bytes_per_sec: 500,
    });
    history.push(TrafficSample {
        up_bytes_per_sec: 200,
        down_bytes_per_sec: 700,
    });
    history.push(TrafficSample {
        up_bytes_per_sec: 300,
        down_bytes_per_sec: 900,
    });

    assert_eq!(history.len(), 2);
    assert_eq!(history.total_up_bytes(), 600);
    assert_eq!(history.total_down_bytes(), 2100);
}

#[test]
fn json_file_store_round_trips_atomically() {
    let dir = std::env::temp_dir().join(format!("twine-store-test-{}", Uuid::new_v4()));
    let store = JsonFileStore::new(&dir);

    // Defaults when files do not exist yet.
    assert_eq!(
        store.load_settings().expect("default settings"),
        AppSettings::default()
    );
    assert_eq!(store.load_subscriptions().expect("default subs").len(), 0);
    assert_eq!(
        store
            .load_routing_profiles()
            .expect("default routing")
            .len(),
        1
    );

    let settings = AppSettings {
        core_mode: CoreMode::Auto,
        proxy_mode: ProxyMode::Global,
        mixed_port: 3080,
        ..AppSettings::default()
    };
    store.save_settings(&settings).expect("save settings");
    assert_eq!(store.load_settings().expect("reload settings"), settings);

    let sub = Subscription::new(
        Uuid::new_v4(),
        "My Provider".to_owned(),
        Some("https://example.com/sub".to_owned()),
        SubscriptionMeta::default(),
        Vec::new(),
        Some(1_700_000_000),
    );
    store
        .save_subscriptions(std::slice::from_ref(&sub))
        .expect("save subs");
    assert_eq!(store.load_subscriptions().expect("reload subs"), vec![sub]);

    let profile = RoutingProfile::default();
    store
        .save_routing_profiles(std::slice::from_ref(&profile))
        .expect("save routing");
    assert_eq!(
        store.load_routing_profiles().expect("reload routing"),
        vec![profile]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn routing_profile_geo_sources_round_trip_and_validate_https() {
    let profile = RoutingProfile {
        name: "RU Split".to_owned(),
        geo_sources: GeoSources {
            geosite_ru_srs_url: Some(
                "https://raw.githubusercontent.com/example/geo/main/geosite-ru.srs".to_owned(),
            ),
            geoip_dat_url: Some(
                "https://github.com/example/geo/releases/latest/download/geoip.dat".to_owned(),
            ),
            ..GeoSources::default()
        },
        ..RoutingProfile::default()
    };

    assert_eq!(profile.geo_sources.custom_count(), 2);
    assert_eq!(
        profile.geo_sources.url_for("geosite-ru"),
        Some("https://raw.githubusercontent.com/example/geo/main/geosite-ru.srs")
    );
    assert_eq!(profile.geo_sources.url_for("geoip-ru"), None);

    let json = serde_json::to_string(&profile).expect("serialize profile");
    let decoded: RoutingProfile = serde_json::from_str(&json).expect("deserialize profile");
    assert_eq!(decoded, profile);

    // Backward compatibility: older JSON without `geo_sources` fills recommended GitHub defaults.
    let legacy = format!(
        r#"{{"id":"{}","name":"Legacy","rules":[],"rule_sets":[],"presets":["bypass_lan"],"final_action":"proxy"}}"#,
        Uuid::new_v4()
    );
    let legacy_decoded: RoutingProfile = serde_json::from_str(&legacy).expect("legacy profile");
    assert_eq!(legacy_decoded.geo_sources.custom_count(), 0);
    assert!(
        legacy_decoded
            .geo_sources
            .effective_url_for("geosite-ru")
            .is_some_and(|u| u.starts_with("https://raw.githubusercontent.com/"))
    );

    // Non-HTTPS custom URLs are rejected before any network request.
    let dir = std::env::temp_dir().join(format!("twine-asset-test-{}", Uuid::new_v4()));
    let manager = LocalRuleAssetManager::new(&dir);
    let err = manager
        .download_with_url("geosite-ru", Some("http://insecure.example/geosite-ru.srs"))
        .await
        .expect_err("must reject non-HTTPS URL");
    assert!(matches!(err, AssetError::InvalidUrl(_)));
    let _ = std::fs::remove_dir_all(&dir);
}
