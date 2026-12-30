//! Explicit-action persistent configuration storage and local rule-set manager (zero background SSD writes).

pub mod assets;
pub mod backup;
pub mod geo_dat;
pub mod store;
pub mod updater;

pub use assets::{
    AssetError, CURATED_RULE_ASSETS, LocalRuleAssetManager, RuleAssetDescriptor, RuleAssetStatus,
};
pub use backup::{TwineBackupV1, TwineSettingsExportV1};
pub use geo_dat::{
    GeoSiteRules, GeoTagSummary, extract_geoip_tag, extract_geosite_tag, geoip_to_srs_source_json,
    geosite_to_srs_source_json, list_geoip_tags, list_geosite_tags,
};
pub use store::{ConfigStore, JsonFileStore};
pub use updater::{UpdateCheckResult, check_for_updates, parse_semver};
