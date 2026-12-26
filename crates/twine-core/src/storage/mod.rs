//! Explicit-action persistent configuration storage and local rule-set manager (zero background SSD writes).

pub mod assets;
pub mod backup;
pub mod store;
pub mod updater;

pub use assets::{
    AssetError, CURATED_RULE_ASSETS, LocalRuleAssetManager, RuleAssetDescriptor, RuleAssetStatus,
};
pub use backup::{TwineBackupV1, TwineSettingsExportV1};
pub use store::{ConfigStore, JsonFileStore};
pub use updater::{UpdateCheckResult, check_for_updates, parse_semver};
