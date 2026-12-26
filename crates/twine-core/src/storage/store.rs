//! Atomic JSON file persistence invoked strictly on explicit user actions.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::StoreError;
use crate::model::{AppSettings, RoutingProfile, Subscription};

static STORE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Storage abstraction for user settings, subscriptions, and routing profiles.
///
/// Implementations must ONLY write to disk when explicitly called by user actions
/// (save settings, import/refresh subscription, save routing rules).
pub trait ConfigStore: Send + Sync {
    /// Loads application settings, returning defaults if not yet saved.
    fn load_settings(&self) -> Result<AppSettings, StoreError>;

    /// Atomically persists application settings.
    fn save_settings(&self, settings: &AppSettings) -> Result<(), StoreError>;

    /// Loads saved subscriptions (empty list if none saved yet).
    fn load_subscriptions(&self) -> Result<Vec<Subscription>, StoreError>;

    /// Atomically persists subscriptions.
    fn save_subscriptions(&self, subscriptions: &[Subscription]) -> Result<(), StoreError>;

    /// Loads saved routing profiles (single default profile if none saved yet).
    fn load_routing_profiles(&self) -> Result<Vec<RoutingProfile>, StoreError>;

    /// Atomically persists routing profiles.
    fn save_routing_profiles(&self, profiles: &[RoutingProfile]) -> Result<(), StoreError>;
}

/// Directory-backed JSON implementation of [`ConfigStore`] using atomic temp-file replacement.
#[derive(Debug, Clone)]
pub struct JsonFileStore {
    root_dir: PathBuf,
}

impl JsonFileStore {
    /// Creates a new [`JsonFileStore`] rooted at `root_dir`.
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
        }
    }

    /// Returns the base directory where JSON files are stored.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn read_json_or_default<T>(
        &self,
        filename: &str,
        default_fn: impl FnOnce() -> T,
    ) -> Result<T, StoreError>
    where
        T: DeserializeOwned,
    {
        let path = self.root_dir.join(filename);
        if !path.exists() {
            return Ok(default_fn());
        }
        let content = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&content)?)
    }

    fn write_json_atomic<T: Serialize + ?Sized>(
        &self,
        filename: &str,
        value: &T,
    ) -> Result<(), StoreError> {
        fs::create_dir_all(&self.root_dir)?;
        let target = self.root_dir.join(filename);
        let seq = STORE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .root_dir
            .join(format!("{filename}.{}.{seq}.tmp", std::process::id()));

        let payload = serde_json::to_vec_pretty(value)?;
        let write_res: std::io::Result<()> = (|| {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(&payload)?;
            file.sync_all()?;
            drop(file);
            // Atomic in-place replacement (on Windows std::fs::rename uses ReplaceIfExists = TRUE)
            // so a crash or AV lock never leaves `target` deleted.
            fs::rename(&tmp, &target)?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(StoreError::Io(err));
        }
        Ok(())
    }
}

impl ConfigStore for JsonFileStore {
    fn load_settings(&self) -> Result<AppSettings, StoreError> {
        self.read_json_or_default("settings.json", AppSettings::default)
    }

    fn save_settings(&self, settings: &AppSettings) -> Result<(), StoreError> {
        self.write_json_atomic("settings.json", settings)
    }

    fn load_subscriptions(&self) -> Result<Vec<Subscription>, StoreError> {
        self.read_json_or_default("subscriptions.json", Vec::new)
    }

    fn save_subscriptions(&self, subscriptions: &[Subscription]) -> Result<(), StoreError> {
        self.write_json_atomic("subscriptions.json", subscriptions)
    }

    fn load_routing_profiles(&self) -> Result<Vec<RoutingProfile>, StoreError> {
        self.read_json_or_default("routing.json", || vec![RoutingProfile::default()])
    }

    fn save_routing_profiles(&self, profiles: &[RoutingProfile]) -> Result<(), StoreError> {
        self.write_json_atomic("routing.json", profiles)
    }
}
