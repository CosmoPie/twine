//! Local `.srs` and `.dat` rule-set asset manager (downloaded strictly on explicit user action).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use thiserror::Error;

use crate::model::{
    DEFAULT_ADBLOCK_SRS_URL, DEFAULT_ANTIZAPRET_SRS_URL, DEFAULT_GEOIP_DAT_URL,
    DEFAULT_GEOIP_RU_SRS_URL, DEFAULT_GEOSITE_DAT_URL, DEFAULT_GEOSITE_DISCORD_SRS_URL,
    DEFAULT_GEOSITE_PRIVATE_SRS_URL, DEFAULT_GEOSITE_RU_SRS_URL, DEFAULT_GEOSITE_YOUTUBE_SRS_URL,
    DEFAULT_ROSCOMVPN_GEOIP_DIRECT_SRS_URL, DEFAULT_ROSCOMVPN_GEOSITE_RU_SRS_URL, RuleSetFormat,
    RuleSetRef,
};
use crate::parser::fetcher::{
    read_response_bytes_bounded, resolve_and_validate_public_addrs, safe_redirect_policy,
    validate_remote_url_static,
};
use crate::runtime::RuleAssetManager;

/// Maximum downloaded rule-set database size (64 MiB).
const MAX_RULE_ASSET_BYTES: usize = 64 * 1024 * 1024;

static ASSET_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Metadata for a curated official rule-set downloadable by Twine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleAssetDescriptor {
    /// Tag referenced inside routing rules (e.g. `"geosite-category-ads-all"`).
    pub tag: &'static str,
    /// Human-readable title for the Routing UI.
    pub title: &'static str,
    /// Binary format (`Srs` for `sing-box`, `Dat` for pure `Xray`).
    pub format: RuleSetFormat,
    /// Filename stored under `<app_data_dir>/rules/`.
    pub filename: &'static str,
    /// Official download URL.
    pub url: &'static str,
}

/// Curated local rule-set catalog (all connected as `"type": "local"` in `sing-box` to prevent SSD cache writes).
pub const CURATED_RULE_ASSETS: &[RuleAssetDescriptor] = &[
    RuleAssetDescriptor {
        tag: "geosite-category-ads-all",
        title: "AdBlock (geosite-category-ads-all.srs)",
        format: RuleSetFormat::Srs,
        filename: "geosite-category-ads-all.srs",
        url: DEFAULT_ADBLOCK_SRS_URL,
    },
    RuleAssetDescriptor {
        tag: "geosite-ru",
        title: "Regional Domains (geosite-category-ru.srs)",
        format: RuleSetFormat::Srs,
        filename: "geosite-ru.srs",
        url: DEFAULT_GEOSITE_RU_SRS_URL,
    },
    RuleAssetDescriptor {
        tag: "geoip-ru",
        title: "Regional IP Ranges (geoip-ru.srs)",
        format: RuleSetFormat::Srs,
        filename: "geoip-ru.srs",
        url: DEFAULT_GEOIP_RU_SRS_URL,
    },
    RuleAssetDescriptor {
        tag: "antizapret",
        title: "AntiZapret (antizapret.srs)",
        format: RuleSetFormat::Srs,
        filename: "antizapret.srs",
        url: DEFAULT_ANTIZAPRET_SRS_URL,
    },
    RuleAssetDescriptor {
        tag: "geosite-youtube",
        title: "YouTube (geosite-youtube.srs)",
        format: RuleSetFormat::Srs,
        filename: "geosite-youtube.srs",
        url: DEFAULT_GEOSITE_YOUTUBE_SRS_URL,
    },
    RuleAssetDescriptor {
        tag: "geosite-discord",
        title: "Discord (geosite-discord.srs)",
        format: RuleSetFormat::Srs,
        filename: "geosite-discord.srs",
        url: DEFAULT_GEOSITE_DISCORD_SRS_URL,
    },
    RuleAssetDescriptor {
        tag: "roscomvpn-geoip-direct",
        title: "RoscomVPN Direct IPs (direct.srs)",
        format: RuleSetFormat::Srs,
        filename: "roscomvpn-geoip-direct.srs",
        url: DEFAULT_ROSCOMVPN_GEOIP_DIRECT_SRS_URL,
    },
    RuleAssetDescriptor {
        tag: "roscomvpn-geosite-ru",
        title: "RoscomVPN Domains (category-ru.srs)",
        format: RuleSetFormat::Srs,
        filename: "roscomvpn-geosite-ru.srs",
        url: DEFAULT_ROSCOMVPN_GEOSITE_RU_SRS_URL,
    },
    RuleAssetDescriptor {
        tag: "geosite-private",
        title: "Private Domains (geosite-private.srs)",
        format: RuleSetFormat::Srs,
        filename: "geosite-private.srs",
        url: DEFAULT_GEOSITE_PRIVATE_SRS_URL,
    },
    RuleAssetDescriptor {
        tag: "geosite-dat",
        title: "Xray geosite.dat",
        format: RuleSetFormat::Dat,
        filename: "geosite.dat",
        url: DEFAULT_GEOSITE_DAT_URL,
    },
    RuleAssetDescriptor {
        tag: "geoip-dat",
        title: "Xray geoip.dat",
        format: RuleSetFormat::Dat,
        filename: "geoip.dat",
        url: DEFAULT_GEOIP_DAT_URL,
    },
];

/// Current local status of a rule-set asset on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleAssetStatus {
    /// Rule-set tag.
    pub tag: String,
    /// Display title.
    pub title: String,
    /// Binary format (`Srs` / `Dat`).
    pub format: RuleSetFormat,
    /// Local path where the asset is stored.
    pub local_path: PathBuf,
    /// File size in bytes if downloaded, or `None` if not yet present.
    pub size_bytes: Option<u64>,
}

/// Errors returned while downloading or persisting a local rule-set database.
#[derive(Debug, Error)]
pub enum AssetError {
    /// Requested asset tag does not exist in the catalog.
    #[error("unknown rule asset tag: {0}")]
    UnknownTag(String),

    /// Custom download URL failed validation (only HTTPS URLs are accepted).
    #[error("invalid geo source URL (must start with https://): {0}")]
    InvalidUrl(String),

    /// HTTP download error (URL sanitized).
    #[error("failed to download rule asset: {0}")]
    Http(String),

    /// Downloaded payload failed integrity/format check or exceeded size cap.
    #[error("invalid rule asset payload: {0}")]
    InvalidPayload(String),

    /// Non-success HTTP response status.
    #[error("rule asset server returned HTTP {status}")]
    BadStatus {
        /// HTTP status code.
        status: u16,
    },

    /// Filesystem write error.
    #[error("rule asset I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Manages local `.srs` and `.dat` rule databases inside `<app_data_dir>/rules/`.
///
/// Never performs background writes — downloads happen exclusively on explicit user actions.
#[derive(Debug, Clone)]
pub struct LocalRuleAssetManager {
    rules_dir: PathBuf,
}

impl LocalRuleAssetManager {
    /// Creates a manager storing local rule databases under `<app_data_dir>/rules`.
    #[must_use]
    pub fn new(app_data_dir: impl AsRef<Path>) -> Self {
        Self {
            rules_dir: app_data_dir.as_ref().join("rules"),
        }
    }

    /// Returns the directory containing local `.srs` / `.dat` files.
    #[must_use]
    pub fn rules_dir(&self) -> &Path {
        &self.rules_dir
    }

    /// Returns the directory storing on-demand compiled `.srs` rule-sets derived from `.dat` files.
    #[must_use]
    pub fn compiled_rules_dir(&self) -> PathBuf {
        self.rules_dir.join("compiled")
    }

    /// Returns the target path for a compiled `.srs` rule-set identified by `compiled_tag`.
    #[must_use]
    pub fn compiled_srs_path(&self, compiled_tag: &str) -> PathBuf {
        self.compiled_rules_dir()
            .join(format!("{compiled_tag}.srs"))
    }

    /// Removes cached compiled `.srs` files whose filename starts with `prefix` (used after updating `.dat` files).
    pub fn invalidate_compiled(&self, prefix: &str) {
        let Ok(entries) = fs::read_dir(self.compiled_rules_dir()) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.starts_with(prefix)
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("srs"))
            {
                let _ = fs::remove_file(path);
            }
        }
    }

    /// Inspects local disk presence and sizes of all curated rule assets (read-only).
    #[must_use]
    pub fn list_statuses(&self) -> Vec<RuleAssetStatus> {
        CURATED_RULE_ASSETS
            .iter()
            .map(|desc| {
                let path = self.rules_dir.join(desc.filename);
                let size_bytes = fs::metadata(&path)
                    .ok()
                    .filter(fs::Metadata::is_file)
                    .map(|m| m.len());
                RuleAssetStatus {
                    tag: desc.tag.to_owned(),
                    title: desc.title.to_owned(),
                    format: desc.format,
                    local_path: path,
                    size_bytes,
                }
            })
            .collect()
    }

    /// Returns [`RuleSetRef`] entries for all currently installed local `.srs` / `.dat` files
    /// (including on-demand compiled `.srs` rule-sets stored under `rules/compiled/`).
    #[must_use]
    pub fn installed_refs(&self) -> Vec<RuleSetRef> {
        let mut refs: Vec<RuleSetRef> = self
            .list_statuses()
            .into_iter()
            .filter(|s| s.size_bytes.is_some())
            .map(|s| RuleSetRef {
                tag: s.tag,
                format: s.format,
                local_path: s.local_path,
            })
            .collect();

        if let Ok(entries) = fs::read_dir(self.compiled_rules_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("srs"))
                    && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                    && !stem.is_empty()
                    && !refs.iter().any(|r| r.tag == stem)
                {
                    refs.push(RuleSetRef {
                        tag: stem.to_owned(),
                        format: RuleSetFormat::Srs,
                        local_path: path,
                    });
                }
            }
        }

        refs
    }

    /// Explicitly downloads and atomically saves the rule-set identified by `tag`.
    pub async fn download(&self, tag: &str) -> Result<RuleSetRef, AssetError> {
        self.download_with_url(tag, None).await
    }

    /// Explicitly downloads and atomically saves the rule-set identified by `tag`,
    /// using an optional custom HTTPS URL (e.g. from the active routing profile's GitHub links).
    pub async fn download_with_url(
        &self,
        tag: &str,
        custom_url: Option<&str>,
    ) -> Result<RuleSetRef, AssetError> {
        let desc = CURATED_RULE_ASSETS
            .iter()
            .find(|d| d.tag == tag)
            .ok_or_else(|| AssetError::UnknownTag(tag.to_owned()))?;

        let raw_url = custom_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(desc.url);
        let parsed_url =
            validate_remote_url_static(raw_url, true).map_err(AssetError::InvalidUrl)?;
        let (host, pinned_addrs) = resolve_and_validate_public_addrs(&parsed_url)
            .await
            .map_err(AssetError::InvalidUrl)?;

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .user_agent("Twine/0.1.0")
            .redirect(safe_redirect_policy(true))
            .resolve_to_addrs(&host, &pinned_addrs)
            .build()
            .map_err(|e| AssetError::Http(e.without_url().to_string()))?;

        let response = client
            .get(parsed_url.as_str())
            .send()
            .await
            .map_err(|e| AssetError::Http(e.without_url().to_string()))?;
        if !response.status().is_success() {
            return Err(AssetError::BadStatus {
                status: response.status().as_u16(),
            });
        }
        let bytes = match read_response_bytes_bounded(response, MAX_RULE_ASSET_BYTES).await {
            Ok(b) => b,
            Err(Ok(err)) => return Err(AssetError::Http(err.without_url().to_string())),
            Err(Err(limit)) => {
                return Err(AssetError::InvalidPayload(format!(
                    "response exceeded maximum allowed size ({limit} bytes)"
                )));
            }
        };

        // Guard against captive portals / HTML error pages overwriting valid rule databases.
        if bytes.is_empty() {
            return Err(AssetError::InvalidPayload(
                "downloaded rule database is empty".to_owned(),
            ));
        }
        if desc.format == RuleSetFormat::Srs
            && (bytes.len() < 4 || &bytes[..3] != b"SRS" || !(1..=5).contains(&bytes[3]))
        {
            return Err(AssetError::InvalidPayload(
                "downloaded file is not a valid sing-box binary .srs rule-set".to_owned(),
            ));
        }

        fs::create_dir_all(&self.rules_dir)?;
        let target = self.rules_dir.join(desc.filename);
        let seq = ASSET_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = self.rules_dir.join(format!(
            "{}.{}.{seq}.tmp",
            desc.filename,
            std::process::id()
        ));
        let write_res: std::io::Result<()> = (|| {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            // Atomic replacement on NTFS/POSIX without deleting the previous file first.
            fs::rename(&tmp, &target)?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(AssetError::Io(err));
        }

        // Invalidate compiled `.srs` caches derived from the old `.dat` archive.
        if desc.tag == "geosite-dat" {
            self.invalidate_compiled("geosite-dat-");
        } else if desc.tag == "geoip-dat" {
            self.invalidate_compiled("geoip-dat-");
        }

        Ok(RuleSetRef {
            tag: desc.tag.to_owned(),
            format: desc.format,
            local_path: target,
        })
    }
}

impl RuleAssetManager for LocalRuleAssetManager {
    fn local_path_for(&self, tag: &str) -> Option<PathBuf> {
        let desc = CURATED_RULE_ASSETS.iter().find(|d| d.tag == tag)?;
        let path = self.rules_dir.join(desc.filename);
        path.is_file().then_some(path)
    }
}
