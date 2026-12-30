//! Lightweight `SemVer` update checker against GitHub Releases API (no silent downloads).

use std::time::Duration;

use serde::Deserialize;
use url::Url;

use crate::parser::fetcher::{read_response_bytes_bounded, safe_redirect_policy};

const MAX_UPDATER_JSON_BYTES: usize = 512 * 1024;

/// Latest release information returned by GitHub Releases API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCheckResult {
    /// Latest tag name (e.g. `"v0.2.0"`).
    pub latest_version: String,
    /// Validated GitHub release HTML URL (`https://github.com/<repo>/releases/...`).
    pub release_url: String,
    /// `true` if `latest_version` is strictly newer than the running binary version.
    pub update_available: bool,
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    html_url: String,
}

/// Parses a `vX.Y.Z` / `X.Y.Z` version string into `(major, minor, patch)`.
#[must_use]
pub fn parse_semver(raw: &str) -> Option<(u32, u32, u32)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split('-').next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn is_valid_github_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn validate_release_html_url(repo: &str, raw_url: &str) -> Result<String, String> {
    let parsed = Url::parse(raw_url.trim()).map_err(|_| "Invalid release URL".to_owned())?;
    let expected_prefix = format!("/{}/releases/", repo.to_ascii_lowercase());
    let host_ok = parsed
        .host_str()
        .is_some_and(|h| h.eq_ignore_ascii_case("github.com"));
    let path_ok = parsed
        .path()
        .to_ascii_lowercase()
        .starts_with(&expected_prefix);
    if parsed.scheme() != "https" || !host_ok || !path_ok {
        return Err("Unexpected release URL host or path".to_owned());
    }
    Ok(parsed.into())
}

/// Checks `https://api.github.com/repos/<repo>/releases/latest` and compares against `current_version`.
pub async fn check_for_updates(
    repo: &str,
    current_version: &str,
) -> Result<UpdateCheckResult, String> {
    let repo = repo.trim();
    if !is_valid_github_repo(repo) {
        return Err("Invalid GitHub repository identifier".to_owned());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("Twine-Updater/0.2.0")
        .redirect(safe_redirect_policy(true))
        .build()
        .map_err(|err| format!("HTTP client error: {}", err.without_url()))?;
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|err| format!("Update check failed: {}", err.without_url()))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub API returned {}", resp.status()));
    }
    let raw_bytes = match read_response_bytes_bounded(resp, MAX_UPDATER_JSON_BYTES).await {
        Ok(b) => b,
        Err(Ok(err)) => return Err(format!("Update read failed: {}", err.without_url())),
        Err(Err(_)) => return Err("GitHub release response exceeded size limit".to_owned()),
    };
    let rel: GhRelease =
        serde_json::from_slice(&raw_bytes).map_err(|err| format!("Invalid release JSON: {err}"))?;
    let safe_url = validate_release_html_url(repo, &rel.html_url)?;
    let newer = match (parse_semver(current_version), parse_semver(&rel.tag_name)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    };
    Ok(UpdateCheckResult {
        latest_version: rel.tag_name,
        release_url: safe_url,
        update_available: newer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_prefixes_and_prereleases() {
        assert_eq!(parse_semver("v0.2.1"), Some((0, 2, 1)));
        assert_eq!(parse_semver("0.1.0-beta.1"), Some((0, 1, 0)));
        assert!(parse_semver("v0.2.0") > parse_semver("0.1.9"));
        assert_eq!(parse_semver("v0.1.0"), parse_semver("0.1.0"));
    }

    #[test]
    fn release_url_validation_rejects_non_github_or_non_https_urls() {
        assert!(
            validate_release_html_url(
                "CosmoPie/twine",
                "https://github.com/CosmoPie/twine/releases/tag/v0.2.0"
            )
            .is_ok()
        );
        assert!(validate_release_html_url("CosmoPie/twine", "file:///C:/evil.exe").is_err());
        assert!(
            validate_release_html_url("CosmoPie/twine", "https://evil.example/releases/v1")
                .is_err()
        );
        assert!(!is_valid_github_repo("<GITHUB_OWNER>/<REPO_NAME>"));
        assert!(is_valid_github_repo("CosmoPie/twine"));
    }
}
