//! Async HTTP subscription fetcher parsing both body nodes and provider HTTP headers.
//!
//! Hardened against SSRF (blocks loopback/private/link-local/metadata IPs before connect and on
//! redirects, pins resolved IPs), HTTPS→HTTP downgrades, gzip-bomb/OOM responses (4 MiB cap),
//! and secret subscription URL leakage inside error messages (`err.without_url()`).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use thiserror::Error;
use url::Url;
use uuid::Uuid;

use crate::error::ParseError;
use crate::model::Subscription;
use crate::{SING_BOX_VERSION, XRAY_CORE_VERSION};

use super::{
    decode_base64_utf8, merge_subscription_meta, parse_subscription,
    parse_subscription_body_comments, parse_subscription_headers, split_info_nodes,
};

/// Maximum subscription HTTP payload size (4 MiB) to prevent OOM / gzip-bomb `DoS`.
pub const MAX_SUBSCRIPTION_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of HTTP redirects allowed for subscription/asset fetches.
const MAX_REDIRECTS: usize = 5;

/// Errors returned while fetching and parsing a remote HTTP subscription.
#[derive(Debug, Error)]
pub enum FetchError {
    /// Subscription URL is malformed, uses a forbidden scheme, or resolves to a private/loopback IP.
    #[error("blocked or invalid subscription URL: {0}")]
    InvalidUrl(String),

    /// HTTP client or network failure (sanitized — never includes the secret subscription URL).
    #[error("failed to fetch subscription: {0}")]
    Http(String),

    /// Remote server returned a non-success HTTP status.
    #[error("subscription server returned HTTP {status}")]
    BadStatus {
        /// HTTP status code.
        status: u16,
    },

    /// Subscription payload exceeded the safety size limit.
    #[error("subscription response exceeded maximum allowed size ({max_bytes} bytes)")]
    ResponseTooLarge {
        /// Maximum allowed bytes.
        max_bytes: usize,
    },

    /// Subscription payload could not be parsed.
    #[error(transparent)]
    Parse(#[from] ParseError),
}

impl From<reqwest::Error> for FetchError {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(err.without_url().to_string())
    }
}

/// Returns `true` if `ip` is loopback, private LAN, link-local / cloud metadata, unspecified,
/// or multicast — and therefore must be blocked from outbound subscription/asset SSRF.
#[must_use]
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                // CGNAT 100.64.0.0/10 and benchmark 198.18.0.0/15 (FakeIP range)
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
                || (v4.octets()[0] == 198 && (v4.octets()[1] & 0xFE) == 18)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_non_public_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xFE00) == 0xFC00 // ULA fc00::/7
                || (seg0 & 0xFFC0) == 0xFE80 // Link-local fe80::/10
        }
    }
}

/// Validates a remote URL for SSRF safety (scheme + host + optional IP literal check).
pub(crate) fn validate_remote_url_static(raw: &str, require_https: bool) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim()).map_err(|_| "malformed URL".to_owned())?;
    let scheme = parsed.scheme();
    if require_https {
        if scheme != "https" {
            return Err("only https:// URLs are allowed".to_owned());
        }
    } else if scheme != "https" && scheme != "http" {
        return Err(format!("unsupported URL scheme '{scheme}'"));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| "URL is missing a host".to_owned())?;
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.rsplit('.').next() == Some("local")
        || host_lower.ends_with(".internal")
    {
        return Err("loopback/local hostnames are blocked".to_owned());
    }
    let bare = host_lower.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>()
        && is_non_public_ip(ip)
    {
        return Err("private or loopback IP destinations are blocked".to_owned());
    }

    Ok(parsed)
}

/// Resolves `url`'s host and rejects any non-public IP addresses, returning pinned [`SocketAddr`]s.
pub(crate) async fn resolve_and_validate_public_addrs(
    url: &Url,
) -> Result<(String, Vec<SocketAddr>), String> {
    let host = url
        .host_str()
        .ok_or_else(|| "URL is missing a host".to_owned())?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "URL is missing a valid port".to_owned())?;

    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Err("private or loopback IP destinations are blocked".to_owned());
        }
        return Ok((host, vec![SocketAddr::new(ip, port)]));
    }

    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((bare, port))
        .await
        .map_err(|e| format!("DNS resolution failed: {e}"))?
        .collect();
    if resolved.is_empty() {
        return Err("DNS resolution returned no addresses".to_owned());
    }
    if resolved.iter().any(|addr| is_non_public_ip(addr.ip())) {
        return Err("host resolved to a private or loopback IP address".to_owned());
    }
    Ok((host, resolved))
}

/// Builds a redirect policy blocking non-HTTP(S), HTTPS→HTTP downgrades, private hosts, and loops.
pub(crate) fn safe_redirect_policy(require_https: bool) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("too many redirects");
        }
        let target = attempt.url();
        let prev_was_https = attempt
            .previous()
            .last()
            .is_some_and(|u| u.scheme() == "https");
        if (require_https || prev_was_https) && target.scheme() != "https" {
            return attempt.error("blocked redirect downgrade from HTTPS");
        }
        if let Err(reason) = validate_remote_url_static(target.as_str(), require_https) {
            return attempt.error(reason);
        }
        attempt.follow()
    })
}

/// Streams a `reqwest::Response` body up to `max_bytes`, aborting early on oversize/gzip-bomb payloads.
pub(crate) async fn read_response_bytes_bounded(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, Result<reqwest::Error, usize>> {
    if let Some(len) = response.content_length()
        && usize::try_from(len).is_ok_and(|n| n > max_bytes)
    {
        return Err(Err(max_bytes));
    }

    let mut out = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(Err(max_bytes));
                }
                out.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(out),
            Err(err) => return Err(Ok(err)),
        }
    }
}

/// Downloads a remote subscription URL using Twine's default `User-Agent`.
pub async fn fetch_subscription_url(url: &str) -> Result<Subscription, FetchError> {
    fetch_subscription_url_with_ua(url, None).await
}

/// Downloads a remote subscription URL with an optional user-configured `User-Agent` header.
pub async fn fetch_subscription_url_with_ua(
    url: &str,
    custom_user_agent: Option<&str>,
) -> Result<Subscription, FetchError> {
    fetch_subscription_url_with_options(url, custom_user_agent, None).await
}

/// Downloads a remote subscription URL with optional `User-Agent` and `X-HWID` headers,
/// parses HTTP metadata headers/comments and proxy nodes, and returns a populated [`Subscription`].
pub async fn fetch_subscription_url_with_options(
    url: &str,
    custom_user_agent: Option<&str>,
    install_hwid: Option<&str>,
) -> Result<Subscription, FetchError> {
    fetch_subscription_url_with_timeout(url, custom_user_agent, install_hwid, 20).await
}

/// Downloads a remote subscription URL with optional `User-Agent`, `X-HWID`, and custom timeout (seconds).
pub async fn fetch_subscription_url_with_timeout(
    url: &str,
    custom_user_agent: Option<&str>,
    install_hwid: Option<&str>,
    timeout_secs: u64,
) -> Result<Subscription, FetchError> {
    let parsed_url = validate_remote_url_static(url, false).map_err(FetchError::InvalidUrl)?;
    let (host, pinned_addrs) = resolve_and_validate_public_addrs(&parsed_url)
        .await
        .map_err(FetchError::InvalidUrl)?;

    let default_ua = format!("Twine/0.2.0 (sing-box/{SING_BOX_VERSION}; Xray/{XRAY_CORE_VERSION})");
    let ua = custom_user_agent
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_ua);
    let clamped_timeout = timeout_secs.clamp(3, 120);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(clamped_timeout))
        .user_agent(ua)
        .redirect(safe_redirect_policy(false))
        .resolve_to_addrs(&host, &pinned_addrs)
        .build()?;

    let mut req = client
        .get(parsed_url.as_str())
        .header("Accept", "application/json, text/plain, */*");
    // Never transmit device install identifier (`x-hwid`) over plaintext HTTP.
    if parsed_url.scheme() == "https"
        && let Some(id) = install_hwid.map(str::trim).filter(|s| !s.is_empty())
    {
        req = req.header("x-hwid", id);
    }

    let response = req.send().await?;
    if !response.status().is_success() {
        return Err(FetchError::BadStatus {
            status: response.status().as_u16(),
        });
    }

    // Use UTF-8 lossy decoding so raw UTF-8 `profile-title` / `announce` headers are preserved.
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(name, val)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(val.as_bytes()).into_owned(),
            )
        })
        .collect();
    let header_meta = parse_subscription_headers(&headers);

    let raw_bytes = match read_response_bytes_bounded(response, MAX_SUBSCRIPTION_BYTES).await {
        Ok(b) => b,
        Err(Ok(http_err)) => return Err(FetchError::from(http_err)),
        Err(Err(max_bytes)) => return Err(FetchError::ResponseTooLarge { max_bytes }),
    };
    let body = String::from_utf8_lossy(&raw_bytes).into_owned();

    let body_meta = {
        let direct = parse_subscription_body_comments(&body);
        if direct.title.is_some() || direct.userinfo.is_some() {
            direct
        } else if let Ok(decoded) = decode_base64_utf8(&body) {
            merge_subscription_meta(direct, parse_subscription_body_comments(&decoded))
        } else {
            direct
        }
    };
    let mut meta = merge_subscription_meta(header_meta, body_meta);

    let parsed_nodes = parse_subscription(&body)?;
    let (nodes, info_notices) = split_info_nodes(parsed_nodes);
    meta.info_notices = info_notices;

    let name = meta.title.clone().unwrap_or_else(|| {
        parsed_url
            .host_str()
            .map_or_else(|| "Subscription".to_owned(), str::to_owned)
    });

    let updated_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok());

    Ok(Subscription::new(
        Uuid::new_v4(),
        name,
        Some(url.trim().to_owned()),
        meta,
        nodes,
        updated_at_unix,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ssrf_loopback_private_and_metadata_urls() {
        for bad in [
            "http://127.0.0.1:9090/connections",
            "https://localhost/sub",
            "http://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/secret",
            "https://192.168.1.1/admin",
            "https://[::1]/sub",
            "file:///C:/Windows/win.ini",
        ] {
            assert!(
                validate_remote_url_static(bad, false).is_err(),
                "expected SSRF URL to be rejected: {bad}"
            );
        }
        assert!(validate_remote_url_static("https://example.com/sub", true).is_ok());
        assert!(validate_remote_url_static("http://example.com/sub", true).is_err());
    }
}
