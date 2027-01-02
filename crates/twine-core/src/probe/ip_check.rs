//! On-demand external IP and geolocation verification through the active proxy or TUN tunnel.
//!
//! Strictly zero disk writes and only triggered by an explicit user action.

use std::time::{Duration, Instant};

use serde::Deserialize;

/// Verified exit IP information returned by [`check_exit_ip`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitIpInfo {
    /// Public IPv4/IPv6 address observed by the remote echo endpoint.
    pub ip: String,
    /// Two-letter ISO country code (uppercase, e.g. `"NL"`, `"US"`).
    pub country_code: String,
    /// City or region label if reported.
    pub city: String,
    /// ISP / ASN organization name if reported.
    pub org: String,
    /// End-to-end round-trip latency in milliseconds.
    pub latency_ms: u32,
}

#[derive(Debug, Deserialize)]
struct IpSbResponse {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    country_code: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    organization: String,
    #[serde(default)]
    isp: String,
}

#[derive(Debug, Deserialize)]
struct IpWhoIsResponse {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    country_code: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    connection: Option<IpWhoIsConnection>,
}

#[derive(Debug, Deserialize)]
struct IpWhoIsConnection {
    #[serde(default)]
    org: String,
    #[serde(default)]
    isp: String,
}

/// Parses an `api.ip.sb/geoip` JSON payload into [`ExitIpInfo`].
pub fn parse_ip_sb_json(raw: &str, latency_ms: u32) -> Result<ExitIpInfo, String> {
    let parsed: IpSbResponse =
        serde_json::from_str(raw).map_err(|e| format!("invalid ip.sb JSON: {e}"))?;
    let ip = parsed.ip.trim().to_owned();
    if ip.is_empty() {
        return Err("ip.sb response missing ip".to_owned());
    }
    let org = if parsed.organization.trim().is_empty() {
        parsed.isp.trim().to_owned()
    } else {
        parsed.organization.trim().to_owned()
    };
    Ok(ExitIpInfo {
        ip,
        country_code: parsed.country_code.trim().to_ascii_uppercase(),
        city: parsed.city.trim().to_owned(),
        org,
        latency_ms,
    })
}

/// Parses an `ipwho.is` JSON payload into [`ExitIpInfo`].
pub fn parse_ip_who_is_json(raw: &str, latency_ms: u32) -> Result<ExitIpInfo, String> {
    let parsed: IpWhoIsResponse =
        serde_json::from_str(raw).map_err(|e| format!("invalid ipwho.is JSON: {e}"))?;
    if !parsed.success {
        return Err("ipwho.is reported failure".to_owned());
    }
    let ip = parsed.ip.trim().to_owned();
    if ip.is_empty() {
        return Err("ipwho.is response missing ip".to_owned());
    }
    let org = parsed
        .connection
        .map(|c| {
            if c.org.trim().is_empty() {
                c.isp.trim().to_owned()
            } else {
                c.org.trim().to_owned()
            }
        })
        .unwrap_or_default();
    Ok(ExitIpInfo {
        ip,
        country_code: parsed.country_code.trim().to_ascii_uppercase(),
        city: parsed.city.trim().to_owned(),
        org,
        latency_ms,
    })
}

type IpParser = fn(&str, u32) -> Result<ExitIpInfo, String>;

/// Checks the current exit IP via an optional local SOCKS5 proxy (`127.0.0.1:port`) or direct TUN.
pub async fn check_exit_ip(socks_port: Option<u16>) -> Result<ExitIpInfo, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .connect_timeout(Duration::from_secs(4))
        .user_agent("Twine-IP-Check/1.0");
    if let Some(port) = socks_port {
        let proxy_url = format!("socks5h://127.0.0.1:{port}");
        let proxy = reqwest::Proxy::all(&proxy_url)
            .map_err(|e| format!("invalid SOCKS5 proxy URL: {e}"))?;
        builder = builder.proxy(proxy);
    }
    let client = builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    let mut last_err = String::new();
    let endpoints: [(&str, IpParser); 2] = [
        ("https://api.ip.sb/geoip", parse_ip_sb_json),
        ("https://ipwho.is/", parse_ip_who_is_json),
    ];

    for (url, parser) in endpoints {
        let started = Instant::now();
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.text().await {
                Ok(body) => {
                    let ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
                    match parser(&body, ms) {
                        Ok(info) => return Ok(info),
                        Err(e) => last_err = e,
                    }
                }
                Err(e) => last_err = format!("{url} read error: {e}"),
            },
            Ok(resp) => last_err = format!("{url} returned HTTP {}", resp.status()),
            Err(e) => last_err = format!("{url} request failed: {e}"),
        }
    }

    Err(if last_err.is_empty() {
        "Exit IP check failed".to_owned()
    } else {
        last_err
    })
}

/// Masks an IP address for screenshot/privacy display (`185.123.45.67` -> `185.•••.•••.67`).
#[must_use]
pub fn mask_ip(ip: &str) -> String {
    if let Some((first, rest)) = ip.split_once('.')
        && let Some((_, last)) = rest.rsplit_once('.')
    {
        return format!("{first}.•••.•••.{last}");
    }
    if ip.contains(':') {
        let prefix = ip.split(':').next().unwrap_or("");
        return format!("{prefix}:••••:••••");
    }
    "•••.•••.•••".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_sb_and_ip_who_is_payloads() {
        let ip_sb = r#"{
            "ip": "185.12.34.56",
            "country_code": "nl",
            "city": "Amsterdam",
            "organization": "Example Hosting",
            "isp": "ISP"
        }"#;
        let info = parse_ip_sb_json(ip_sb, 42).expect("parse ip.sb");
        assert_eq!(info.ip, "185.12.34.56");
        assert_eq!(info.country_code, "NL");
        assert_eq!(info.city, "Amsterdam");
        assert_eq!(info.org, "Example Hosting");
        assert_eq!(info.latency_ms, 42);

        let ipwho = r#"{
            "success": true,
            "ip": "1.2.3.4",
            "country_code": "DE",
            "city": "Frankfurt",
            "connection": { "org": "", "isp": "Hetzner" }
        }"#;
        let info2 = parse_ip_who_is_json(ipwho, 55).expect("parse ipwho.is");
        assert_eq!(info2.ip, "1.2.3.4");
        assert_eq!(info2.country_code, "DE");
        assert_eq!(info2.org, "Hetzner");
        assert_eq!(info2.latency_ms, 55);

        assert!(parse_ip_who_is_json(r#"{"success":false,"ip":"1.2.3.4"}"#, 10).is_err());
    }

    #[test]
    fn masks_ipv4_and_ipv6() {
        assert_eq!(mask_ip("185.123.45.67"), "185.•••.•••.67");
        assert_eq!(mask_ip("2001:db8::1"), "2001:••••:••••");
    }
}
