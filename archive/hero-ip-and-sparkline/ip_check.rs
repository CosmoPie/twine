//! External IP & country lookup routed strictly through the active proxy or TUN tunnel (zero disk writes).

use std::net::IpAddr;
use std::time::Duration;

use serde::Deserialize;

/// Public IP & geolocation summary reported by an external check endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalIpInfo {
    /// Public IPv4 / IPv6 address seen by the remote endpoint.
    pub ip: String,
    /// Optional 2-letter ISO country code (e.g. `"FI"`, `"DE"`).
    pub country_code: Option<String>,
    /// Optional city / region label.
    pub city: Option<String>,
}

impl ExternalIpInfo {
    /// Compact display string for the Hero panel (e.g. `"185.10.20.30 · Helsinki (FI)"`).
    #[must_use]
    pub fn display_label(&self) -> String {
        match (&self.city, &self.country_code) {
            (Some(city), Some(cc)) if !city.is_empty() && !cc.is_empty() => {
                format!("{} · {city} ({cc})", self.ip)
            }
            (_, Some(cc)) if !cc.is_empty() => format!("{} · {cc}", self.ip),
            _ => self.ip.clone(),
        }
    }
}

/// Returns `true` only for valid globally routable public IP addresses
/// (rejecting loopback, RFC1918 private, link-local, and sing-box `FakeIP` `198.18.0.0/15`).
#[must_use]
pub fn is_valid_public_ip(raw: &str) -> bool {
    let Ok(addr) = raw.trim().parse::<IpAddr>() else {
        return false;
    };
    match addr {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let is_fakeip = a == 198 && (b == 18 || b == 19);
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !is_fakeip
                && !is_cgnat
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_unique_local
                && !is_link_local
        }
    }
}

#[derive(Deserialize)]
struct IpInfoResp {
    ip: String,
    country: Option<String>,
    city: Option<String>,
}

#[derive(Deserialize)]
struct IpWhoIsResp {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    ip: String,
    country_code: Option<String>,
    city: Option<String>,
}

#[derive(Deserialize)]
struct IpSbResp {
    ip: String,
    country_code: Option<String>,
    city: Option<String>,
}

fn sanitize_opt(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

/// Checks external IP through `socks5h://127.0.0.1:<port>` (or direct with `.no_proxy()` in TUN mode),
/// disabling connection pooling so server switches never return stale socket results.
pub async fn check_external_ip(proxy_port: Option<u16>) -> Result<ExternalIpInfo, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .pool_max_idle_per_host(0)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36");

    if let Some(port) = proxy_port {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))
            .map_err(|err| format!("Invalid proxy URL: {err}"))?;
        builder = builder.proxy(proxy);
    } else {
        // In TUN mode, bypass any stale Windows proxy env vars so traffic goes strictly into TUN.
        builder = builder.no_proxy();
    }

    let client = builder
        .build()
        .map_err(|err| format!("HTTP client error: {err}"))?;

    // 1. Primary: ipinfo.io (fast, accurate GeoIP, reliable over proxies & TUN)
    if let Ok(resp) = client.get("https://ipinfo.io/json").send().await
        && resp.status().is_success()
        && let Ok(parsed) = resp.json::<IpInfoResp>().await
        && is_valid_public_ip(&parsed.ip)
    {
        return Ok(ExternalIpInfo {
            ip: parsed.ip.trim().to_owned(),
            country_code: sanitize_opt(parsed.country),
            city: sanitize_opt(parsed.city),
        });
    }

    // 2. Fallback: ipwho.is
    if let Ok(resp) = client.get("https://ipwho.is/").send().await
        && resp.status().is_success()
        && let Ok(parsed) = resp.json::<IpWhoIsResp>().await
        && parsed.success
        && is_valid_public_ip(&parsed.ip)
    {
        return Ok(ExternalIpInfo {
            ip: parsed.ip.trim().to_owned(),
            country_code: sanitize_opt(parsed.country_code),
            city: sanitize_opt(parsed.city),
        });
    }

    // 3. Secondary fallback: api.ip.sb
    if let Ok(resp) = client.get("https://api.ip.sb/geoip").send().await
        && resp.status().is_success()
        && let Ok(parsed) = resp.json::<IpSbResp>().await
        && is_valid_public_ip(&parsed.ip)
    {
        return Ok(ExternalIpInfo {
            ip: parsed.ip.trim().to_owned(),
            country_code: sanitize_opt(parsed.country_code),
            city: sanitize_opt(parsed.city),
        });
    }

    Err("IP check failed".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ip_validation_rejects_fakeip_and_private_ranges() {
        assert!(is_valid_public_ip("185.199.108.153"));
        assert!(is_valid_public_ip("1.1.1.1"));
        assert!(is_valid_public_ip("2606:4700:4700::1111"));
        assert!(!is_valid_public_ip("198.18.0.12")); // sing-box FakeIP
        assert!(!is_valid_public_ip("198.19.255.1")); // sing-box FakeIP
        assert!(!is_valid_public_ip("127.0.0.1"));
        assert!(!is_valid_public_ip("10.0.0.1"));
        assert!(!is_valid_public_ip("172.19.0.1"));
        assert!(!is_valid_public_ip("192.168.1.1"));
        assert!(!is_valid_public_ip("not-an-ip"));
    }
}
