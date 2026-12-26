//! DNS configuration models (`RealIP` default for Windows 11 TUN, optional RAM-only `FakeIP`).

use serde::{Deserialize, Serialize};

/// IP resolution preference strategy for `sing-box`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsStrategy {
    /// Prefer IPv4 addresses while allowing IPv6 fallback.
    #[default]
    PreferIpv4,
    /// Prefer IPv6 addresses while allowing IPv4 fallback.
    PreferIpv6,
    /// Resolve IPv4 (`A`) records only.
    Ipv4Only,
    /// Resolve IPv6 (`AAAA`) records only.
    Ipv6Only,
}

impl DnsStrategy {
    /// Returns the `sing-box` JSON strategy string.
    #[must_use]
    pub const fn as_singbox_str(self) -> &'static str {
        match self {
            Self::PreferIpv4 => "prefer_ipv4",
            Self::PreferIpv6 => "prefer_ipv6",
            Self::Ipv4Only => "ipv4_only",
            Self::Ipv6Only => "ipv6_only",
        }
    }
}

/// DNS mode used when running with a TUN interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunDnsMode {
    /// `RealIP` mode (default on Windows 11: best compatibility with games/apps, zero `cache_file` need).
    #[default]
    RealIp,
    /// Optional in-memory `FakeIP` mode (strictly RAM-only, no `cache_file`).
    FakeIp,
}

/// Split-DNS configuration for `sing-box`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConfig {
    /// Direct upstream DNS IP used to resolve proxy server domains and direct rules (e.g. `"1.1.1.1"`).
    pub direct_server: String,
    /// Remote `DoH` DNS server IP routed through the proxy (e.g. `"1.1.1.1"`).
    pub remote_server: String,
    /// IP family preference.
    #[serde(default)]
    pub strategy: DnsStrategy,
    /// TUN DNS mode (`RealIp` by default).
    #[serde(default)]
    pub tun_dns_mode: TunDnsMode,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            direct_server: "1.1.1.1".to_owned(),
            remote_server: "1.1.1.1".to_owned(),
            strategy: DnsStrategy::PreferIpv4,
            tun_dns_mode: TunDnsMode::RealIp,
        }
    }
}
