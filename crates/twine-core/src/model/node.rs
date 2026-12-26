//! Proxy node, protocol, transport, and TLS/Reality models.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Core-agnostic representation of a single proxy server node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    /// Stable local identifier for UI selection and persistence.
    pub id: Uuid,
    /// Human-readable display name (e.g. URI fragment or Clash proxy name).
    pub name: String,
    /// Server hostname or IP address.
    pub server: String,
    /// Server port.
    pub port: u16,
    /// Proxy protocol and credentials.
    pub protocol: Protocol,
    /// Underlying transport layer.
    pub transport: Transport,
    /// Transport security (`None`, `Tls`, or `Reality`).
    pub security: Security,
    /// Original URI if imported from a URI string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_uri: Option<String>,
}

impl Node {
    /// Creates a new [`Node`] with a freshly generated [`Uuid`].
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        server: impl Into<String>,
        port: u16,
        protocol: Protocol,
        transport: Transport,
        security: Security,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            server: server.into(),
            port,
            protocol,
            transport,
            security,
            raw_uri: None,
        }
    }

    /// Returns `true` if this node requires `Xray-core` (cannot be served natively by `sing-box`).
    #[must_use]
    pub fn requires_xray(&self) -> bool {
        if matches!(
            self.transport,
            Transport::Xhttp { .. } | Transport::Mkcp { .. }
        ) {
            return true;
        }
        if let Protocol::Vless {
            encryption: Some(enc),
            ..
        } = &self.protocol
        {
            let trimmed = enc.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") {
                return true;
            }
        }
        false
    }

    /// Returns the reason why this node requires `Xray-core`, if any.
    #[must_use]
    pub fn xray_requirement_reason(&self) -> Option<&'static str> {
        match &self.transport {
            Transport::Xhttp { .. } => return Some("xhttp transport"),
            Transport::Mkcp { .. } => return Some("mKCP transport"),
            _ => {}
        }
        if let Protocol::Vless {
            encryption: Some(enc),
            ..
        } = &self.protocol
        {
            let trimmed = enc.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") {
                return Some("VLESS encryption");
            }
        }
        None
    }

    /// Returns `true` if this node is supported by pure `Xray-core` mode.
    #[must_use]
    pub fn supported_by_xray(&self) -> bool {
        !matches!(
            self.protocol,
            Protocol::Hysteria2 { .. } | Protocol::Tuic { .. } | Protocol::WireGuard { .. }
        )
    }

    /// Builds a concise badge string for UI display (e.g. `"VLESS · XHTTP · Reality"`).
    #[must_use]
    pub fn badge(&self) -> String {
        let proto = match &self.protocol {
            Protocol::Vless { .. } => "VLESS",
            Protocol::Vmess { .. } => "VMess",
            Protocol::Trojan { .. } => "Trojan",
            Protocol::Shadowsocks { .. } => "SS",
            Protocol::Hysteria2 { .. } => "Hysteria2",
            Protocol::Tuic { .. } => "TUIC",
            Protocol::WireGuard { .. } => "WireGuard",
        };
        let transport = match &self.transport {
            Transport::Tcp { .. } => None,
            Transport::Ws { .. } => Some("WS"),
            Transport::Grpc { .. } => Some("gRPC"),
            Transport::HttpUpgrade { .. } => Some("HTTPUpgrade"),
            Transport::Xhttp { .. } => Some("XHTTP"),
            Transport::Mkcp { .. } => Some("mKCP"),
        };
        let security = match &self.security {
            Security::None => None,
            Security::Tls(_) => Some("TLS"),
            Security::Reality(_) => Some("Reality"),
        };

        let mut parts = vec![proto];
        if let Some(t) = transport {
            parts.push(t);
        }
        if let Some(s) = security {
            parts.push(s);
        }
        parts.join(" · ")
    }
}

/// Supported proxy protocol variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Protocol {
    /// VLESS protocol (including Vision flow and optional Xray encryption).
    Vless {
        /// User UUID.
        uuid: String,
        /// Optional flow (e.g. `xtls-rprx-vision`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        /// Optional VLESS encryption string (`"none"` or Xray-specific ML-KEM/X25519 string).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encryption: Option<String>,
    },
    /// `VMess` protocol.
    Vmess {
        /// User UUID.
        uuid: String,
        /// Alter ID (normally `0` for AEAD).
        #[serde(default)]
        alter_id: u16,
        /// Security cipher (`auto`, `aes-128-gcm`, `chacha20-poly1305`, `none`).
        #[serde(default = "default_vmess_cipher")]
        cipher: String,
    },
    /// Trojan protocol.
    Trojan {
        /// Shared password.
        password: String,
    },
    /// Shadowsocks protocol (AEAD / 2022).
    Shadowsocks {
        /// Encryption method (e.g. `2022-blake3-aes-128-gcm`, `aes-256-gcm`).
        method: String,
        /// Password / key.
        password: String,
        /// Optional SIP003 plugin name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        plugin: Option<String>,
        /// Optional SIP003 plugin options.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        plugin_opts: Option<String>,
    },
    /// Hysteria2 protocol.
    Hysteria2 {
        /// Password / auth string.
        password: String,
        /// Optional obfuscation settings.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs: Option<Hysteria2Obfs>,
        /// Optional upload bandwidth hint in Mbps.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        /// Optional download bandwidth hint in Mbps.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
    },
    /// TUIC v5 protocol.
    Tuic {
        /// User UUID.
        uuid: String,
        /// User password.
        password: String,
        /// Congestion control algorithm (`bbr`, `cubic`, `new_reno`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        congestion_control: Option<String>,
        /// UDP relay mode (`native` or `quic`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_relay_mode: Option<String>,
    },
    /// `WireGuard` protocol (native `sing-box` endpoint).
    WireGuard {
        /// Base64 client private key.
        private_key: String,
        /// Base64 peer public key.
        peer_public_key: String,
        /// Optional Base64 pre-shared key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pre_shared_key: Option<String>,
        /// Client tunnel IP/CIDR addresses (e.g. `["172.16.0.2/32"]`).
        #[serde(default)]
        local_address: Vec<String>,
        /// Optional MTU (`1280..=1500`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mtu: Option<u32>,
        /// Optional 3-byte reserved field for Cloudflare WARP / Amnezia compatibility.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        reserved: Vec<u8>,
    },
}

fn default_vmess_cipher() -> String {
    "auto".to_owned()
}

/// Hysteria2 obfuscation configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hysteria2Obfs {
    /// Obfuscation type (typically `"salamander"`).
    pub obfs_type: String,
    /// Obfuscation password.
    pub password: String,
}

/// XHTTP transport transmission mode in `Xray-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XhttpMode {
    /// Let Xray automatically negotiate the optimal mode.
    #[default]
    Auto,
    /// Packet-based upload splitting.
    PacketUp,
    /// Continuous streaming upload.
    StreamUp,
    /// Single bidirectional stream.
    StreamOne,
}

impl XhttpMode {
    /// Returns the wire value expected by `Xray-core` `xhttpSettings.mode`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::PacketUp => "packet-up",
            Self::StreamUp => "stream-up",
            Self::StreamOne => "stream-one",
        }
    }

    /// Parses an `xhttp` mode string, falling back to [`Self::Auto`] for unknown/empty values.
    #[must_use]
    pub fn from_wire(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "packet-up" => Self::PacketUp,
            "stream-up" => Self::StreamUp,
            "stream-one" => Self::StreamOne,
            _ => Self::Auto,
        }
    }
}

/// Underlying transport protocol configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Transport {
    /// Raw TCP (with optional HTTP header masquerading).
    Tcp {
        /// Optional header type (e.g. `"http"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        header_type: Option<String>,
        /// Optional HTTP Host header.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        /// Optional HTTP path.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    /// WebSocket transport.
    Ws {
        /// Request path (e.g. `"/ws"`).
        path: String,
        /// Optional Host header.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        /// Additional request headers.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
    },
    /// gRPC transport.
    Grpc {
        /// gRPC service name.
        service_name: String,
        /// Optional authority header.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authority: Option<String>,
    },
    /// `HTTPUpgrade` transport.
    HttpUpgrade {
        /// Request path.
        path: String,
        /// Optional Host header.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
    },
    /// Xray XHTTP (`splithttp`) transport.
    Xhttp {
        /// URL path (e.g. `"/api/v1/stream"`).
        path: String,
        /// Optional HTTP Host header.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        /// Transmission mode (`auto`, `packet-up`, `stream-up`, `stream-one`).
        #[serde(default)]
        mode: XhttpMode,
        /// Optional raw `extra` JSON object forwarded verbatim into `xhttpSettings.extra`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extra: Option<serde_json::Value>,
    },
    /// Xray mKCP transport.
    Mkcp {
        /// Optional header camouflage type (`none`, `srtp`, `utp`, `wechat-video`, `dtls`, `wireguard`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        header_type: Option<String>,
        /// Optional seed string.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seed: Option<String>,
    },
}

impl Default for Transport {
    fn default() -> Self {
        Self::Tcp {
            header_type: None,
            host: None,
            path: None,
        }
    }
}

/// Transport security layer.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Security {
    /// Unencrypted transport (or protocol-native encryption such as Shadowsocks).
    #[default]
    None,
    /// Standard TLS with optional uTLS fingerprint.
    Tls(TlsConfig),
    /// XTLS Reality.
    Reality(RealityConfig),
}

/// Standard TLS settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    /// Server Name Indication (SNI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// ALPN protocol list (e.g. `["h2", "http/1.1"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    /// Optional uTLS client fingerprint (e.g. `"chrome"`, `"firefox"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Whether to skip server certificate verification.
    #[serde(default)]
    pub insecure: bool,
}

/// XTLS Reality settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityConfig {
    /// Masqueraded Server Name Indication (SNI).
    pub server_name: String,
    /// uTLS client fingerprint (e.g. `"chrome"`).
    pub fingerprint: String,
    /// Base64URL-encoded Reality public key (`pbk`).
    pub public_key: String,
    /// Hex-encoded short ID (`sid`).
    #[serde(default)]
    pub short_id: String,
    /// Optional `spiderX` path (`spx`) for Xray.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spider_x: Option<String>,
}
