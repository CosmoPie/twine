//! Typed domain error definitions for `twine-core`.

use thiserror::Error;

/// Errors returned while parsing proxy URIs, subscriptions, or headers.
#[derive(Debug, Error)]
pub enum ParseError {
    /// Input text was empty or contained no recognizable proxy entries.
    #[error("no valid proxy nodes found in subscription payload")]
    EmptyPayload,

    /// URI scheme is missing or unsupported.
    #[error("unsupported URI scheme: {0}")]
    UnsupportedScheme(String),

    /// Malformed URI or missing required field.
    #[error("invalid proxy URI ({context}): {details}")]
    InvalidUri {
        /// Scheme or parser stage.
        context: &'static str,
        /// Failure details.
        details: String,
    },

    /// Base64 decoding failed.
    #[error("invalid base64 payload: {0}")]
    InvalidBase64(String),

    /// JSON parsing failed.
    #[error("invalid JSON payload: {0}")]
    InvalidJson(#[from] serde_json::Error),

    /// YAML parsing failed.
    #[error("invalid YAML payload: {0}")]
    InvalidYaml(#[from] serde_yaml_ng::Error),
}

/// Errors returned while planning or building `sing-box` / `Xray` configurations.
#[derive(Debug, Error)]
pub enum BuildError {
    /// The selected node requires `Xray-core`, but the user forced `sing-box`-only mode.
    #[error("node '{node_name}' requires Xray-core ({reason}); switch core mode to Auto or Xray")]
    UnsupportedBySingBox {
        /// Display name of the incompatible node.
        node_name: String,
        /// Human-readable reason (e.g. `xhttp transport`).
        reason: String,
    },

    /// The selected node uses a protocol not supported by `Xray-core` (e.g. TUIC / Hysteria2).
    #[error(
        "node '{node_name}' is not supported by pure Xray-core mode ({reason}); switch core mode to Auto or sing-box"
    )]
    UnsupportedByXray {
        /// Display name of the incompatible node.
        node_name: String,
        /// Human-readable reason.
        reason: String,
    },

    /// Invalid configuration parameter supplied in the build context or node.
    #[error("invalid config parameter: {0}")]
    InvalidConfig(String),
}

/// Errors returned while explicitly loading or saving local JSON configuration files.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Underlying filesystem I/O failure.
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failure.
    #[error("storage JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
