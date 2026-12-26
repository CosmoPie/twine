//! Cross-platform business logic for Twine (Windows desktop & future Android `UniFFI`).
//!
//! This crate has zero Windows API or GUI dependencies so that 100% of parsing,
//! domain modeling, tandem execution planning, config compilation, and in-memory
//! telemetry can be shared across Windows 11 and Android.

pub mod builder;
pub mod error;
pub mod model;
pub mod parser;
pub mod probe;
pub mod runtime;
pub mod storage;
pub mod telemetry;

/// Pinned `sing-box` version supported by [`builder::SingBoxConfigBuilder`].
pub const SING_BOX_VERSION: &str = "1.14.10";

/// Pinned `Xray-core` version supported by [`builder::XrayConfigBuilder`].
pub const XRAY_CORE_VERSION: &str = "26.12.22";
