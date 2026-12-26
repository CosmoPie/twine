//! Error types for the Windows 11 platform layer (`twine-win`).

use std::path::PathBuf;

use thiserror::Error;

/// Errors returned by Windows 11 runtime, process, and system proxy adapters.
#[derive(Debug, Error)]
pub enum WinError {
    /// Required core binary (`sing-box.exe` or `xray.exe`) was not found.
    #[error("core binary not found at {}", path.display())]
    MissingBinary {
        /// Expected binary path.
        path: PathBuf,
    },

    /// Core directory could not be located in any known search path.
    #[error("unable to locate proxy cores directory (expected sing-box.exe / xray.exe)")]
    CoresDirNotFound,

    /// Core process exited prematurely before becoming ready.
    #[error("{core} exited prematurely (code: {exit_code:?})")]
    CoreExitedEarly {
        /// Core name (`sing-box` or `xray`).
        core: &'static str,
        /// Optional process exit code.
        exit_code: Option<i32>,
    },

    /// Core process did not open its expected local port within the timeout.
    #[error("{core} did not become ready on 127.0.0.1:{port} within timeout")]
    ReadinessTimeout {
        /// Core name.
        core: &'static str,
        /// Expected loopback port.
        port: u16,
    },

    /// Win32 API failure.
    #[error("Win32 API error ({context}): {source}")]
    Win32 {
        /// Operation description.
        context: &'static str,
        /// Underlying Win32 error.
        #[source]
        source: windows::core::Error,
    },

    /// Standard I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
