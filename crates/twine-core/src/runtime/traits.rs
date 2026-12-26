//! Traits defining the boundary between `twine-core` and OS-specific adapters (`twine-win` / Android).

use std::path::PathBuf;

use crate::builder::ExecutionPlan;

/// Lifecycle state of the proxy core runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreState {
    /// No proxy core processes are running.
    Stopped,
    /// Core process(es) are starting and performing readiness probes.
    Starting,
    /// Core process(es) are active and serving traffic.
    Running,
    /// Core process(es) are shutting down cleanly.
    Stopping,
}

/// Snapshot of a running OS process for rule creation (`.exe` on Win11, package on Android).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcess {
    /// Short executable name (e.g. `"chrome.exe"`).
    pub name: String,
    /// Optional full executable path on desktop platforms.
    pub path: Option<PathBuf>,
    /// Optional Android package name when running on Android.
    pub android_package: Option<String>,
}

/// Controls spawning, monitoring, and cleanly terminating proxy core processes.
pub trait CoreRunner: Send + Sync {
    /// Platform-specific error type.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Starts the core process(es) described by `plan`.
    fn start(&self, plan: &ExecutionPlan) -> Result<(), Self::Error>;

    /// Cleanly stops all active core processes (guaranteed cleanup via Job Object on Windows).
    fn stop(&self) -> Result<(), Self::Error>;

    /// Returns the current runtime state.
    fn state(&self) -> CoreState;
}

/// Manages OS-level HTTP/SOCKS system proxy settings with crash-safe restoration.
pub trait SystemProxyAdapter: Send + Sync {
    /// Platform-specific error type.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Enables the OS system proxy pointing to `127.0.0.1:<port>`.
    fn enable(&self, host: &str, port: u16) -> Result<(), Self::Error>;

    /// Restores the previous OS system proxy settings.
    fn disable(&self) -> Result<(), Self::Error>;

    /// Restores proxy settings if a previous session terminated abnormally.
    fn recover_if_dirty(&self) -> Result<(), Self::Error>;
}

/// Enumerates running applications for per-app routing rules.
pub trait ProcessEnumerator: Send + Sync {
    /// Platform-specific error type.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Returns a deduplicated list of currently running applications.
    fn list_running(&self) -> Result<Vec<RunningProcess>, Self::Error>;
}

/// Resolves local paths to `.srs` / `.dat` rule databases managed by Twine.
pub trait RuleAssetManager: Send + Sync {
    /// Returns the local filesystem path for a rule-set tag, if already downloaded.
    fn local_path_for(&self, tag: &str) -> Option<PathBuf>;
}
