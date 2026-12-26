//! Shared IPC protocol, framing, and security policy enforcement between `twine.exe` and `twine-svc.exe`.

pub mod protocol;
pub mod security;

/// Windows Named Pipe endpoint exposed by `twine-svc.exe`.
pub const PIPE_NAME: &str = r"\\.\pipe\twine-service";

/// Windows Service Control Manager name.
pub const SERVICE_NAME: &str = "TwineService";

/// Human-readable service display name.
pub const SERVICE_DISPLAY_NAME: &str = "Twine VPN Core Service";

/// Pinned SHA-256 of the official `sing-box v1.14.10` (`windows-amd64`) executable.
pub const SING_BOX_EXE_SHA256: &str =
    "60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663";

/// Pinned SHA-256 of the official `Xray-core v26.12.22` (`windows-64`) executable.
pub const XRAY_EXE_SHA256: &str =
    "ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb";

/// Wire protocol revision between `twine.exe` and `twine-svc.exe`.
/// Increment whenever IPC semantics or lifecycle guarantees change so old services auto-upgrade.
pub const IPC_PROTOCOL_VERSION: u32 = 2;

/// Maximum IPC message payload size (2 MiB) to prevent memory exhaustion attacks.
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

pub use protocol::{
    IpcLogEntry, ServiceRequest, ServiceResponse, ServiceStartPlan, read_frame, write_frame,
};
pub use security::{
    PolicyError, open_and_verify_sha256, validate_plan_security, verify_file_sha256,
};
