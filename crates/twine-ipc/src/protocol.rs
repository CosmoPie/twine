//! Length-prefixed JSON IPC protocol for `twine.exe <-> twine-svc.exe`.

use std::io::{self, Read, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use twine_core::builder::{ClashApiEndpoint, ExecutionPlan, LocalSocksEndpoint};

use crate::MAX_FRAME_BYTES;

/// Serializable execution plan sent from GUI to `twine-svc.exe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServiceStartPlan {
    /// Start `sing-box` alone (TUN or mixed).
    SingBoxOnly {
        /// Compiled `sing-box v1.14.10` JSON config.
        singbox_config: Value,
        /// Loopback Clash API endpoint.
        clash_api: ClashApiEndpoint,
    },
    /// Start `sing-box` + `xray.exe` tandem.
    Tandem {
        /// Compiled `sing-box v1.14.10` JSON config.
        singbox_config: Value,
        /// Compiled `Xray-core v26.12.22` bridge JSON config.
        xray_config: Value,
        /// Ephemeral loopback SOCKS5 bridge endpoint.
        tandem_socks: LocalSocksEndpoint,
        /// Loopback Clash API endpoint.
        clash_api: ClashApiEndpoint,
    },
    /// Start standalone `Xray-core`.
    XrayOnly {
        /// Compiled `Xray-core v26.12.22` JSON config.
        xray_config: Value,
    },
}

impl From<&ExecutionPlan> for ServiceStartPlan {
    fn from(plan: &ExecutionPlan) -> Self {
        match plan {
            ExecutionPlan::SingBoxOnly {
                singbox_config,
                clash_api,
            } => Self::SingBoxOnly {
                singbox_config: singbox_config.clone(),
                clash_api: clash_api.clone(),
            },
            ExecutionPlan::Tandem {
                singbox_config,
                xray_config,
                tandem_socks,
                clash_api,
            } => Self::Tandem {
                singbox_config: singbox_config.clone(),
                xray_config: xray_config.clone(),
                tandem_socks: tandem_socks.clone(),
                clash_api: clash_api.clone(),
            },
            ExecutionPlan::XrayOnly { xray_config } => Self::XrayOnly {
                xray_config: xray_config.clone(),
            },
        }
    }
}

impl From<ServiceStartPlan> for ExecutionPlan {
    fn from(plan: ServiceStartPlan) -> Self {
        match plan {
            ServiceStartPlan::SingBoxOnly {
                singbox_config,
                clash_api,
            } => Self::SingBoxOnly {
                singbox_config,
                clash_api,
            },
            ServiceStartPlan::Tandem {
                singbox_config,
                xray_config,
                tandem_socks,
                clash_api,
            } => Self::Tandem {
                singbox_config,
                xray_config,
                tandem_socks,
                clash_api,
            },
            ServiceStartPlan::XrayOnly { xray_config } => Self::XrayOnly { xray_config },
        }
    }
}

/// Request message sent by `twine.exe` to `twine-svc.exe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ServiceRequest {
    /// Health and metadata probe.
    Ping,
    /// Validate security policy and start the core(s) inside the service's Job Object.
    Start {
        /// Execution plan to run.
        plan: ServiceStartPlan,
    },
    /// Stop active core(s) and release TUN adapter.
    Stop,
    /// Fetch RAM log lines newer than `since_seq`.
    DrainLogs {
        /// Last sequence number already received by the GUI.
        since_seq: u64,
    },
}

/// Serialized RAM log line returned by `twine-svc.exe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcLogEntry {
    /// Monotonic sequence number.
    pub seq: u64,
    /// `"app"`, `"singbox"`, or `"xray"`.
    pub source: String,
    /// Log message text.
    pub message: String,
}

/// Response returned by `twine-svc.exe` to `twine.exe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ServiceResponse {
    /// Response to [`ServiceRequest::Ping`].
    Pong {
        /// Service version string.
        version: String,
        /// Wire protocol revision (`0` for legacy builds without this field).
        #[serde(default)]
        protocol_version: u32,
        /// Whether core processes are currently running under the service.
        running: bool,
        /// Fixed path to the service's `xray.exe` (used by GUI for exact `process_path` TUN anti-loop).
        xray_exe_path: PathBuf,
    },
    /// Core(s) started cleanly.
    Started,
    /// Core(s) stopped cleanly.
    Stopped,
    /// RAM log entries newer than `since_seq`.
    Logs {
        /// Random service-run identifier so clients detect restarts and reset `since_seq`.
        #[serde(default)]
        instance_id: u64,
        /// New log lines.
        entries: Vec<IpcLogEntry>,
    },
    /// Request rejected or runtime error occurred.
    Error {
        /// Human-readable error message.
        message: String,
    },
}

/// Writes a length-prefixed JSON frame (`u32` little-endian length + UTF-8 JSON bytes).
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> io::Result<()> {
    let payload =
        serde_json::to_vec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPC frame exceeds maximum size",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame length overflow"))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

/// Reads a length-prefixed JSON frame, rejecting frames larger than [`MAX_FRAME_BYTES`].
pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid IPC frame size: {len} bytes"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
