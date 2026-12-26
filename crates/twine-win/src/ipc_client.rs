//! Named Pipe IPC client (`\\.\pipe\twine-service`) for communicating with `twine-svc.exe`.
//!
//! Hardens the client side against Named Pipe squatting and token impersonation by:
//! 1. Opening the pipe with `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`.
//! 2. Verifying via `GetNamedPipeServerProcessId` + `QueryFullProcessImageNameW` that the
//!    server endpoint is genuinely `twine-svc.exe`.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use twine_core::builder::ExecutionPlan;
use twine_ipc::{
    IpcLogEntry, PIPE_NAME, ServiceRequest, ServiceResponse, ServiceStartPlan, read_frame,
    write_frame,
};
use windows::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, LocalFree,
};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::{
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE, OPEN_EXISTING, SECURITY_ANONYMOUS,
    SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{PCWSTR, PWSTR};

use crate::error::WinError;

const ERROR_PIPE_BUSY: i32 = 231;

/// Status returned by [`ServiceIpcClient::ping`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePingInfo {
    /// Version of `twine-svc.exe`.
    pub version: String,
    /// Wire protocol revision reported by the running service (`0` for legacy builds).
    pub protocol_version: u32,
    /// Whether cores are currently active inside the service.
    pub running: bool,
    /// Fixed `xray.exe` path hosted by the service (used for exact `process_path` TUN anti-loop).
    pub xray_exe_path: PathBuf,
}

/// Client for sending typed requests to the privileged `twine-svc.exe` Named Pipe.
#[derive(Debug, Default, Clone, Copy)]
pub struct ServiceIpcClient;

impl ServiceIpcClient {
    fn open_pipe() -> Result<File, io::Error> {
        let wide_pipe: Vec<u16> = OsStr::new(PIPE_NAME).encode_wide().chain(Some(0)).collect();
        let flags = FILE_FLAGS_AND_ATTRIBUTES(SECURITY_SQOS_PRESENT.0 | SECURITY_ANONYMOUS.0);
        let mut last_err = None;

        for _ in 0..8 {
            // SAFETY: `wide_pipe` is null-terminated; anonymous SQOS prevents token impersonation.
            let res = unsafe {
                CreateFileW(
                    PCWSTR(wide_pipe.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    flags,
                    None,
                )
            };
            match res {
                Ok(handle) => {
                    if let Err(err) = verify_pipe_server_identity(handle) {
                        // SAFETY: Close unverified pipe handle immediately.
                        let _ = unsafe { CloseHandle(handle) };
                        return Err(err);
                    }
                    // SAFETY: `handle` is valid and ownership transfers uniquely to `File`.
                    return Ok(unsafe { File::from_raw_handle(handle.0) });
                }
                Err(err) => {
                    let io_err = io::Error::from_raw_os_error(err.code().0 & 0xFFFF);
                    if io_err.raw_os_error() == Some(ERROR_PIPE_BUSY) {
                        last_err = Some(io_err);
                        thread::sleep(Duration::from_millis(60));
                    } else {
                        return Err(io_err);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("pipe busy")))
    }

    fn send(request: &ServiceRequest) -> Result<ServiceResponse, WinError> {
        let mut pipe = Self::open_pipe()?;
        write_frame(&mut pipe, request)?;
        let resp: ServiceResponse = read_frame(&mut pipe)?;
        Ok(resp)
    }

    /// Probes whether `twine-svc.exe` is installed, running, and reachable.
    pub fn ping() -> Result<ServicePingInfo, WinError> {
        match Self::send(&ServiceRequest::Ping)? {
            ServiceResponse::Pong {
                version,
                protocol_version,
                running,
                xray_exe_path,
            } => Ok(ServicePingInfo {
                version,
                protocol_version,
                running,
                xray_exe_path,
            }),
            ServiceResponse::Error { message } => Err(WinError::Io(io::Error::other(message))),
            other => Err(WinError::Io(io::Error::other(format!(
                "unexpected IPC response to Ping: {other:?}"
            )))),
        }
    }

    /// Sends an [`ExecutionPlan`] to `twine-svc.exe` to validate and start under SYSTEM (TUN mode).
    pub fn start_plan(plan: &ExecutionPlan) -> Result<(), WinError> {
        let wire_plan = ServiceStartPlan::from(plan);
        match Self::send(&ServiceRequest::Start { plan: wire_plan })? {
            ServiceResponse::Started => Ok(()),
            ServiceResponse::Error { message } => Err(WinError::Io(io::Error::other(message))),
            other => Err(WinError::Io(io::Error::other(format!(
                "unexpected IPC response to Start: {other:?}"
            )))),
        }
    }

    /// Stops active cores and releases the TUN adapter inside `twine-svc.exe`.
    pub fn stop() -> Result<(), WinError> {
        match Self::send(&ServiceRequest::Stop)? {
            ServiceResponse::Stopped => Ok(()),
            ServiceResponse::Error { message } => Err(WinError::Io(io::Error::other(message))),
            other => Err(WinError::Io(io::Error::other(format!(
                "unexpected IPC response to Stop: {other:?}"
            )))),
        }
    }

    /// Fetches new RAM log lines accumulated inside `twine-svc.exe` since `since_seq`,
    /// along with the service `instance_id` so callers detect service restarts.
    pub fn drain_logs(since_seq: u64) -> Result<(u64, Vec<IpcLogEntry>), WinError> {
        match Self::send(&ServiceRequest::DrainLogs { since_seq })? {
            ServiceResponse::Logs {
                instance_id,
                entries,
            } => Ok((instance_id, entries)),
            ServiceResponse::Error { message } => Err(WinError::Io(io::Error::other(message))),
            other => Err(WinError::Io(io::Error::other(format!(
                "unexpected IPC response to DrainLogs: {other:?}"
            )))),
        }
    }
}

fn verify_pipe_server_identity(pipe_handle: HANDLE) -> io::Result<()> {
    let mut server_pid: u32 = 0;
    // SAFETY: `pipe_handle` is a valid connected Named Pipe client handle.
    unsafe { GetNamedPipeServerProcessId(pipe_handle, &raw mut server_pid) }
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;

    if server_pid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe server PID is zero",
        ));
    }

    // 1. Verify kernel-level owner SID on the pipe object itself (`SYSTEM` or `Administrators`).
    //    Standard users cannot forge these owner SIDs, closing pipe-squatting even without admin rights.
    verify_pipe_privileged_owner(pipe_handle)?;

    // 2. Verify the server PID's executable name is `twine-svc.exe`.
    //    `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` returns `ERROR_ACCESS_DENIED` when a
    //    standard user inspects a `LocalSystem` service process, so fall back to `Toolhelp32`.
    let exe_name = query_process_exe_name_via_open(server_pid)
        .or_else(|| query_process_exe_name_via_toolhelp(server_pid))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("cannot resolve pipe server executable name for PID {server_pid}"),
            )
        })?;

    if !exe_name.eq_ignore_ascii_case("twine-svc.exe") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing IPC connection to unexpected server '{exe_name}' (PID {server_pid})"),
        ));
    }

    Ok(())
}

fn verify_pipe_privileged_owner(pipe_handle: HANDLE) -> io::Result<()> {
    let mut owner_sid = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();

    // SAFETY: Queries the owner SID of the connected Named Pipe kernel object; on success `sd`
    // must be freed via `LocalFree`.
    let status = unsafe {
        GetSecurityInfo(
            pipe_handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&raw mut owner_sid),
            None,
            None,
            None,
            Some(&raw mut sd),
        )
    };
    if status.0 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("GetSecurityInfo on pipe failed (code {})", status.0),
        ));
    }

    // SAFETY: `owner_sid` points inside `sd`, which remains valid until `LocalFree` below.
    let is_privileged = !owner_sid.is_invalid()
        && unsafe {
            IsWellKnownSid(owner_sid, WinLocalSystemSid).as_bool()
                || IsWellKnownSid(owner_sid, WinBuiltinAdministratorsSid).as_bool()
        };

    if !sd.0.is_null() {
        // SAFETY: `sd` was allocated by `GetSecurityInfo`.
        let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    }

    if !is_privileged {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing IPC connection: Named Pipe is not owned by SYSTEM or Administrators",
        ));
    }

    Ok(())
}

fn query_process_exe_name_via_open(pid: u32) -> Option<String> {
    // SAFETY: Opens process with minimal query rights; may return ACCESS_DENIED on LocalSystem services.
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut buf = vec![0u16; 1024];
    let mut len = u32::try_from(buf.len()).unwrap_or(1024);
    // SAFETY: `proc_handle` is valid and `buf` holds `len` UTF-16 code units.
    let query_res = unsafe {
        QueryFullProcessImageNameW(
            proc_handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &raw mut len,
        )
    };
    // SAFETY: Close opened process handle unconditionally.
    let _ = unsafe { CloseHandle(proc_handle) };

    query_res.ok()?;
    let n = (len as usize).min(buf.len());
    let path = PathBuf::from(String::from_utf16_lossy(&buf[..n]));
    path.file_name()?.to_str().map(str::to_owned)
}

fn query_process_exe_name_via_toolhelp(target_pid: u32) -> Option<String> {
    // SAFETY: `TH32CS_SNAPPROCESS` with pid 0 captures running process entries without admin rights.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.ok()?;
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..PROCESSENTRY32W::default()
    };
    let mut found = None;

    // SAFETY: `snapshot` is valid and `entry.dwSize` is initialized.
    let mut has_entry = unsafe { Process32FirstW(snapshot, &raw mut entry) }.is_ok();
    while has_entry {
        if entry.th32ProcessID == target_pid {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            found = Some(String::from_utf16_lossy(&entry.szExeFile[..end]));
            break;
        }
        // SAFETY: Continuing iteration over the same valid `snapshot`.
        has_entry = unsafe { Process32NextW(snapshot, &raw mut entry) }.is_ok();
    }

    // SAFETY: Close snapshot handle once.
    let _ = unsafe { CloseHandle(snapshot) };
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toolhelp_resolves_current_process_exe_name() {
        let name = query_process_exe_name_via_toolhelp(std::process::id())
            .expect("current process must be visible in Toolhelp32 snapshot");
        assert!(
            name.to_ascii_lowercase().ends_with(".exe"),
            "unexpected process name: {name}"
        );
    }
}
