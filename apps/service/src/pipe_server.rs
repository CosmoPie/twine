//! Hardened Windows Named Pipe server with explicit SDDL DACL + Medium-Integrity SACL,
//! `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, caller image verification,
//! TOCTOU-free SHA-256 locking, and pinned-handle client-death watchdog.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use twine_core::builder::ExecutionPlan;
use twine_core::runtime::{CoreRunner, CoreState};
use twine_core::telemetry::{LogRingBuffer, LogSource};
use twine_ipc::{
    IPC_PROTOCOL_VERSION, IpcLogEntry, PIPE_NAME, SING_BOX_EXE_SHA256, ServiceRequest,
    ServiceResponse, ServiceStartPlan, XRAY_EXE_SHA256, open_and_verify_sha256, read_frame,
    validate_plan_security, write_frame,
};
use twine_win::WinCoreRunner;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, LocalFree, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FlushFileBuffers, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    QueryFullProcessImageNameW, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

/// SDDL granting Full Control to SYSTEM (`SY`) & Administrators (`BA`),
/// Read/Write ONLY to local Interactive Users (`IU`), AND enforcing a Medium-Integrity
/// Mandatory Label SACL (`ME`) so Low-Integrity sandboxed processes cannot write to the pipe.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)S:(ML;;NW;;;ME)";

/// Maximum concurrent client handler threads / pipe instances to prevent thread-exhaustion `DoS`.
const MAX_PIPE_INSTANCES: u32 = 16;
const MAX_ACTIVE_WORKERS: usize = 16;

/// Wrapper allowing an exclusively-owned Win32 `HANDLE` to move into a worker thread.
struct SendHandle(HANDLE);
// SAFETY: Kernel pipe and process handles are process-global objects and ownership transfers uniquely.
unsafe impl Send for SendHandle {}

/// RAII guard for a pinned client process handle (`OpenProcess`), closing it automatically on drop.
struct PinnedProcessHandle {
    pid: u32,
    handle: HANDLE,
}
// SAFETY: Kernel process handle is uniquely owned by this guard.
unsafe impl Send for PinnedProcessHandle {}

impl PinnedProcessHandle {
    fn into_raw(self) -> (u32, HANDLE) {
        let pid = self.pid;
        let handle = self.handle;
        std::mem::forget(self);
        (pid, handle)
    }
}

impl Drop for PinnedProcessHandle {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            // SAFETY: Handle was opened via `OpenProcess` and is closed once.
            let _ = unsafe { CloseHandle(self.handle) };
        }
    }
}

struct ActiveWorkerGuard(Arc<AtomicUsize>);
impl Drop for ActiveWorkerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Runs the hardened Named Pipe IPC loop until `stop_flag` becomes `true`.
#[allow(clippy::too_many_lines)]
pub fn run_pipe_server(cores_dir: &Path, stop_flag: &AtomicBool) {
    let logs = Arc::new(Mutex::new(LogRingBuffer::new()));
    let runner = Arc::new(WinCoreRunner::new(
        cores_dir.to_path_buf(),
        Arc::clone(&logs),
        None,
    ));
    let watchdog_gen = Arc::new(AtomicU64::new(0));
    let active_workers = Arc::new(AtomicUsize::new(0));
    let instance_id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| {
            u64::try_from(d.as_nanos()).unwrap_or(1) ^ u64::from(std::process::id())
        })
        .max(1);
    let expected_client_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));

    if let Ok(mut buf) = logs.lock() {
        buf.push(
            LogSource::App,
            format!(
                "twine-svc listening on {PIPE_NAME} (cores: {})",
                cores_dir.display()
            ),
        );
    }

    let mut is_first_instance = true;
    while !stop_flag.load(Ordering::Relaxed) {
        if active_workers.load(Ordering::Acquire) >= MAX_ACTIVE_WORKERS {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }

        let pipe_handle = match create_hardened_pipe(is_first_instance) {
            Ok(h) => {
                is_first_instance = false;
                h
            }
            Err(err) => {
                if is_first_instance && let Ok(mut buf) = logs.lock() {
                    buf.push(
                        LogSource::App,
                        format!(
                            "Security alert: failed to claim first Named Pipe instance ({err}); retrying..."
                        ),
                    );
                }
                std::thread::sleep(Duration::from_millis(250));
                continue;
            }
        };

        // SAFETY: `pipe_handle` is a newly created valid Named Pipe server handle.
        let connected = unsafe { ConnectNamedPipe(pipe_handle, None) };
        let is_ready = match connected {
            Ok(()) => true,
            Err(err) => err.code() == ERROR_PIPE_CONNECTED.to_hresult(),
        };

        if !is_ready || stop_flag.load(Ordering::Relaxed) {
            // SAFETY: Take ownership into File so handle closes cleanly on drop.
            let _ = unsafe { File::from_raw_handle(pipe_handle.0) };
            continue;
        }

        // Immediately pin & authorize the client process WHILE the pipe is connected
        // (eliminates PID-reuse races and blocks unauthorized local processes).
        let authorized_client =
            pin_and_authorize_client(pipe_handle, expected_client_dir.as_deref());
        let cores_owned = cores_dir.to_path_buf();
        let runner_cl = Arc::clone(&runner);
        let logs_cl = Arc::clone(&logs);
        let gen_cl = Arc::clone(&watchdog_gen);
        let send_handle = SendHandle(pipe_handle);
        active_workers.fetch_add(1, Ordering::AcqRel);
        let worker_guard = ActiveWorkerGuard(Arc::clone(&active_workers));

        std::thread::spawn(move || {
            let _guard = worker_guard;
            let moved = send_handle;
            let handle = moved.0;
            // SAFETY: `handle` is valid and exclusively owned by this worker thread.
            let mut pipe_file = unsafe { File::from_raw_handle(handle.0) };
            match authorized_client {
                Ok(pinned_client) => {
                    handle_client_connection(
                        &mut pipe_file,
                        &cores_owned,
                        &runner_cl,
                        &logs_cl,
                        &gen_cl,
                        instance_id,
                        pinned_client,
                    );
                }
                Err(reason) => {
                    if let Ok(mut buf) = logs_cl.lock() {
                        buf.push(
                            LogSource::App,
                            format!("Rejected unauthorized IPC client: {reason}"),
                        );
                    }
                    let _ = write_frame(
                        &mut pipe_file,
                        &ServiceResponse::Error {
                            message: "Unauthorized IPC client".to_owned(),
                        },
                    );
                }
            }
            let _ = pipe_file.flush();
            // Ensure the client receives the complete response frame before disconnecting the pipe.
            // SAFETY: `handle` is still open and owned by `pipe_file`.
            let _ = unsafe { FlushFileBuffers(handle) };
            // SAFETY: Disconnect before closing the pipe handle.
            let _ = unsafe { DisconnectNamedPipe(handle) };
            drop(pipe_file);
        });
    }

    watchdog_gen.fetch_add(1, Ordering::SeqCst);
    let _ = runner.stop();
}

fn pin_and_authorize_client(
    pipe_handle: HANDLE,
    expected_dir: Option<&Path>,
) -> Result<PinnedProcessHandle, String> {
    let mut pid: u32 = 0;
    // SAFETY: `pipe_handle` is a connected Named Pipe handle.
    let ok = unsafe { GetNamedPipeClientProcessId(pipe_handle, &raw mut pid) }.is_ok();
    if !ok || pid == 0 {
        return Err("failed to query client PID".to_owned());
    }

    // Allow self-poke from ServiceControl::Stop inside `twine-svc.exe`.
    let current_pid = std::process::id();
    // SAFETY: Opens the connected client process solely to verify its image path and watch for exit.
    let proc_handle = unsafe {
        OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    }
    .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;

    let pinned = PinnedProcessHandle {
        pid,
        handle: proc_handle,
    };

    if pid == current_pid {
        return Ok(pinned);
    }

    let client_exe = query_process_image_path(pinned.handle)
        .ok_or_else(|| format!("unable to resolve client image path for PID {pid}"))?;

    let file_name = client_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");

    let is_twine_gui = file_name.eq_ignore_ascii_case("twine.exe");
    if !is_twine_gui {
        return Err(format!(
            "unexpected client executable '{}' (PID {pid})",
            client_exe.display()
        ));
    }

    // In release builds, require `twine.exe` to reside in the exact same directory as `twine-svc.exe`
    // (e.g. `C:\Program Files\Twine\twine.exe`).
    #[cfg(not(debug_assertions))]
    if let Some(svc_dir) = expected_dir {
        let same_dir = client_exe
            .parent()
            .is_some_and(|p| p.eq_ignore_ascii_case_path(svc_dir));
        if !same_dir {
            return Err(format!(
                "client '{}' is outside service directory '{}'",
                client_exe.display(),
                svc_dir.display()
            ));
        }
    }
    #[cfg(debug_assertions)]
    let _ = expected_dir;

    Ok(pinned)
}

#[cfg(not(debug_assertions))]
trait PathEqIgnoreCase {
    fn eq_ignore_ascii_case_path(&self, other: &Path) -> bool;
}

#[cfg(not(debug_assertions))]
impl PathEqIgnoreCase for Path {
    fn eq_ignore_ascii_case_path(&self, other: &Path) -> bool {
        self.to_string_lossy()
            .eq_ignore_ascii_case(&other.to_string_lossy())
    }
}

fn query_process_image_path(proc_handle: HANDLE) -> Option<PathBuf> {
    let mut buf = vec![0u16; 1024];
    let mut len = u32::try_from(buf.len()).ok()?;
    // SAFETY: `proc_handle` is a valid process handle with `PROCESS_QUERY_LIMITED_INFORMATION`.
    unsafe {
        QueryFullProcessImageNameW(
            proc_handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &raw mut len,
        )
    }
    .ok()?;
    let n = (len as usize).min(buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..n])))
}

fn spawn_client_watchdog(
    pinned: PinnedProcessHandle,
    generation: u64,
    current_gen: Arc<AtomicU64>,
    runner: Arc<WinCoreRunner>,
    logs: Arc<Mutex<LogRingBuffer>>,
) {
    let (client_pid, raw_handle) = pinned.into_raw();
    let send_proc = SendHandle(raw_handle);

    std::thread::spawn(move || {
        let moved = send_proc;
        let proc_handle = moved.0;
        loop {
            if current_gen.load(Ordering::SeqCst) != generation {
                break;
            }
            // SAFETY: `proc_handle` is our pinned process handle; poll every 250ms so stop/restart exits cleanly.
            let wait = unsafe { WaitForSingleObject(proc_handle, 250) };
            if wait == WAIT_OBJECT_0 {
                if current_gen.load(Ordering::SeqCst) == generation
                    && runner.state() == CoreState::Running
                {
                    if let Ok(mut buf) = logs.lock() {
                        buf.push(
                            LogSource::App,
                            format!(
                                "Client process {client_pid} exited unexpectedly — stopping TUN core."
                            ),
                        );
                    }
                    let _ = runner.stop();
                }
                break;
            }
        }
        // SAFETY: Close the pinned process handle once.
        let _ = unsafe { CloseHandle(proc_handle) };
    });
}

fn handle_client_connection(
    pipe: &mut File,
    cores_dir: &Path,
    runner: &Arc<WinCoreRunner>,
    logs: &Arc<Mutex<LogRingBuffer>>,
    watchdog_gen: &Arc<AtomicU64>,
    instance_id: u64,
    pinned_client: PinnedProcessHandle,
) {
    let Ok(request) = read_frame::<_, ServiceRequest>(pipe) else {
        return;
    };

    let response = match request {
        ServiceRequest::Ping => ServiceResponse::Pong {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_version: IPC_PROTOCOL_VERSION,
            running: runner.state() == CoreState::Running,
            xray_exe_path: runner.xray_exe_path(),
        },
        ServiceRequest::Start { plan } => {
            let resp = handle_start(cores_dir, runner, plan);
            if matches!(resp, ServiceResponse::Started) {
                // Immediately verify the pinned client didn't already die during `handle_start`.
                // SAFETY: `pinned_client.handle` is valid.
                let already_dead =
                    unsafe { WaitForSingleObject(pinned_client.handle, 0) } == WAIT_OBJECT_0;
                if already_dead {
                    let _ = runner.stop();
                    return;
                }
                let generation = watchdog_gen.fetch_add(1, Ordering::SeqCst) + 1;
                spawn_client_watchdog(
                    pinned_client,
                    generation,
                    Arc::clone(watchdog_gen),
                    Arc::clone(runner),
                    Arc::clone(logs),
                );
            }
            resp
        }
        ServiceRequest::Stop => {
            watchdog_gen.fetch_add(1, Ordering::SeqCst);
            match runner.stop() {
                Ok(()) => ServiceResponse::Stopped,
                Err(err) => ServiceResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        ServiceRequest::DrainLogs { since_seq } => {
            let entries = if let Ok(buf) = logs.lock() {
                buf.iter()
                    .filter(|e| e.seq > since_seq)
                    .map(|e| IpcLogEntry {
                        seq: e.seq,
                        source: match e.source {
                            LogSource::App => "app".to_owned(),
                            LogSource::SingBox => "singbox".to_owned(),
                            LogSource::Xray => "xray".to_owned(),
                        },
                        message: e.message.clone(),
                    })
                    .collect()
            } else {
                Vec::new()
            };
            ServiceResponse::Logs {
                instance_id,
                entries,
            }
        }
    };

    let _ = write_frame(pipe, &response);
}

fn handle_start(
    cores_dir: &Path,
    runner: &WinCoreRunner,
    plan: ServiceStartPlan,
) -> ServiceResponse {
    // 0. `twine-svc.exe` exists exclusively for TUN/Mixed mode (`sing-box` or `sing-box -> xray` tandem).
    if matches!(plan, ServiceStartPlan::XrayOnly { .. }) {
        return ServiceResponse::Error {
            message: "Security policy rejected XrayOnly plan on privileged TUN service".to_owned(),
        };
    }

    // 1. Enforce strict zero-SSD-wear, case-insensitive allowlist, and loopback-only security policy.
    if let Err(err) = validate_plan_security(&plan) {
        return ServiceResponse::Error {
            message: format!("Security policy rejected config: {err}"),
        };
    }

    // 2. Open & verify pinned SHA-256 while holding read-only share locks across `runner.start()`
    //    so nobody can swap or overwrite the binaries in a TOCTOU window.
    let needs_singbox = matches!(
        plan,
        ServiceStartPlan::SingBoxOnly { .. } | ServiceStartPlan::Tandem { .. }
    );
    let needs_xray = matches!(plan, ServiceStartPlan::Tandem { .. });

    let _singbox_lock = if needs_singbox {
        match open_and_verify_sha256(&cores_dir.join("sing-box.exe"), SING_BOX_EXE_SHA256) {
            Ok(f) => Some(f),
            Err(err) => {
                return ServiceResponse::Error {
                    message: format!("Core integrity check failed: {err}"),
                };
            }
        }
    } else {
        None
    };

    let _xray_lock = if needs_xray {
        match open_and_verify_sha256(&cores_dir.join("xray.exe"), XRAY_EXE_SHA256) {
            Ok(f) => Some(f),
            Err(err) => {
                return ServiceResponse::Error {
                    message: format!("Core integrity check failed: {err}"),
                };
            }
        }
    } else {
        None
    };

    // 3. Start core(s) inside the service's Win32 Job Object while locks are still held.
    let exec_plan: ExecutionPlan = plan.into();
    match runner.start(&exec_plan) {
        Ok(()) => ServiceResponse::Started,
        Err(err) => ServiceResponse::Error {
            message: err.to_string(),
        },
    }
}

fn create_hardened_pipe(first_instance: bool) -> io::Result<HANDLE> {
    let wide_pipe: Vec<u16> = OsStr::new(PIPE_NAME).encode_wide().chain(Some(0)).collect();
    let wide_sddl: Vec<u16> = OsStr::new(PIPE_SDDL).encode_wide().chain(Some(0)).collect();

    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `wide_sddl` is a valid null-terminated SDDL string; on success `sd` must be freed via `LocalFree`.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide_sddl.as_ptr()),
            SDDL_REVISION_1,
            &raw mut sd,
            None,
        )
    }
    .map_err(io::Error::other)?;

    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .expect("SECURITY_ATTRIBUTES fits in u32"),
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };

    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }

    // SAFETY: `wide_pipe` is null-terminated and `sa` points to the valid `sd` created above.
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(wide_pipe.as_ptr()),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            MAX_PIPE_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            Some(&raw const sa),
        )
    };
    // Capture Win32 error BEFORE `LocalFree` can clobber `GetLastError()`.
    let create_err = handle.is_invalid().then(io::Error::last_os_error);

    // SAFETY: Free the security descriptor allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };

    if let Some(err) = create_err {
        Err(err)
    } else {
        Ok(handle)
    }
}
