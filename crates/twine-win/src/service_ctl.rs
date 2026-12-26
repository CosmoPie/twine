//! One-click UAC elevation helpers to install or uninstall `twine-svc.exe`.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    CloseHandle, ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::PCWSTR;

use crate::error::WinError;

/// Outcome of an elevated `twine-svc.exe` helper invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElevatedRunOutcome {
    /// Elevated helper exited with status code `0`.
    Completed,
    /// Caller cancelled waiting while the elevated helper was still running.
    Cancelled,
}

struct ProcessHandleGuard(HANDLE);

impl Drop for ProcessHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: Handle came from `ShellExecuteExW` with `SEE_MASK_NOCLOSEPROCESS` and is closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// Locates `twine-svc.exe` alongside `twine.exe` (same directory in both `target/debug` and installed layout).
pub fn find_service_exe() -> Result<PathBuf, WinError> {
    let current = std::env::current_exe()?;
    if let Some(dir) = current.parent() {
        let candidate = dir.join("twine-svc.exe");
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(WinError::MissingBinary {
        path: PathBuf::from("twine-svc.exe"),
    })
}

/// Triggers a single UAC prompt (`ShellExecuteExW("runas", ...)`) to install and start `TwineService`.
pub fn install_service_elevated() -> Result<(), WinError> {
    let never = AtomicBool::new(false);
    let _ = install_service_elevated_with_cancel(&never)?;
    Ok(())
}

/// Triggers a single UAC prompt to install and start `TwineService`, waiting for the helper to
/// exit while honoring `cancel`.
pub fn install_service_elevated_with_cancel(
    cancel: &AtomicBool,
) -> Result<ElevatedRunOutcome, WinError> {
    run_service_elevated("--install", cancel)
}

/// Triggers a single UAC prompt to stop and uninstall `TwineService`.
pub fn uninstall_service_elevated() -> Result<(), WinError> {
    let never = AtomicBool::new(false);
    let _ = run_service_elevated("--uninstall", &never)?;
    Ok(())
}

fn run_service_elevated(arg: &str, cancel: &AtomicBool) -> Result<ElevatedRunOutcome, WinError> {
    if cancel.load(Ordering::Acquire) {
        return Ok(ElevatedRunOutcome::Cancelled);
    }

    let exe = find_service_exe()?;
    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let params = to_wide(arg);

    let mut info = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..SHELLEXECUTEINFOW::default()
    };

    // SAFETY: `info.cbSize` is initialized and all UTF-16 string buffers outlive the call.
    if let Err(err) = unsafe { ShellExecuteExW(&raw mut info) } {
        let code = err.code().0 & 0xFFFF;
        if code == i32::try_from(ERROR_CANCELLED.0).unwrap_or(1223) {
            return Err(WinError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "UAC elevation was canceled by user",
            )));
        }
        return Err(WinError::Io(std::io::Error::other(format!(
            "ShellExecuteExW failed for {arg}: {err}"
        ))));
    }

    if info.hProcess.is_invalid() {
        return Ok(ElevatedRunOutcome::Completed);
    }
    let guard = ProcessHandleGuard(info.hProcess);

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if cancel.load(Ordering::Acquire) {
            return Ok(ElevatedRunOutcome::Cancelled);
        }
        // SAFETY: `guard.0` is a valid process handle owned by `guard`.
        let wait = unsafe { WaitForSingleObject(guard.0, 100) };
        if wait == WAIT_OBJECT_0 {
            let mut exit_code: u32 = 0;
            // SAFETY: Process has terminated; query its exit status into initialized `exit_code`.
            if let Err(err) = unsafe { GetExitCodeProcess(guard.0, &raw mut exit_code) } {
                return Err(WinError::Io(std::io::Error::other(format!(
                    "twine-svc.exe {arg} finished but exit code query failed: {err}"
                ))));
            }
            if exit_code != 0 {
                return Err(WinError::Io(std::io::Error::other(format!(
                    "twine-svc.exe {arg} exited with code {exit_code}"
                ))));
            }
            return Ok(ElevatedRunOutcome::Completed);
        }
        if wait != WAIT_TIMEOUT {
            return Err(WinError::Io(std::io::Error::other(format!(
                "WaitForSingleObject failed while waiting for twine-svc.exe {arg} (status {})",
                wait.0
            ))));
        }
        if Instant::now() >= deadline {
            return Err(WinError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("timed out waiting for twine-svc.exe {arg} to exit"),
            )));
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}
