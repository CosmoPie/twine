//! Safe RAII wrapper around a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
//!
//! Guarantees that `sing-box.exe` and `xray.exe` can never survive as zombie processes
//! if `twine.exe` exits normally, panics, or is killed via Task Manager.

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::process::Child;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};

use crate::error::WinError;

/// Owns a Win32 Job Object configured to kill all assigned processes when closed.
#[derive(Debug)]
pub struct WinJobObject {
    handle: HANDLE,
}

// SAFETY: Win32 kernel Job Object handles are thread-safe kernel objects that can be
// assigned to or closed from any thread when access is synchronized by the owner.
unsafe impl Send for WinJobObject {}
// SAFETY: Shared references only call `AssignProcessToJobObject`, which is thread-safe in Win32.
unsafe impl Sync for WinJobObject {}

impl WinJobObject {
    /// Creates an anonymous Win32 Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub fn new_kill_on_close() -> Result<Self, WinError> {
        // SAFETY: Passing `None` for both security attributes and name creates a valid anonymous job.
        let handle = unsafe { CreateJobObjectW(None, None) }.map_err(|source| WinError::Win32 {
            context: "CreateJobObjectW",
            source,
        })?;

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        // SAFETY: `handle` is valid and `info` is a properly sized `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`.
        let set_res = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast::<c_void>(),
                u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                    .expect("JOBOBJECT_EXTENDED_LIMIT_INFORMATION fits in u32"),
            )
        };

        if let Err(source) = set_res {
            // SAFETY: Close the freshly created handle before returning the error.
            let _ = unsafe { CloseHandle(handle) };
            return Err(WinError::Win32 {
                context: "SetInformationJobObject",
                source,
            });
        }

        Ok(Self { handle })
    }

    /// Assigns `child` to this Job Object so it will terminate automatically when the job closes.
    pub fn assign_child(&self, child: &Child) -> Result<(), WinError> {
        let proc_handle = HANDLE(child.as_raw_handle());
        // SAFETY: Both `self.handle` (Job Object) and `proc_handle` (live Child process) are valid handles.
        unsafe { AssignProcessToJobObject(self.handle, proc_handle) }.map_err(|source| {
            WinError::Win32 {
                context: "AssignProcessToJobObject",
                source,
            }
        })
    }
}

impl Drop for WinJobObject {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            // SAFETY: `self.handle` is owned exclusively by `WinJobObject` and closed once on drop.
            let _ = unsafe { CloseHandle(self.handle) };
            self.handle = HANDLE::default();
        }
    }
}
